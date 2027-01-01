// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User-task polling-future glue.
//!
//! Stage-4 piece that lets a user-mode task live as a
//! `Future<Output = ()>` on the scheduler's run queue. The polling
//! contract:
//!
//! 1. The future owns a `UserTaskCtx` — a `UserState` slot for the
//!    saved CPU state plus a kernel-side `JmpBuf` for the
//!    polling-routine's setjmp.
//! 2. `poll(cx)` calls setjmp; when setjmp returns 0 the routine
//!    either does the first-time `enter_user_mode(entry, stack)`
//!    or, on a re-poll, calls `enter_user_mode_resume(&state)`.
//!    Both never return — control reaches user mode.
//! 3. When the user issues a "yield-to-scheduler" syscall (Yield
//!    or any future await-style op), the trap handler:
//!      - calls `TrapContext::save_user_state` against the
//!        current task's `UserState`,
//!      - longjmps back into the polling routine with a sentinel
//!        marking why control returned (yielded / exited / etc.).
//! 4. The trap handler finds the calling task's UserTaskCtx via
//!    [`current_user_task`] — a single static slot the polling
//!    routine populates on entry. Single-CPU cooperative for now;
//!    SMP gets a per-CPU slot when that lands.
//!
//! `UserTaskFuture` itself is left to the caller — the future
//! shape depends on what wakers need to fire (immediate cooperative
//! Yield vs timer wake vs ring-completion wake). This module
//! provides the building blocks; tests / the scheduler-spawn path
//! wire them together.

#![allow(dead_code)]

use core::cell::UnsafeCell;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering,
};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use narf_scheduler::UserState;

/// Stub `UserState` for non-x86_64 / non-aarch64 arches so this
/// module compiles uniformly. The arch-specific definition lives
/// in `narf_arch::<arch>::user_mode::UserState` and is re-exported
/// via `narf_scheduler` for the supported arches above.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UserState {
    pub pc: u64,
    pub sp: u64,
    pub spsr: u64,
    pub x: [u64; 31],
}

/// Reason the trap handler longjmp'd back into the polling routine.
/// The routine maps this to a `Poll<...>` value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserExit {
    /// User issued `Syscall::Yield` (or another cooperative-yield
    /// op). The future returns `Pending` and re-wakes immediately.
    Yielded,
    /// User issued `Syscall::ExitTask`. The future returns
    /// `Ready(())`.
    Exited,
}

/// `UserTaskCtx::syscall_restart_kind`: the restart-pending park returns
/// `-ERESTARTSYS` — restarted after a handler only with `SA_RESTART`, and
/// only when the syscall-number table (`is_restartable_syscall`) allows it.
pub const SYSCALL_RESTART_SYS: u32 = 0;
/// `-ERESTARTNOINTR`: always restarted, a handler never turns it into EINTR
/// (`arch/x86/kernel/signal.c::handle_signal`).
pub const SYSCALL_RESTART_NOINTR: u32 = 1;
/// `-ERESTART_RESTARTBLOCK`: -EINTR to any handler, SA_RESTART or not;
/// restarted (through `restart_block`) only when no handler runs.
pub const SYSCALL_RESTART_RESTARTBLOCK: u32 = 2;

/// Linux's initial `timer_slack_ns` (50 µs, `init_task`).
pub const DEFAULT_TIMER_SLACK_NS: u64 = 50_000;

/// `schedule_hrtimeout_range_clock`: arm (or re-arm) the hrtimer sleeper of a
/// park on `clock` until `expires_ns` there. `deadline_ns` is the park's
/// monotonic deadline, which its slack goes by; an alarm has none
/// (`alarm_start`). The sleeper is queued on the calling CPU's base and wakes
/// `waker` by reference at expiry.
fn arm_park_timer(
    handle: &mut Option<narf_scheduler::narf_time::hrtimer::SleepHandle>,
    uc: &UserTaskCtx,
    (clock, expires_ns, deadline_ns): (narf_scheduler::narf_time::hrtimer::ClockId, u64, u64),
    waker: &core::task::Waker,
) {
    use narf_scheduler::narf_time::hrtimer::{HrtimerMode, SleepHandle};
    let alarm = uc.park_is_alarm(clock);
    let fits = |h: &SleepHandle| h.timer().clock() == clock && h.timer().is_alarm() == alarm;
    if !handle.as_ref().is_some_and(fits) {
        // A sleeper's kind is fixed at setup; a park of another kind gets a
        // fresh one (the old one is cancelled as it drops).
        *handle = None;
    }
    let h = handle.get_or_insert_with(|| match alarm {
        true => SleepHandle::new_alarm(clock),
        false => SleepHandle::new(clock),
    });
    let slack_ns = if alarm { 0 } else { uc.park_slack(deadline_ns) };
    h.start(expires_ns, slack_ns, HrtimerMode::ABS, waker);
}

/// Record that the park deadline `mono_deadline_ns` stands for the expiry
/// `expires_ns` on `clock` (`clock_nanosleep`, `FUTEX_CLOCK_REALTIME` waits).
/// The park then runs its timer on that clock's base, so a step of the clock
/// (`clock_was_set`) moves it, as in Linux. [`ClockId::Monotonic`] is the
/// clock of every other park deadline, and no step moves it.
///
/// [`ClockId::Monotonic`]: narf_scheduler::narf_time::hrtimer::ClockId::Monotonic
pub(crate) fn note_clock_park(
    uc: &UserTaskCtx,
    clock: narf_scheduler::narf_time::hrtimer::ClockId,
    mono_deadline_ns: u64,
    expires_ns: u64,
) {
    uc.sleep_alarm.store(false, Ordering::Release);
    uc.sleep_clock.store(clock as u32, Ordering::Release);
    uc.sleep_clock_expires_ns
        .store(expires_ns, Ordering::Release);
    uc.sleep_clock_mono_ns
        .store(mono_deadline_ns, Ordering::Release);
}

/// [`note_clock_park`] for a sleep on the alarm clock of `clock`
/// (`alarmtimer_do_nsleep`): a suspended machine wakes for its end.
pub(crate) fn note_alarm_park(
    uc: &UserTaskCtx,
    clock: narf_scheduler::narf_time::hrtimer::ClockId,
    mono_deadline_ns: u64,
    expires_ns: u64,
) {
    note_clock_park(uc, clock, mono_deadline_ns, expires_ns);
    uc.sleep_alarm.store(true, Ordering::Release);
}

/// `alarmtimer_do_nsleep`'s `if (freezing(current)) alarmtimer_freezerset()`:
/// the freezer takes the task out of its park. If that was a sleep on an alarm
/// clock, the suspend about to happen must end in time for it.
fn note_frozen_park(uc: &UserTaskCtx) {
    let deadline = uc.sleep_deadline_ns.load(Ordering::Acquire);
    if deadline == 0 {
        return;
    }
    let (clock, expires, _) = park_timer_target(uc, deadline);
    if uc.park_is_alarm(clock) {
        narf_scheduler::narf_time::alarmtimer::freezerset(clock, expires);
    }
}

/// The clock and expiry a park with deadline `deadline` (monotonic ns) runs
/// its timer on. A deadline recorded by [`note_clock_park`] is re-derived from
/// its expiry against the clock's current offset — and `sleep_deadline_ns`
/// updated — so every reader sees the moved deadline after a clock step. Any
/// other deadline is monotonic.
fn park_timer_target(
    uc: &UserTaskCtx,
    deadline: u64,
) -> (narf_scheduler::narf_time::hrtimer::ClockId, u64, u64) {
    use narf_scheduler::narf_time::hrtimer::clock_base_offset;
    park_timer_target_at(uc, deadline, |clock| clock_base_offset(clock as usize))
}

/// [`park_timer_target`] with each clock's lead over CLOCK_MONOTONIC given in
/// ns, so that an expiry's monotonic deadline is `expiry - lead`.
fn park_timer_target_at(
    uc: &UserTaskCtx,
    deadline: u64,
    lead: impl Fn(narf_scheduler::narf_time::hrtimer::ClockId) -> i64,
) -> (narf_scheduler::narf_time::hrtimer::ClockId, u64, u64) {
    use narf_scheduler::narf_time::hrtimer::ClockId;
    const CLOCKS: [ClockId; 3] = [ClockId::Realtime, ClockId::Boottime, ClockId::Tai];
    let stored = uc.sleep_clock.load(Ordering::Acquire);
    let clock = CLOCKS.into_iter().find(|&clock| clock as u32 == stored);
    let expires = uc.sleep_clock_expires_ns.load(Ordering::Acquire);
    let (Some(clock), false) = (
        clock,
        expires == 0
            || deadline == u64::MAX
            || uc.sleep_clock_mono_ns.load(Ordering::Acquire) != deadline,
    ) else {
        return (ClockId::Monotonic, deadline, deadline);
    };
    let mono = i128::from(expires) - i128::from(lead(clock));
    let mono = mono.clamp(1, i128::from(u64::MAX - 1)) as u64;
    if mono != deadline
        && uc
            .sleep_deadline_ns
            .compare_exchange(deadline, mono, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        uc.sleep_clock_mono_ns.store(mono, Ordering::Release);
    }
    (clock, expires, mono)
}

/// Per-task context the polling routine installs in
/// [`current_user_task`] before transitioning to user mode. The
/// trap handler picks up the pointer, populates `state` from the
/// trap frame, sets `exit` to the reason it's yielding back, and
/// uses `arch_jmp_buf` to longjmp.
///
/// `arch_jmp_buf` is `[u64; 8]` — sized to hold either the x86_64
/// `JmpBuf` (rbx/rbp/r12-r15/rsp/rip = 64 bytes) or an aarch64
/// equivalent without forcing this module to import either.
/// Callers cast as appropriate.
///
/// `sleep_deadline_ns` is the per-task absolute monotonic-ns
/// deadline used by `sys_sleep`'s polling-future path. `0` means
/// "not sleeping". Set by the syscall handler before it longjmps
/// back; consulted by `UserTaskFuture::poll` before any user-mode
/// re-entry — if `now < deadline`, the future returns `Pending`
/// and `wake_by_ref` without entering user mode, letting the
/// executor round-robin other tasks.
#[repr(C)]
pub struct UserTaskCtx {
    pub state: UnsafeCell<UserState>,
    pub arch_jmp_buf: UnsafeCell<[u64; 8]>,
    /// Cell used by the trap handler to signal *why* it longjmp'd.
    /// Polling routine reads this after setjmp returns non-zero.
    pub exit_reason: UnsafeCell<u32>,
    /// Absolute monotonic-ns deadline for `sys_sleep`. `0` means
    /// not sleeping. AtomicU64 (rather than UnsafeCell<u64>) so a
    /// future SMP rework — where the syscall handler and poller
    /// might briefly share visibility across cores — keeps the
    /// same shape.
    pub sleep_deadline_ns: AtomicU64,
    /// `current->timer_slack_ns`: how far past a sleep/timeout deadline the
    /// park's hrtimer may expire (`PR_SET_TIMERSLACK`). Inherited at fork.
    pub timer_slack_ns: AtomicU64,
    /// `current->default_timer_slack_ns`: what `PR_SET_TIMERSLACK(0)` restores.
    pub default_timer_slack_ns: AtomicU64,
    /// The slack a `poll` / `select` / `epoll_wait` timeout parks with
    /// (`select_estimate_accuracy`), for the deadline in
    /// `select_slack_deadline_ns`. Any other park deadline uses
    /// `timer_slack_ns`, as `nanosleep` and futex waits do in Linux.
    pub select_slack_ns: AtomicU64,
    pub select_slack_deadline_ns: AtomicU64,
    /// The expiry of the current park on the clock `sleep_clock`, valid while
    /// `sleep_clock_mono_ns == sleep_deadline_ns` (see `note_clock_park`); 0 =
    /// none.
    pub sleep_clock_expires_ns: AtomicU64,
    /// The monotonic park deadline `sleep_clock_expires_ns` was converted to.
    pub sleep_clock_mono_ns: AtomicU64,
    /// The `hrtimer::ClockId` of `sleep_clock_expires_ns`.
    pub sleep_clock: AtomicU32,
    /// The park is a sleep on that clock's alarm clock (`note_alarm_park`).
    pub sleep_alarm: AtomicBool,
    /// Set true by `sys_epoll_wait`/`sys_poll` while parked so the
    /// poll routine registers this task's waker in the net-readiness
    /// table (`crate::handlers::register_io_waiter`). When inbound TCP
    /// data lands, `crate::readiness` fires those wakers so the task
    /// re-polls readiness immediately instead of waiting out its wheel
    /// deadline (~100 ms for redis's serverCron). Cleared on wake.
    pub net_io_wait: AtomicBool,
    /// True only when `net_io_wait` is backed by a per-fd `Readiness` arm.
    /// That arm checks the level and installs the waker under the same lock as
    /// the producer's state transition, so it needs neither the global I/O
    /// waiter nor the timer-wheel lost-wake backstop. Generic poll/epoll and
    /// providers without a `Readiness` cell leave this false.
    pub(crate) durable_io_wait: AtomicBool,
    /// Set while a System V semaphore operation is queued. The park loop
    /// installs its current task waker in the queue record and rechecks the
    /// terminal status before sleeping, so migration and wake-before-register
    /// races do not require a polling deadline.
    pub sem_wait_pending: AtomicBool,
    /// Visible pid of the `CLONE_VFORK` child this task is suspended on in
    /// `clone`/`clone3`/`vfork`, or 0. Linux `wait_for_vfork_done` sleeps
    /// `TASK_KILLABLE`: only the child's exec/exit or a fatal signal ends
    /// the wait. The park loop honours that instead of its interruptible
    /// rule, under which a pending SIGCHLD made every park return at once
    /// and the parent busy-spun on its CPU, starving the child that had to
    /// run to release it.
    pub(crate) vfork_wait_child: AtomicU64,
    /// A retained SysV semaphore operation exists in the wait registry.
    /// Unlike `sem_wait_pending`, this remains set after the scheduler observes
    /// a ready completion and is cleared only when the rewound syscall removes
    /// the record. It is therefore a safe fast-path guard for fresh semops.
    pub sem_wait_record: AtomicBool,
    /// Shard key for the retained semaphore record. Published before
    /// `sem_wait_record` and consumed after its acquire load.
    pub sem_wait_ipc_ns: AtomicU64,
    pub sem_wait_id: AtomicU64,
    /// Set while a System V message send/receive is linked to its queue. The
    /// park loop installs one durable waker in that record and rechecks the
    /// queue-transition/terminal state under the message-state lock.
    pub msg_wait_pending: AtomicBool,
    /// `narf_net::readiness::generation()` snapshot taken by
    /// `sys_epoll_wait`/`sys_poll` just before its final readiness
    /// check. After registering the I/O waker, the park path refreshes
    /// this snapshot if it advanced. The generation is global, so an
    /// advance cannot prove that this task's interest set is ready;
    /// treating it as such would turn unrelated AF_UNIX or network
    /// activity into a tight epoll/poll return loop. A real missed
    /// source wake is recovered by the bounded I/O backstop timer.
    pub epoll_park_gen: AtomicU64,
    /// `crate::handlers::signal_raise_generation()` snapshot taken by
    /// `sys_poll`/`sys_epoll_wait`/mqueue just before its final readiness
    /// check, beside `epoll_park_gen`. After registering the signal + I/O
    /// wakers, the park path re-reads the live raise generation; if it advanced
    /// AND a signal is pending, a raise landed in the scan→register window and
    /// the task self-wakes to re-execute. This is the signalfd lost-wake guard:
    /// `is_signal_pending`'s block-filter misses a BLOCKED signal (the canonical
    /// signalfd case), so the block-agnostic raise generation closes the window
    /// that would otherwise fall to the ~10 ms backstop. Edge, not level, so a
    /// standing blocked-pending signal never spins. Mirrors `futex_park_gen`.
    pub signal_park_gen: AtomicU64,
    /// A deliverable signal selected this thread for handler delivery
    /// (Linux TIF_SIGPENDING). Shared pending bits alone must not let a busy
    /// sibling steal the signal from an interruptible sleeper selected by
    /// complete_group_signal. Sigwait and signalfd still read the shared set.
    pub(crate) signal_delivery_notified: AtomicBool,
    /// Linux `TIF_SIGPENDING` for this thread's private state: set by every
    /// writer that can make a signal (or stop) actionable here — a bit added
    /// to its private pending set, an unblockable bit added to its group's
    /// shared set, a mask that unblocks, a job-control stop — and consumed
    /// only by the thread's own return to user mode, which swaps it clear
    /// BEFORE reading the state and re-sets it when deliverable work remains
    /// (`recalc_sigpending`). Together with `signal_delivery_notified` (the
    /// shared-set selection) and the global group-stop count it lets an
    /// ordinary syscall return skip every signal-table lock; a standing
    /// BLOCKED pending signal anywhere in the system no longer sends every
    /// task down the locked path. Starts set so the first return checks.
    pub(crate) sigpending: AtomicBool,
    /// Consecutive watchdog observations of a nonempty ready list during
    /// this one epoll park. Only the watchdog increments it.
    pub(crate) dbg_epoll_ready_samples: AtomicU8,
    /// epoll fd currently entering the park handshake, encoded as fd+1 (zero
    /// means this I/O wait is not epoll). After registering the task waker,
    /// the park path passively re-scans this instance before switching out.
    /// That closes the level-triggered scan→register race without treating
    /// unrelated changes to the global readiness generation as our event.
    pub epoll_wait_fd: AtomicU64,
    /// Task-owned intrusive epoll wait node. A blocking epoll syscall can be on
    /// only one instance queue at a time, so embedding one stable Arc gives
    /// registration, wake selection, re-arm, and removal O(1) linkage without
    /// a task-id map or callback-time allocation.
    pub(crate) epoll_wait_node: alloc::sync::Arc<crate::epoll::EpollWaitNode>,
    /// The task's wait entry for a blocking sleep on one readiness cell —
    /// Linux's on-stack `wait_queue_entry` (`DEFINE_WAIT`). It lives here and
    /// not on the kernel stack because a forced task exit can discard a
    /// parked stack without unwinding it; dropping this context then unlinks
    /// the entry. A task sleeps in one such wait at a time.
    pub(crate) io_wait_node: core::pin::Pin<alloc::boxed::Box<narf_lib::readiness::WaitNode>>,
    /// Futex word address this task is blocked on (`FUTEX_WAIT`), or 0 when
    /// not futex-waiting. Set by `sys_futex` before it yields; the poll
    /// routine registers `cx.waker()` in the per-uaddr futex wait queue so a
    /// `FUTEX_WAKE` on that word wakes this task PROMPTLY (a real blocking
    /// futex, not the old fixed ~1ms nanosleep park). Mirrors `net_io_wait`.
    pub futex_uaddr: AtomicU64,
    /// Address-space namespace for `FUTEX_PRIVATE` queue lookup. Zero denotes
    /// a process-shared futex; non-zero is the shared `Arc<AddressSpace>`
    /// identity, so CLONE_VM threads match while unrelated processes using
    /// the same virtual address cannot consume each other's wakes.
    pub futex_namespace: AtomicU64,
    /// Snapshot of the bucket `FUTEX_WAKE` counter taken by `sys_futex`
    /// just before it parks. The poll routine re-reads the live counter after
    /// registering the waker; if it advanced, a wake may have landed in the
    /// check→register window (including a colliding key) and the task self-wakes to
    /// re-enter user mode instead of sleeping. Mirrors `epoll_park_gen`.
    pub futex_park_gen: AtomicU64,
    /// The futex word value this task's `FUTEX_WAIT` parked on. The park
    /// loop re-reads the word on every backstop re-check and proceeds when
    /// it no longer matches (`handlers::futex_park_should_stay`) — the
    /// Linux-parity guard against wakeless word rewrites (musl's condvar
    /// `unlock_requeue` barrier handoff, robust-owner death): userspace
    /// futex protocols are entitled to change the word without waking the
    /// old word, and waiters must re-check rather than re-park forever.
    /// Retargeted alongside `futex_uaddr` when a `FUTEX_REQUEUE` moves
    /// this waiter to a new word.
    pub futex_val: AtomicU32,
    /// Seqlock over the four-field futex park target above
    /// (`futex_uaddr` / `futex_namespace` / `futex_park_gen` /
    /// `futex_val`). A `FUTEX_REQUEUE` retargets a PARKED waiter by
    /// storing those fields individually, and the park loop's
    /// load→register window raced them: a re-poll could load the old
    /// word, register on its queue after the requeue had already moved
    /// the map entry to the new word, and (an untimed `FUTEX_WAIT` arms
    /// NO backstop timer) strand forever with every future wake landing
    /// on the other key — or mix old/new fields and wrongly "stay" by
    /// comparing the DESTINATION generation snapshot against the SOURCE
    /// key's counter. Writers (`futex_requeue_waiters_keyed`) bump to
    /// odd, store the fields, bump to even; the park loop snapshots
    /// before loading and re-validates after registering, treating any
    /// movement (or an odd snapshot) as a spurious wake — musl re-checks
    /// the word in userspace, so a spurious return is always safe and a
    /// lost one never happens.
    pub futex_park_seq: AtomicU64,
    /// The rest of the parked waiter's futex KEY, for keys whose address
    /// component is not the user VA in `futex_uaddr` — a shared op on a
    /// `MAP_SHARED` object is keyed by `(object, offset)`, not by address
    /// (see `handlers::get_futex_key`). Ignored for mm-scoped namespaces.
    /// Published with `handlers::futex_park_publish` and read back with
    /// `handlers::futex_park_key`; retargeted inside the `futex_park_seq`
    /// window by a requeue, like the fields above.
    pub futex_key_object: [AtomicU64; 2],
    pub futex_key_addr: AtomicU64,
    /// `(bitset << 32) | (node + 1)` of the parked waiter: its
    /// `FUTEX_WAIT_BITSET` / futex2 mask and its futex2 NUMA node. Zero
    /// decodes as MATCH_ANY and `FUTEX_NO_NODE`.
    pub futex_key_meta: AtomicU64,
    /// Set non-null by `sys_execve` to hand a freshly-built
    /// `ExecRequest` to the polling routine. The routine takes
    /// ownership via `Box::from_raw` after the EXECVE longjmp
    /// returns and uses it to swap the future's `process.address_
    /// space` / `entry` / `stack_top` for the new image's values.
    /// Reset to null on consumption.
    pub pending_exec: AtomicPtr<ExecRequest>,

    /// Set by `sys_arch_prctl(ARCH_SET_FS, value)` — the user-side
    /// FS_BASE override that should survive across preemption.
    /// The polling future restores FS_BASE on every poll from
    /// `process.fs_base`; without this override, an arch_prctl
    /// call would only stick until the first timer-driven trap +
    /// re-poll, then revert to NARF's synthetic-TLS FS_BASE and
    /// musl's TCB pointer reads would land on stale memory and
    /// SIGSEGV. `u64::MAX` sentinel = unset (real fs_base could
    /// legitimately be 0).
    pub pending_fs_base: AtomicU64,

    // ── wait4 cooperative parking ───────────────────────────────────
    //
    // When `sys_wait4` needs to block (no child has exited yet and
    // WNOHANG is not set), it:
    //   1. Stores the target pid in `wait_child_want_pid`.
    //   2. Stores the user status pointer in `wait_child_status_ptr`.
    //   3. Sets `wait_child_pending = true`.
    //   4. Saves the user state (RAX will be updated by the poll
    //      routine once a reap succeeds) and longjmps via the yield
    //      hook.
    //
    // `UserTaskFuture::poll` sees `wait_child_pending = true` and
    // calls the registered `WAIT_CHILD_CHECK_FN` to try the reap.
    // If the reap succeeds it writes the child pid into the saved
    // UserState.rax, clears the flag, and falls through to re-enter
    // user mode. If the reap fails it stores `cx.waker()` (via
    // `register_wait_child_waker`) and returns `Poll::Pending`
    // without scheduling a wake-by-ref — the task truly parks until
    // `on_child_exit` fires the waker.
    //
    // Mirror of the `WaitAsciiByteFuture` pattern in narf-input.
    /// Set by `sys_wait4` before longjmping; cleared by the poll
    /// routine once a successful reap has been written into the
    /// saved UserState.
    pub wait_child_pending: AtomicBool,

    /// `want_pid` argument forwarded from `sys_wait4`: > 0 = wait
    /// for a specific child, ≤ 0 = any child.
    pub wait_child_want_pid: AtomicI64,

    /// TASK-space process group a group-scoped blocking wait
    /// (`waitpid(0)`/`waitpid(-pgid)`/`waitid(P_PGID)`) filters on; `0` = no
    /// pgid filter (specific-pid or any-child wait). The poll-side reap
    /// (`wait_child_check_fn`) reads this to match only children in the group.
    pub wait_child_want_pgid: AtomicU64,

    /// on a successful reap. `0` = caller passed NULL (discard).
    /// For a `waitid(2)` wait this instead holds the `siginfo_t*`.
    pub wait_child_status_ptr: AtomicU64,
    /// Optional `struct rusage *` for the in-flight wait4/waitid. Kept beside
    /// the rest of the parked wait state so the hot block/resume path does not
    /// serialize every waiter through a global pointer table.
    pub wait_child_rusage_ptr: AtomicU64,
    /// True when this task parked (own-stack kernel_switch yield) at
    /// some point inside the CURRENT syscall. Under own-stack a parked
    /// syscall RETURNS through `kernel_syscall_entry`'s kernel-time
    /// bracket, which would otherwise fold the entire parked span —
    /// seconds of wall-clock — into stime. The bracket swaps this flag
    /// and skips the fold when set (matching the longjmp paths, which
    /// never reach the fold at all).
    pub parked_in_syscall: core::sync::atomic::AtomicBool,
    /// The raw number of the syscall this task is executing, plus one; 0
    /// outside a syscall. `/proc/<pid>/stack` names it for a task that is
    /// inside a syscall but not parked (on a CPU, or runnable): such a task
    /// has no stable frame to decode, and used to report nothing at all.
    pub in_syscall: core::sync::atomic::AtomicU32,
    /// What this task is parked on, for `/proc/<pid>/stack`: the address of
    /// a `&'static Location` (the lock's `lock()` call site with bit 0 set,
    /// or the kernel site that parked it with bit 0 clear), 0 when parked on
    /// nothing nameable or not parked. Bit 1 marks the park uninterruptible
    /// (`crate::handlers::PARK_SITE_UNINTERRUPTIBLE`). Lock-free so a park
    /// pays one store.
    pub park_site: core::sync::atomic::AtomicUsize,
    /// Uninterruptible parks this task has entered: synchronous kernel
    /// waits (filesystem I/O, a kernel lock) parked through
    /// `park_pending_future`, which no signal ends. The hung-task
    /// detector's switch count (Linux `nvcsw + nivcsw`): unchanged across
    /// `hung_task_timeout_secs` while the task is still in such a park means
    /// it was never woken. Written only by the task itself.
    pub uninterruptible_parks: AtomicU64,
    /// The wait this task is about to park in ends on any signal, so that park
    /// is not one of `uninterruptible_parks`. Set by the future that it waits
    /// for and taken by the park, both in the task itself.
    pub sleeps_interruptible: core::sync::atomic::AtomicBool,
    /// The scheduling point (`cond_resched` caller) this task yielded at
    /// and is runnable from, as a `&'static Location` address; 0 otherwise.
    pub yield_site: core::sync::atomic::AtomicUsize,
    /// Top of this task's own kernel stack (0 when it has none): where its
    /// trap/syscall register frame lives while it is parked, Linux's
    /// `task_pt_regs()`. Written once, the first time the task runs.
    pub kernel_stack_top: AtomicU64,
    /// The task goes to user mode from the top of its own kernel stack, or has
    /// done so: from its first entry into the kernel on, the registers of that
    /// entry lie there. Before, the frames of its first poll do.
    entered_user: AtomicBool,
    /// The polling future's `UserProcess`, published by its first poll (the
    /// future is pinned in its task for the task's life). An own-stack exec
    /// never returns to that poll, so it installs the new address space here
    /// itself — otherwise the future keeps the pre-exec address space alive
    /// until the task exits (Linux `exec_mmap` drops the old mm at exec).
    process: core::sync::atomic::AtomicPtr<crate::UserProcess>,
    /// Non-zero while this task waits for an advisory lock
    /// (`fd::locks::Request`): the request's id. Only for the state dumps; the
    /// request holds the waker.
    pub flock_key: core::sync::atomic::AtomicUsize,

    /// Non-zero while this task is parked in a blocking `rt_sigtimedwait`:
    /// the userspace `sigset_t` it is waiting on (bit N-1 = signal N — the
    /// same layout as `SIGNAL_PENDING`). Routes the park to the signal
    /// waker: `park_should_block` installs the task's precise signal waker
    /// (so `wake_signal` from any raise path fires it promptly) and breaks
    /// the park when `handlers::sigwait_should_wake` reports a signal in
    /// the set pending (mask ignored — sigwait consumes blocked signals,
    /// the normal calling convention) or any other deliverable signal
    /// (→ the re-executed syscall returns -EINTR). Cleared on every park
    /// exit path and by the re-executed handler's return paths.
    pub sigwait_set: AtomicU64,

    /// Set by the signal-delivery path when it delivers an out-of-set
    /// (handler-bound) signal to a task parked in `rt_sigtimedwait`
    /// (`sigwait_set != 0`). Because the park RIP-rewinds and re-executes,
    /// the interrupting signal is DELIVERED on the resume's return-to-user
    /// (handler runs, pending bit cleared) BEFORE the re-executed syscall
    /// re-checks `pending & !mask & !set` — which then reads 0 and would
    /// re-park forever (the stress-ng --sigrt hang: SIGALRM never breaks
    /// sigwaitinfo). This flag survives that window so the re-execution
    /// returns -EINTR regardless of whether the bit was already consumed.
    /// Cleared with the other sigwait routing on every rt_sigtimedwait
    /// exit.
    pub sigwait_interrupted: core::sync::atomic::AtomicBool,

    /// STICKY sigwait reservation: the most recent `rt_sigtimedwait` set,
    /// kept armed ACROSS the gap between consecutive sigtimedwaits (unlike
    /// `sigwait_set`, which doubles as park routing and is cleared on every
    /// exit path). While non-zero, signals in the set are reserved for the
    /// waiter — `default_signal_delivery_restricted` won't hand them to a
    /// handler even in the window where the task is processing the previous
    /// wait's result (stress-ng --sigrt's relay window). Without this, a
    /// child with a queued backlog loses its graceful-shutdown `sival=0`
    /// marker to the nop-handler sigreturn chain in that window — a race
    /// Linux only wins by speed (its window is ~µs; NARF's, under a 16-vCPU
    /// TCG storm, is ms). Cleared whenever the task blocks in any OTHER
    /// wait (`park_should_block`'s non-sigwait branches) — the signal that
    /// it left the sigwaitinfo loop — so a program that stops sigwaiting
    /// gets normal handler delivery back at its next blocking point.
    pub sigwait_reserve: AtomicU64,

    /// Distinguishes `waitid(2)` from `wait4(2)` for the blocking
    /// path: when set, the reap writes a `siginfo_t` to
    /// `wait_child_status_ptr` and the syscall returns 0 rather than
    /// writing a wstatus `int` and returning the reaped pid.
    pub wait_child_is_waitid: AtomicBool,

    /// `options` argument forwarded from `sys_wait4`/`sys_waitid` for
    /// the blocking path. Carries WUNTRACED/WCONTINUED so the poll
    /// loop's reap check can also collect job-control stop/continue
    /// notifications, not just exits.
    pub wait_child_options: AtomicU32,

    /// Set by `sys_read` when a blocking read on the console fd finds the
    /// input ring empty: instead of the 1ms re-poll used for pipes, the
    /// task parks on the serial/keyboard IRQ's `BYTE_RING_WAKER`. The poll
    /// routine registers `cx.waker()` there and returns `Pending` WITHOUT a
    /// wake-by-ref, so the task truly idles (and the executor can halt)
    /// until a keystroke arrives — no busy-poll. Cleared by the poll once
    /// bytes are available, and the read re-executes (RIP was rewound).
    pub console_read_pending: AtomicBool,

    /// The tty id (`FileOps::tty_id`) of the console fd that set
    /// `console_read_pending`, 0 when unknown. The park re-checks only that
    /// tty's input, so a VT reader does not spin on queued serial bytes
    /// meant for `ttyS0`, nor a `ttyS0` reader on key presses.
    pub console_read_tty: AtomicU32,
    /// How often that tty had been hung up before the read looked at it. The
    /// park ends when it is hung up again.
    pub console_read_hangups: AtomicU32,

    /// Absolute monotonic-ns deadline of an *in-flight* `epoll_wait`/`poll`
    /// call, or `0` when no such call is parked. `u64::MAX` is never stored
    /// (infinite-timeout waits leave this `0`).
    ///
    /// Distinct from `sleep_deadline_ns`, which is the scheduler's wake
    /// signal and is CLEARED by `UserTaskFuture::poll` the moment the
    /// deadline expires. `epoll_wait`/`poll` RIP-rewind and RE-EXECUTE on
    /// every wake (to re-check fd readiness), so they cannot recover their
    /// original deadline from the cleared `sleep_deadline_ns` — they would
    /// recompute a fresh `now + timeout` each wake and re-arm forever (a
    /// pure-timeout `epoll_wait` that should return 0 never would). This
    /// field is owned by the syscall handler: set on the FIRST entry of a
    /// finite-timeout wait, reused verbatim across re-executions, and
    /// cleared on return. The scheduler never touches it, so a fresh call
    /// after an unrelated `sleep(2)` can't inherit a stale deadline.
    pub blocking_deadline_ns: AtomicU64,

    /// Absolute monotonic-ns deadline of a socket wait bounded by
    /// SO_RCVTIMEO / SO_SNDTIMEO (`sock_rcvtimeo` / `sock_sndtimeo`), kept
    /// across the RIP-rewind re-executions of the parked recv/send/accept.
    /// Paired with `sock_timeo_key`, which identifies the call (syscall
    /// return address + socket). The socket handlers TAKE both on entry and
    /// store them again only when they park, so a completed call never
    /// leaves a deadline behind for the next one.
    pub sock_timeo_deadline_ns: AtomicU64,
    pub sock_timeo_key: AtomicU64,
    /// Bytes a blocking stream send (or an MSG_WAITALL receive) had already
    /// moved when it parked, kept across its RIP-rewind re-executions so the
    /// call resumes where it stopped and returns the full count, as Linux's
    /// in-kernel wait loop does. Keyed like `sock_timeo_key`; taken on entry.
    pub sock_progress_done: AtomicU64,
    pub sock_progress_key: AtomicU64,
    /// The last wake of senders before this task's datagram or netlink send
    /// that found no room (`SendRoom::note_failed_send`), taken when it goes to
    /// sleep for that. 0 = none.
    pub send_failed_after_wake: AtomicU64,

    /// Fd (+1) of a FIFO `open()` that has installed its per-open
    /// [`crate::fifo` handle] and is now BLOCKED waiting for the peer
    /// direction to open (O_RDONLY without a writer, or O_WRONLY without a
    /// reader). `0` = no such open in flight.
    ///
    /// A FIFO open's peer-rendezvous is Linux-blocking, and the park (like
    /// `read`'s) RIP-rewinds and RE-EXECUTES the `open` syscall. Re-running
    /// the whole open would resolve the path and install a SECOND fd on every
    /// wake — and, worse, drop the first handle's open count (so the peer it
    /// is waiting for could never observe it). This slot makes the re-entry
    /// idempotent: the handle is installed ONCE on the first entry (its open
    /// count then persists across the park, which is exactly what the peer
    /// waits on), the fd is stashed here, and each re-execution merely
    /// re-checks the peer count against the already-installed fd rather than
    /// re-opening. Cleared (and the fd returned) once the peer appears.
    pub fifo_open_pending_fd: AtomicU64,

    /// True while an in-flight syscall has parked via `own_stack_block`
    /// (every blocking park funnels through it). Together with an exit-trap
    /// RIP still rewound to the syscall instruction, this identifies a
    /// syscall that will RESTART rather than one that completed — the
    /// distinction Linux's `handle_signal` needs: delivering a caught
    /// signal over a restart-pending frame must complete the syscall as
    /// `-EINTR` unless SA_RESTART (for a restartable syscall) keeps the
    /// rewind. RIP arithmetic alone can't tell — execve and sigreturn also
    /// leave exit-RIP ≠ entry-RIP. Cleared when the syscall completes
    /// (exit-trap sees RIP == entry) or when a delivery converts it.
    pub syscall_parked_restarting: AtomicBool,
    /// Which Linux restart errno a restart-pending park stands for, as one of
    /// the `SYSCALL_RESTART_*` constants. `SYSCALL_RESTART_SYS` (0) is the
    /// `-ERESTARTSYS` default the syscall-number table refines; a park that
    /// means `-ERESTARTNOINTR` (FUTEX_LOCK_PI) or `-ERESTART_RESTARTBLOCK`
    /// (a timed FUTEX_WAIT) stores its kind after `own_stack_block`, which
    /// resets it to the default on entry so it never outlives one park.
    pub syscall_restart_kind: AtomicU32,
    /// AArch64: the return address of the `svc` whose call parked and waits to
    /// run again, while its tracer has seen its entry and not its exit; 0
    /// otherwise. The `svc` that comes back there is that call, not a new one
    /// (the frame takes `syscall_parked_restarting` before it runs again).
    #[cfg(target_arch = "aarch64")]
    pub ptrace_reissue_pc: AtomicU64,
    /// The system call that the task is in, plus 1, if its entry made a
    /// tracepoint event and its exit did not yet (`crate::task_events`).
    pub(crate) traced_call: AtomicU32,
    /// The same of the task that made this one, for the child's own return.
    pub(crate) traced_fork: AtomicU32,
    /// Scheduler-owned wake handle retained for this task's lifetime.
    ///
    /// Wait-specific registries still provide precise readiness routing, but
    /// none is continuously installed: a signal can race the interval between
    /// one park being consumed and the next wait site arming its waker. Linux
    /// closes that interval through `task_struct`'s permanent scheduler state
    /// (`try_to_wake_up`). Keeping the executor waker beside the task gives
    /// NARF the same durable fallback without scanning run queues.
    scheduler_waker: narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>>,
    /// Precise interruptible-wait handle; reused across parks without a
    /// task-id-indexed allocation. A signal takes it before invoking it.
    pub(crate) signal_waker: narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>>,
    /// Single-word futex storage. Reuse requires unique Arc ownership, so a
    /// delayed dequeued waker can never observe a new wait in the old record.
    pub(crate) futex_wait_cache:
        narf_lib::sync::IrqSafeSpinLock<Option<alloc::sync::Arc<crate::handlers::FutexQ>>>,
    /// Timer-wheel timeout for coarse park backstops (the console
    /// byte-waker fallback), created on first use.
    pub coarse_timeout:
        narf_lib::sync::IrqSafeSpinLock<Option<narf_scheduler::narf_time::timer::TimeoutHandle>>,
    /// `restart_block` of a timed FUTEX_WAIT interrupted by a signal: the
    /// word it waited on and its ABSOLUTE expiry, on the clock that the
    /// operation names. Linux restarts such a wait through
    /// `futex_wait_restart` with the stored expiry, so the re-executed
    /// FUTEX_WAIT on the same word reuses it rather than re-reading a
    /// relative timeout. Zero uaddr = no restart pending.
    pub futex_restart_uaddr: AtomicU64,
    pub futex_restart_expires_ns: AtomicU64,
    /// `restart_block` of a RELATIVE nanosleep / clock_nanosleep a signal
    /// interrupted (`hrtimer_nanosleep_restart`): the request pointer that
    /// identifies the call and its ABSOLUTE monotonic expiry. When no handler
    /// runs, the re-executed sleep resumes to that expiry instead of
    /// re-reading the relative request and sleeping it again in full. Zero
    /// request = no restart pending.
    pub nanosleep_restart_req: AtomicU64,
    pub nanosleep_restart_deadline_ns: AtomicU64,
    /// The `timespec *` of an in-flight ppoll with a non-zero timeout, kept
    /// across its re-executions so whichever path completes the call can
    /// write the remaining time back (`poll_select_finish`), including a
    /// signal delivery that turns the parked call into -EINTR. Zero = none.
    pub ppoll_timeout_ptr: AtomicU64,
    /// The `pollfd` array of a parked poll or ppoll, for the signal delivery
    /// that ends the call as -EINTR: its `revents` go back as 0. Zero = none.
    pub poll_fds_ptr: AtomicU64,
    /// True while a handler-driven futex wait (`futex_block`) has entries
    /// queued, so a teardown that never lets the handler unqueue them
    /// sweeps them instead (`futex_drop_task_waiters`).
    pub futex_block_active: AtomicBool,

    // ── stall-watchdog diagnostics ──────────────────────────────────
    /// Monotonic count of park-condition re-checks: bumped on every
    /// `park_should_block` pass (own-stack park loop) and every
    /// deadline-branch pass of `UserTaskFuture::poll` (longjmp parks).
    ///
    /// NOT bumped by `own_stack_wait_child` — a task parked in a blocking
    /// wait4/waitid (or a ppoll misrouted there by a stale
    /// `wait_child_pending`) shows a FROZEN counter even while healthy,
    /// because that loop re-checks only on child-exit/signal wakes and
    /// arms no wheel backstop. The stranded-poll report's `waitchild`
    /// field is the discriminator.
    ///
    /// This is the signal that distinguishes the two ways a task can sit
    /// parked forever. A HEALTHY parked task re-checks its condition on the
    /// ~10 ms lost-wake backstop (infinite parks and io-parks both arm it),
    /// so this counter climbs ~100/s even while the task never runs a user
    /// instruction and accumulates no /proc CPU time. A counter that is
    /// FROZEN while `parked_in_syscall` stays true means the task is never
    /// re-polled at all — its backstop registration or executor wake was
    /// lost — which no CPU-time metric can distinguish from ordinary idle.
    pub dbg_park_checks: AtomicU64,
    /// The fd set of an in-flight blocking `poll`/`ppoll` park, recorded at
    /// park time so the stall watchdog can re-run the readiness scan for a
    /// wedged poller (the poll twin of `epoll_wait_fd`): each slot is
    /// `((events as u64) << 32) | (fd as u32 as u64 + 1)`, zero = empty.
    /// Only the first [`POLL_WAIT_RECORD_MAX`] entries are recorded;
    /// `poll_wait_nfds` carries the true set size. Cleared on every
    /// `poll_common` return path.
    pub poll_wait_fds: [AtomicU64; POLL_WAIT_RECORD_MAX],
    /// True nfds of the recorded in-flight poll park (may exceed the
    /// recorded window above), or 0 when no blocking poll is parked.
    pub poll_wait_nfds: AtomicU32,
    /// Monotonic count of readiness scans this task's own blocking `poll`
    /// park has run (`poll_common`'s pre-park `poll_scan`).
    ///
    /// This is the progress signal `dbg_park_checks` cannot give for a
    /// poll waiter. Both a healthy poller and a wedged one show a CLIMBING
    /// `dbg_park_checks`, because an io-park re-executes its syscall on
    /// every ~10 ms backstop wake and each re-execution parks again — so
    /// "the counter moves" says only that the task is being reconsidered,
    /// not that it is re-asking the readiness question.
    ///
    /// Comparing this against the watchdog's own scan splits the two
    /// remaining hypotheses cleanly. If it ADVANCES while the watchdog
    /// still sees a ready fd, the task IS re-scanning and `poll_scan`
    /// disagrees with the watchdog about the same fd — a readiness-oracle
    /// bug. If it is FROZEN, the syscall is never re-executed at all — a
    /// wake/executor bug. They need opposite fixes.
    pub dbg_poll_scans: AtomicU64,
    /// Two-sample latch for the stranded-poller report: `dbg_poll_scans + 1`
    /// as of the previous watchdog sighting of this task with a ready fd,
    /// or 0 when unlatched.
    ///
    /// A single sample cannot tell a strand from a healthy poller.
    /// `parked_in_syscall` is set before the park but cleared only at
    /// syscall EXIT, so a task cycling park → wake → re-execute → scan →
    /// park reads as "parked" for its entire blocking poll — and its
    /// `dbg_park_checks` climbs the whole time. Sampling a ready fd in that
    /// window reports a working compositor as stranded.
    ///
    /// The latch closes it: a candidate must be seen twice with `scans`
    /// UNCHANGED. A healthy poller re-scans within one ~10 ms backstop, so
    /// a full watchdog interval with a ready fd and no scan means the
    /// syscall genuinely never re-executes.
    pub dbg_poll_strand_latch: AtomicU64,
    /// LIFO metadata for nested userspace signal handlers. Signal delivery
    /// and `rt_sigreturn` both execute on this task, so keeping the stack in
    /// its stable context avoids a global lock + task-id B-tree lookup on
    /// every handled signal. The vector retains capacity between handlers and
    /// is reclaimed with the task.
    pub(crate) sigreturn_stack: UnsafeCell<alloc::vec::Vec<crate::handlers::SigReturnRecord>>,
}

/// Recorded-fd window for [`UserTaskCtx::poll_wait_fds`]. Qt/glib main
/// loops poll a handful of fds; 16 covers every set seen in a Plasma
/// session while keeping the ctx growth bounded.
pub const POLL_WAIT_RECORD_MAX: usize = 16;

/// Whether parked tasks should record their polled fd set for the stall
/// watchdog's strand detector. Off by default — see `record_poll_wait`.
static POLL_WAIT_RECORDING: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Enable the diagnostic recording above. Called by the stall watchdog.
pub fn enable_poll_wait_recording() {
    POLL_WAIT_RECORDING.store(true, Ordering::Release);
}

#[inline]
pub fn poll_wait_recording_enabled() -> bool {
    POLL_WAIT_RECORDING.load(Ordering::Relaxed)
}

// SAFETY: cells are accessed only from the polling routine and
// from the trap handler. Both run on the same CPU at any point in
// time (single-CPU cooperative); the trap handler runs to
// completion before the polling routine continues. SMP support
// will require a per-CPU slot rather than a global static.
unsafe impl Sync for UserTaskCtx {}

impl Default for UserTaskCtx {
    fn default() -> Self {
        Self::new()
    }
}

/// Syscall-number slot of a frame parked outside any syscall (an exception
/// or interrupt from user mode): Linux's -1, which `/proc/<pid>/syscall`
/// prints as `-1 <sp> <pc>`.
pub const NOT_IN_SYSCALL: u64 = u64::MAX;

/// Syscall number + six arguments from a parked task's saved registers (see
/// [`UserTaskCtx::blocked_syscall`] for the layouts). `top` is the task's own
/// kernel stack top, or 0; `state` is its longjmp-model [`UserState`] buffer.
///
/// # Safety
/// A non-zero `top` must be a live kernel stack top whose topmost frame is
/// the task's user trap snapshot; `state` must point at a readable
/// `UserState`-sized buffer.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn saved_syscall_regs(top: u64, state: *const u8) -> Option<[u64; 9]> {
    use narf_arch::x86_64::trap_frame::TrapFrame;
    use narf_arch::x86_64::user_mode::UserState as X86State;
    if top != 0 {
        // SAFETY: the caller's contract; the words below `top` are on the
        // task's kernel stack.
        let last = unsafe { core::ptr::read_volatile((top - 8) as *const u64) };
        if last & 3 == 3 && last <= 0xffff {
            // A TrapFrame ends at `top` (its last word is SS): `int 0x80`, or
            // an exception or interrupt taken from user mode.
            let f = top - core::mem::size_of::<TrapFrame>() as u64;
            // SAFETY: as above.
            let t = unsafe { core::ptr::read_volatile(f as *const TrapFrame) };
            if t.vector != 0x80 {
                // Parked outside any syscall — a page fault waiting for a
                // read, say. Linux's `syscall_get_nr` is -1 there (orig_ax),
                // and `task_current_syscall` reports only SP and PC; the
                // user's rax is not a syscall number.
                return Some([NOT_IN_SYSCALL, 0, 0, 0, 0, 0, 0, t.rsp, t.rip]);
            }
            // `int 0x80` is always an i386 call (Linux `syscall_get_nr` /
            // `syscall_get_arguments` under TS_COMPAT): eax, then ebx, ecx,
            // edx, esi, edi, ebp, each its low 32 bits.
            let low = |r: u64| u64::from(r as u32);
            return Some([
                low(t.rax),
                low(t.rbx),
                low(t.rcx),
                low(t.rdx),
                low(t.rsi),
                low(t.rdi),
                low(t.rbp),
                t.rsp,
                t.rip,
            ]);
        }
        // `syscall`: UserState below the 16-byte domain snapshot and
        // eight zeroed bytes of ABI-alignment padding.
        let f = top - 24 - core::mem::size_of::<X86State>() as u64;
        // SAFETY: as above.
        let st = unsafe { core::ptr::read_volatile(f as *const X86State) };
        return (st.valid == 1).then_some([
            st.rax, st.rdi, st.rsi, st.rdx, st.r10, st.r8, st.r9, st.rsp, st.rip,
        ]);
    }
    // SAFETY: the caller's contract on `state`.
    let st = unsafe { core::ptr::read_volatile(state as *const X86State) };
    (st.valid != 0).then_some([
        st.rax, st.rdi, st.rsi, st.rdx, st.r10, st.r8, st.r9, st.rsp, st.rip,
    ])
}

/// aarch64 counterpart of the x86_64 decoder above.
///
/// # Safety
/// As for the x86_64 version.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn saved_syscall_regs(top: u64, state: *const u8) -> Option<[u64; 9]> {
    use narf_arch::aarch64::trap_frame::TrapFrame;
    use narf_arch::aarch64::user_mode::UserState as A64State;
    if top != 0 {
        let f = top - core::mem::size_of::<TrapFrame>() as u64;
        // SAFETY: the caller's contract; the frame is on the task's stack.
        let t = unsafe { core::ptr::read_volatile(f as *const TrapFrame) };
        return Some([t.x8, t.x0, t.x1, t.x2, t.x3, t.x4, t.x5, t.sp_el0, t.elr]);
    }
    // SAFETY: the caller's contract on `state`.
    let st = unsafe { core::ptr::read_volatile(state as *const A64State) };
    (st.valid != 0).then_some([
        st.x[8], st.x[0], st.x[1], st.x[2], st.x[3], st.x[4], st.x[5], st.sp, st.pc,
    ])
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) unsafe fn saved_syscall_regs(_top: u64, _state: *const u8) -> Option<[u64; 9]> {
    None
}

impl UserTaskCtx {
    /// A task can park again on the same fd even within one epoll_wait.
    /// Reset the diagnostic count before publishing each new park.
    pub(crate) fn record_epoll_park(&self, epfd: u32) {
        self.dbg_epoll_ready_samples.store(0, Ordering::Relaxed);
        self.epoll_wait_fd
            .store(u64::from(epfd) + 1, Ordering::Release);
    }

    /// Publish the task's stable executor waker. The underlying WakeCell stays
    /// the same across queue migration, so dispatches after the first normally
    /// perform only the `will_wake` comparison.
    pub(crate) fn install_scheduler_waker(&self, waker: &core::task::Waker) {
        let mut installed = self.scheduler_waker.lock();
        if !installed
            .as_ref()
            .is_some_and(|current| current.will_wake(waker))
        {
            *installed = Some(waker.clone());
        }
    }

    /// Clone the lifetime-stable scheduler wake handle, if the task has been
    /// dispatched at least once. Callers invoke it after dropping this lock so
    /// raw-waker placement cannot re-enter while the task context is locked.
    pub(crate) fn scheduler_waker(&self) -> Option<core::task::Waker> {
        self.scheduler_waker.lock().as_ref().cloned()
    }

    /// The syscall this task is blocked in: its NARF syscall id, then its six
    /// arguments — Linux `task_current_syscall()`, which decodes a blocked
    /// task's saved registers on demand rather than recording every entry.
    ///
    /// `None` unless the task is parked in a syscall. A parked syscall
    /// re-executes on wake, so its saved registers still hold the number
    /// (x86_64 `rax`, aarch64 `x8`) and the six arguments. Where they are
    /// depends on how the task entered and parked, exactly like Linux's
    /// `task_pt_regs()` (the register frame at the top of the task's kernel
    /// stack):
    ///
    /// - own-stack task, x86_64 `syscall`: the asm entry builds a
    ///   [`UserState`](narf_arch::x86_64::user_mode::UserState) at
    ///   `top - 24 - 152` (below a 16-byte domain snapshot and eight zeroed
    ///   bytes of ABI-alignment padding);
    /// - own-stack task, x86_64 `int 0x80`: the CPU and `common_trap` build a
    ///   [`TrapFrame`](narf_arch::x86_64::trap_frame::TrapFrame) ending at
    ///   `top`, whose last word is the user SS (RPL 3) — which is how the two
    ///   are told apart;
    /// - own-stack task, aarch64: the vector entry builds the 816-byte
    ///   [`TrapFrame`](narf_arch::aarch64::trap_frame::TrapFrame) at
    ///   `top - 816`;
    /// - no own stack (the longjmp model): the snapshot the trap path saved
    ///   into [`Self::state`].
    ///
    /// Like Linux, the parked flag is re-checked after the copy: a task that
    /// woke meanwhile may be rewriting its frame, and reads as not blocked.
    pub fn blocked_syscall(&self) -> Option<[u64; 7]> {
        self.blocked_syscall_frame()
            .map(|f| [f[0], f[1], f[2], f[3], f[4], f[5], f[6]])
    }

    /// [`Self::blocked_syscall`] plus the user stack pointer and the user PC
    /// (just past the syscall instruction): the whole
    /// `task_current_syscall()` result `/proc/<pid>/syscall` prints.
    pub fn blocked_syscall_frame(&self) -> Option<[u64; 9]> {
        if !self.parked_in_syscall.load(Ordering::Acquire) {
            return None;
        }
        let top = self.kernel_stack_top.load(Ordering::Acquire);
        // SAFETY: `top` is this task's own kernel stack top, recorded on its
        // stack by `record_kernel_stack_top`; while it is parked the frame
        // below it is its trap snapshot. `state` is the longjmp-model
        // snapshot. Volatile copies tolerate a concurrent rewrite by a task
        // that just woke, which the re-check below discards.
        let regs = unsafe { saved_syscall_regs(top, self.state.get() as *const u8) }?;
        if !self.parked_in_syscall.load(Ordering::Acquire) {
            return None;
        }
        let nr = if regs[0] == NOT_IN_SYSCALL {
            NOT_IN_SYSCALL
        } else {
            u64::from(crate::syscall::syscall_number(regs[0] as u32))
        };
        Some([
            nr, regs[1], regs[2], regs[3], regs[4], regs[5], regs[6], regs[7], regs[8],
        ])
    }

    /// Publish the polling future's pinned `UserProcess` (see `process`).
    fn publish_process(&self, process: &mut crate::UserProcess) {
        self.process.store(process, Ordering::Release);
    }

    /// Install `address_space` as the polling future's own reference after
    /// an own-stack exec, returning the one it replaces — the pre-exec space,
    /// which the caller drops once the new root is active. `None` when no
    /// future was published (a task not run by a `UserTaskFuture`).
    ///
    /// # Safety
    /// Only the task itself may call this, from its own exec on its own
    /// stack: its future is pinned in the task and is not being polled.
    pub(crate) unsafe fn replace_process_address_space(
        &self,
        address_space: alloc::sync::Arc<narf_memory::AddressSpace>,
    ) -> Option<alloc::sync::Arc<narf_memory::AddressSpace>> {
        let process = self.process.load(Ordering::Acquire);
        if process.is_null() {
            return None;
        }
        // SAFETY: caller contract — the pinned future outlives this call and
        // nothing else accesses its `process` while the task runs its exec.
        Some(core::mem::replace(
            unsafe { &mut (*process).address_space },
            address_space,
        ))
    }

    /// Forget every wait the task was in. An exec by another thread runs its
    /// image on the leader's task, which was killed in whatever call it was
    /// in; a deadline or restart left over from that must not be taken up by
    /// the new program's first call of the same kind.
    ///
    /// The timer slack is the calling thread's (`exec_adopt_thread`).
    ///
    /// # Safety
    /// Only the task itself may call this, on its own stack, with no wait in
    /// progress.
    pub(crate) unsafe fn reset_waits_for_exec(&self) {
        // Zeroed atomics first, in the order of the struct.
        for field in [
            &self.sleep_deadline_ns,
            &self.select_slack_ns,
            &self.select_slack_deadline_ns,
            &self.sleep_clock_expires_ns,
            &self.sleep_clock_mono_ns,
            &self.vfork_wait_child,
            &self.sem_wait_ipc_ns,
            &self.sem_wait_id,
            &self.epoll_park_gen,
            &self.signal_park_gen,
            &self.epoll_wait_fd,
            &self.futex_uaddr,
            &self.futex_namespace,
            &self.futex_park_gen,
            &self.wait_child_want_pgid,
            &self.wait_child_status_ptr,
            &self.wait_child_rusage_ptr,
            &self.sigwait_set,
            &self.sigwait_reserve,
            &self.blocking_deadline_ns,
            &self.sock_timeo_deadline_ns,
            &self.sock_timeo_key,
            &self.sock_progress_done,
            &self.sock_progress_key,
            &self.send_failed_after_wake,
            &self.fifo_open_pending_fd,
            &self.futex_restart_uaddr,
            &self.futex_restart_expires_ns,
            &self.nanosleep_restart_req,
            &self.nanosleep_restart_deadline_ns,
            &self.ppoll_timeout_ptr,
            &self.poll_fds_ptr,
        ] {
            field.store(0, Ordering::Release);
        }
        for field in [
            &self.sleep_alarm,
            &self.net_io_wait,
            &self.durable_io_wait,
            &self.sem_wait_pending,
            &self.sem_wait_record,
            &self.msg_wait_pending,
            &self.wait_child_pending,
            &self.sigwait_interrupted,
            &self.wait_child_is_waitid,
            &self.console_read_pending,
            &self.syscall_parked_restarting,
            &self.futex_block_active,
        ] {
            field.store(false, Ordering::Release);
        }
        self.wait_child_want_pid.store(0, Ordering::Release);
        self.wait_child_options.store(0, Ordering::Release);
        self.console_read_tty.store(0, Ordering::Release);
        self.flock_key.store(0, Ordering::Release);
        self.syscall_restart_kind
            .store(SYSCALL_RESTART_SYS, Ordering::Release);
        self.pending_fs_base.store(u64::MAX, Ordering::Release);
        self.poll_wait_nfds.store(0, Ordering::Release);
        for fd in &self.poll_wait_fds {
            fd.store(0, Ordering::Release);
        }
        crate::epoll::detach_task_wait_node(&self.epoll_wait_node);
        // SAFETY: caller contract — only signal delivery and sigreturn of this
        // same task touch the stack.
        unsafe { (*self.sigreturn_stack.get()).clear() };
        // The signals it adopted are looked at on the first return to user
        // mode.
        self.signal_delivery_notified.store(true, Ordering::Release);
        self.sigpending.store(true, Ordering::Release);
    }

    /// Record this task's kernel stack top the first time its future runs on
    /// it (the stack never moves for the task's lifetime). 0 = no own stack.
    fn record_kernel_stack_top(&self) {
        if self.kernel_stack_top.load(Ordering::Relaxed) == 0 {
            self.kernel_stack_top.store(
                narf_scheduler::stackful::current_stackful_stack_top(),
                Ordering::Release,
            );
        }
    }

    /// This task's timer slack in ns (`current->timer_slack_ns`).
    #[inline]
    pub fn timer_slack(&self) -> u64 {
        self.timer_slack_ns.load(Ordering::Relaxed)
    }

    /// Record that a `poll` / `select` / `epoll_wait` timeout parks until
    /// `deadline_ns`: its slack is `select_estimate_accuracy` of the time
    /// left (`fs/select.c`), not the bare task slack. `nice` is the task's.
    pub fn note_select_timeout(&self, deadline_ns: u64, now_ns: u64, nice: i32) {
        let slack = crate::timer_slack::select_estimate_accuracy(
            deadline_ns.saturating_sub(now_ns),
            nice,
            self.timer_slack(),
        );
        self.select_slack_ns.store(slack, Ordering::Relaxed);
        self.select_slack_deadline_ns
            .store(deadline_ns, Ordering::Release);
    }

    /// The hrtimer slack for a park ending at `deadline_ns`.
    #[inline]
    pub fn park_slack(&self, deadline_ns: u64) -> u64 {
        if deadline_ns != 0 && self.select_slack_deadline_ns.load(Ordering::Acquire) == deadline_ns
        {
            self.select_slack_ns.load(Ordering::Relaxed)
        } else {
            self.timer_slack()
        }
    }

    /// Whether a park that [`park_timer_target`] puts on `clock` is a sleep on
    /// that clock's alarm clock.
    fn park_is_alarm(&self, clock: narf_scheduler::narf_time::hrtimer::ClockId) -> bool {
        clock != narf_scheduler::narf_time::hrtimer::ClockId::Monotonic
            && self.sleep_alarm.load(Ordering::Acquire)
    }

    /// Construct a fresh context with all state zeroed.
    pub fn new() -> Self {
        Self {
            state: UnsafeCell::new(UserState::default()),
            arch_jmp_buf: UnsafeCell::new([0; 8]),
            exit_reason: UnsafeCell::new(0),
            sleep_deadline_ns: AtomicU64::new(0),
            timer_slack_ns: AtomicU64::new(DEFAULT_TIMER_SLACK_NS),
            default_timer_slack_ns: AtomicU64::new(DEFAULT_TIMER_SLACK_NS),
            select_slack_ns: AtomicU64::new(0),
            select_slack_deadline_ns: AtomicU64::new(0),
            sleep_clock_expires_ns: AtomicU64::new(0),
            sleep_clock_mono_ns: AtomicU64::new(0),
            sleep_clock: AtomicU32::new(0),
            sleep_alarm: AtomicBool::new(false),
            net_io_wait: AtomicBool::new(false),
            durable_io_wait: AtomicBool::new(false),
            sem_wait_pending: AtomicBool::new(false),
            vfork_wait_child: AtomicU64::new(0),
            sem_wait_record: AtomicBool::new(false),
            sem_wait_ipc_ns: AtomicU64::new(0),
            sem_wait_id: AtomicU64::new(0),
            msg_wait_pending: AtomicBool::new(false),
            epoll_park_gen: AtomicU64::new(0),
            signal_park_gen: AtomicU64::new(0),
            signal_delivery_notified: AtomicBool::new(false),
            sigpending: AtomicBool::new(true),
            dbg_epoll_ready_samples: AtomicU8::new(0),
            epoll_wait_fd: AtomicU64::new(0),
            epoll_wait_node: crate::epoll::EpollWaitNode::new(),
            io_wait_node: alloc::boxed::Box::pin(narf_lib::readiness::WaitNode::new()),
            futex_uaddr: AtomicU64::new(0),
            futex_namespace: AtomicU64::new(0),
            futex_park_gen: AtomicU64::new(0),
            futex_val: AtomicU32::new(0),
            futex_park_seq: AtomicU64::new(0),
            futex_key_object: [AtomicU64::new(0), AtomicU64::new(0)],
            futex_key_addr: AtomicU64::new(0),
            futex_key_meta: AtomicU64::new(0),
            pending_exec: AtomicPtr::new(core::ptr::null_mut()),
            pending_fs_base: AtomicU64::new(u64::MAX),
            wait_child_pending: AtomicBool::new(false),
            wait_child_want_pid: AtomicI64::new(0),
            wait_child_want_pgid: AtomicU64::new(0),
            wait_child_status_ptr: AtomicU64::new(0),
            wait_child_rusage_ptr: AtomicU64::new(0),
            parked_in_syscall: core::sync::atomic::AtomicBool::new(false),
            in_syscall: core::sync::atomic::AtomicU32::new(0),
            park_site: core::sync::atomic::AtomicUsize::new(0),
            uninterruptible_parks: AtomicU64::new(0),
            sleeps_interruptible: core::sync::atomic::AtomicBool::new(false),
            yield_site: core::sync::atomic::AtomicUsize::new(0),
            kernel_stack_top: AtomicU64::new(0),
            entered_user: AtomicBool::new(false),
            process: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            flock_key: core::sync::atomic::AtomicUsize::new(0),
            sigwait_set: AtomicU64::new(0),
            sigwait_interrupted: core::sync::atomic::AtomicBool::new(false),
            sigwait_reserve: AtomicU64::new(0),
            wait_child_is_waitid: AtomicBool::new(false),
            wait_child_options: AtomicU32::new(0),
            console_read_pending: AtomicBool::new(false),
            console_read_tty: AtomicU32::new(0),
            console_read_hangups: AtomicU32::new(0),
            blocking_deadline_ns: AtomicU64::new(0),
            sock_timeo_deadline_ns: AtomicU64::new(0),
            sock_timeo_key: AtomicU64::new(0),
            sock_progress_done: AtomicU64::new(0),
            sock_progress_key: AtomicU64::new(0),
            send_failed_after_wake: AtomicU64::new(0),
            fifo_open_pending_fd: AtomicU64::new(0),
            syscall_parked_restarting: AtomicBool::new(false),
            syscall_restart_kind: AtomicU32::new(SYSCALL_RESTART_SYS),
            #[cfg(target_arch = "aarch64")]
            ptrace_reissue_pc: AtomicU64::new(0),
            traced_call: AtomicU32::new(0),
            traced_fork: AtomicU32::new(0),
            scheduler_waker: narf_lib::sync::IrqSafeSpinLock::new(None),
            signal_waker: narf_lib::sync::IrqSafeSpinLock::new(None),
            futex_wait_cache: narf_lib::sync::IrqSafeSpinLock::new(None),
            coarse_timeout: narf_lib::sync::IrqSafeSpinLock::new(None),
            futex_restart_uaddr: AtomicU64::new(0),
            futex_restart_expires_ns: AtomicU64::new(0),
            nanosleep_restart_req: AtomicU64::new(0),
            nanosleep_restart_deadline_ns: AtomicU64::new(0),
            ppoll_timeout_ptr: AtomicU64::new(0),
            poll_fds_ptr: AtomicU64::new(0),
            futex_block_active: AtomicBool::new(false),
            dbg_park_checks: AtomicU64::new(0),
            poll_wait_fds: [const { AtomicU64::new(0) }; POLL_WAIT_RECORD_MAX],
            poll_wait_nfds: AtomicU32::new(0),
            dbg_poll_scans: AtomicU64::new(0),
            dbg_poll_strand_latch: AtomicU64::new(0),
            sigreturn_stack: UnsafeCell::new(alloc::vec::Vec::new()),
        }
    }
}

impl Drop for UserTaskCtx {
    fn drop(&mut self) {
        // A fatal/forced task exit can bypass epoll_wait's ordinary return path.
        // Detach its task-owned node while waker destruction is still safely in
        // task teardown context.
        crate::epoll::detach_task_wait_node(&self.epoll_wait_node);
    }
}

impl core::fmt::Debug for UserTaskCtx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserTaskCtx").finish_non_exhaustive()
    }
}

// Sentinel values the trap handler stores into `exit_reason` and
// the polling routine reads. `0` is reserved for "not set" so a
// stale slot can't masquerade as a real exit.
pub const EXIT_REASON_YIELDED: u32 = 1;
pub const EXIT_REASON_EXITED: u32 = 2;
/// Set by `sys_execve` when the calling task is about to be
/// re-imaged with a freshly-loaded program. The polling routine
/// reads `pending_exec`, swaps `process.address_space` /
/// `process.entry` / `process.stack_top` to the new image's
/// values, transitions back to `TaskState::Initial`, and re-
/// enters user mode at the new entry point. The task's id, fd
/// table, brk top, signal handler table, and per-pid bookkeeping
/// are all preserved (POSIX execve(2)).
pub const EXIT_REASON_EXECVE: u32 = 3;

/// Body of an `execve` request handed from the syscall handler
/// to the polling routine. Heap-allocated and stored in
/// `UserTaskCtx::pending_exec` as a raw pointer; the polling
/// routine takes ownership via `Box::from_raw` after the longjmp
/// returns. Owns its own `Arc<AddressSpace>` so the new AS
/// stays alive across the brief window between syscall handler
/// completion and polling-routine swap.
#[derive(Debug)]
pub struct ExecRequest {
    pub new_as: alloc::sync::Arc<narf_memory::AddressSpace>,
    pub entry: u64,
    pub stack_top: u64,
    pub fs_base: Option<u64>,
    /// The new image is ELF32 (`UserProcess::ia32`): enter it in
    /// compatibility mode.
    pub ia32: bool,
}

/// Per-CPU in-flight-task slot. The polling routine on each CPU
/// populates its own cell before transitioning to user mode; the trap
/// handler — which always runs on the *same* CPU as the task that
/// trapped — consults its own cell to find the calling task's
/// `UserTaskCtx`. With user tasks able to run on multiple CPUs
/// concurrently, this MUST be per-CPU: a single global slot would let
/// one CPU's poller clobber another's in-flight pointer.
static CURRENT: [AtomicPtr<UserTaskCtx>; narf_lib::percpu::MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const NULL: AtomicPtr<UserTaskCtx> = AtomicPtr::new(core::ptr::null_mut());
    [NULL; narf_lib::percpu::MAX_CPUS]
};

/// This CPU's in-flight-task cell.
#[inline]
fn current_slot() -> &'static AtomicPtr<UserTaskCtx> {
    &CURRENT[narf_lib::percpu::current_cpu()]
}

pub fn install_current(ctx: *mut UserTaskCtx) {
    current_slot().store(ctx, Ordering::Release);
}

/// Publish the refcounted task object in the scheduler's own stack context.
/// Unlike the per-CPU `CURRENT` compatibility slot, this follows direct
/// kernel-switch resume and CPU migration with the `KernelTask` itself.
fn publish_current_task(task: &alloc::sync::Arc<crate::task::Task>) {
    let ptr = alloc::sync::Arc::as_ptr(task) as *mut crate::task::Task;
    // SAFETY: `UserTaskFuture` owns `task` for the entire lifetime of the
    // enclosing stackful KernelTask, exactly the lifetime required by the
    // scheduler's opaque-context slot.
    unsafe { narf_scheduler::stackful::set_current_user_context(ptr.cast()) };
}

/// The user registers of the running task as it entered the kernel (Linux
/// `task_pt_regs(current)`), for an interrupt or NMI handler that interrupted
/// the kernel with its stack pointer at `sp`. `None` for a kernel task, for one
/// that has not been in user mode, and while `sp` says that the entry is still
/// saving the registers or already restoring them (`perf_get_regs_user`,
/// `arch/x86/kernel/perf_regs.c`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn interrupted_task_user_regs(sp: u64) -> Option<narf_interrupts::InterruptedUserState> {
    let task = current_task_owner_ptr();
    if task.is_null() {
        return None;
    }
    // SAFETY: the running task's own object, which its stack keeps alive, and
    // the interrupted task cannot go while this handler runs.
    let task = unsafe { &*task };
    if task.tid != narf_scheduler::current_task_id().raw()
        || !task.uctx.entered_user.load(Ordering::Acquire)
    {
        return None;
    }
    let top = task.uctx.kernel_stack_top.load(Ordering::Acquire);
    if top == 0 {
        return None;
    }
    // SAFETY: `top` is the top of the running task's own, mapped stack, and the
    // task has gone to user mode from there.
    unsafe { user_regs_below(top, sp) }
}

/// The user registers that the entry on the kernel stack that ends at `top`
/// saved, unless the interrupted stack pointer `sp` lies among them.
///
/// # Safety
/// `top` is the top of a mapped kernel stack of the running task that has one
/// of the frames of [`UserTaskCtx::blocked_syscall`] there.
#[cfg(target_arch = "x86_64")]
unsafe fn user_regs_below(top: u64, sp: u64) -> Option<narf_interrupts::InterruptedUserState> {
    use narf_arch::x86_64::segments::{USER_CS, USER_DS};
    use narf_arch::x86_64::trap_frame::TrapFrame;
    use narf_arch::x86_64::user_mode::UserState as X86State;
    const FLAGS_IF: u64 = 1 << 9;
    // Linux's entry code puts -ENOSYS in `pt_regs.ax` until the call returns
    // (`PUSH_AND_CLEAR_REGS rax=$-ENOSYS`, `do_int80_emulation`).
    const AX_IN_SYSCALL: u64 = (-38_i64) as u64;
    let saved_at = |size: usize| {
        let at = top - size as u64;
        (sp <= at || sp > top).then_some(at)
    };
    let mut regs = [0; 34];
    // SAFETY: the caller's contract. SYSCALL entries leave a zero word here and
    // a trap frame its SS.
    let last = unsafe { core::ptr::read_volatile((top - 8) as *const u64) };
    let (ip, user_sp) = if last & 3 == 3 && last <= 0xffff {
        let at = saved_at(core::mem::size_of::<TrapFrame>())?;
        // SAFETY: a trap frame ends at `top`.
        let t = unsafe { core::ptr::read_volatile(at as *const TrapFrame) };
        if t.cs & 3 != 3 {
            return None;
        }
        let ax = if t.vector == 0x80 {
            AX_IN_SYSCALL
        } else {
            t.rax
        };
        regs[..20].copy_from_slice(&[
            ax, t.rbx, t.rcx, t.rdx, t.rsi, t.rdi, t.rbp, t.rsp, t.rip, t.rflags, t.cs, t.ss, t.r8,
            t.r9, t.r10, t.r11, t.r12, t.r13, t.r14, t.r15,
        ]);
        (t.rip, t.rsp)
    } else {
        let at = saved_at(24 + core::mem::size_of::<X86State>())?;
        // SAFETY: a SYSCALL entry's snapshot starts there.
        let s = unsafe { core::ptr::read_volatile(at as *const X86State) };
        if !matches!(s.valid, 1 | 2) || s.rflags & FLAGS_IF == 0 {
            return None;
        }
        // SYSCALL leaves the user's RIP in RCX and its RFLAGS in R11.
        regs[..20].copy_from_slice(&[
            AX_IN_SYSCALL,
            s.rbx,
            s.rip,
            s.rdx,
            s.rsi,
            s.rdi,
            s.rbp,
            s.rsp,
            s.rip,
            s.rflags,
            u64::from(USER_CS),
            u64::from(USER_DS),
            s.r8,
            s.r9,
            s.r10,
            s.rflags,
            s.r12,
            s.r13,
            s.r14,
            s.r15,
        ]);
        (s.rip, s.rsp)
    };
    Some(narf_interrupts::InterruptedUserState {
        user: true,
        abi: 1,
        ip,
        sp: user_sp,
        regs,
    })
}

/// aarch64 counterpart of the x86_64 decoder above.
///
/// # Safety
/// As for the x86_64 version.
#[cfg(target_arch = "aarch64")]
unsafe fn user_regs_below(top: u64, sp: u64) -> Option<narf_interrupts::InterruptedUserState> {
    use narf_arch::aarch64::trap_frame::TrapFrame;
    let at = top - core::mem::size_of::<TrapFrame>() as u64;
    if sp > at && sp <= top {
        return None;
    }
    // SAFETY: the caller's contract; the vector entry's frame ends at `top`.
    let t = unsafe { core::ptr::read_volatile(at as *const TrapFrame) };
    if t.spsr & 0xF != 0 {
        return None;
    }
    let regs = [
        t.x0, t.x1, t.x2, t.x3, t.x4, t.x5, t.x6, t.x7, t.x8, t.x9, t.x10, t.x11, t.x12, t.x13,
        t.x14, t.x15, t.x16, t.x17, t.x18, t.x19, t.x20, t.x21, t.x22, t.x23, t.x24, t.x25, t.x26,
        t.x27, t.x28, t.x29, t.x30, t.sp_el0, t.elr, t.spsr,
    ];
    Some(narf_interrupts::InterruptedUserState {
        user: true,
        abi: 1,
        ip: t.elr,
        sp: t.sp_el0,
        regs,
    })
}

#[inline]
fn current_task_owner_ptr() -> *const crate::task::Task {
    narf_scheduler::stackful::current_user_context().cast()
}

/// Borrow the current task on its pinned kernel continuation. Unlike
/// current_task_owner this performs no Arc increment/decrement. The borrow
/// cannot escape the callback or be used to create a reference with static
/// lifetime. Current-user-context publication follows direct resume/migration.
#[cfg(feature = "native-ring")]
pub(crate) fn with_current_task_owner<R>(
    f: impl for<'a> FnOnce(&'a crate::task::Task) -> R,
) -> Option<R> {
    // Snapshot CPU-local identity with IRQs masked. The callback itself runs
    // with the caller's IRQ state restored. No shared preemption counter or
    // refcount is touched on this path.
    let ptr = narf_lib::sync::without_interrupts(|| {
        let ptr = current_task_owner_ptr();
        if ptr.is_null() {
            return ptr;
        }
        // SAFETY: IRQ masking prevents a task switch/migration while resolving
        // the current KernelTask and checking its owner against scheduler id.
        if unsafe { (*ptr).tid } == narf_scheduler::current_task_id().raw() {
            ptr
        } else {
            core::ptr::null()
        }
    });
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the current KernelTask's future pins Arc<Task> until this
    // continuation returns. After the snapshot, preemption/migration resumes
    // this same continuation with its owner retained. HRTB prevents escape.
    let task = unsafe { &*ptr };
    Some(f(task))
}

/// Clone the CURRENT stackful user task's owner without consulting the global
/// task registry. The future-held Arc proves the raw pointer remains live while
/// the scheduler publishes this task as current.
pub(crate) fn current_task_owner() -> Option<alloc::sync::Arc<crate::task::Task>> {
    let ptr = current_task_owner_ptr();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` came from Arc::as_ptr in `publish_current_task`, and the
    // current KernelTask's pinned future still owns a strong reference. Pair
    // increment_strong_count with from_raw to produce one ordinary clone.
    unsafe {
        alloc::sync::Arc::increment_strong_count(ptr);
        Some(alloc::sync::Arc::from_raw(ptr))
    }
}

pub fn clear_current() {
    current_slot().store(core::ptr::null_mut(), Ordering::Release);
}

// ── Per-task-own-stack FPU seam ─────────────────────────────────────
//
// In the own-stack model the user FPU (x87/SSE) is saved/restored across a
// kernel_switch by the SCHEDULER (`try_preempt_user`/`yield_current_stackful`),
// but the FPU area lives here in userspace (`UserTaskFuture::fpu`). The poll
// publishes a pointer to the in-flight task's FPU area in this CPU's slot; the
// scheduler drives FXSAVE/FXRSTOR through the installed hooks below.
#[cfg(target_arch = "x86_64")]
static CURRENT_FPU: [AtomicPtr<FpuArea>; narf_lib::percpu::MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const NULL: AtomicPtr<FpuArea> = AtomicPtr::new(core::ptr::null_mut());
    [NULL; narf_lib::percpu::MAX_CPUS]
};

#[cfg(target_arch = "x86_64")]
#[inline]
fn fpu_slot() -> &'static AtomicPtr<FpuArea> {
    &CURRENT_FPU[narf_lib::percpu::current_cpu()]
}

/// Publish this CPU's in-flight user-task FPU area (or null to clear).
/// Wired into `UserTaskFuture::poll`'s own-stack entry next.
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
#[inline]
fn publish_current_fpu(p: *mut FpuArea) {
    fpu_slot().store(p, Ordering::Release);
}

/// FXSAVE the running user task's FPU into its published area. Installed as the
/// scheduler's user-FPU save hook (own-stack model). No-op if unpublished.
#[cfg(target_arch = "x86_64")]
pub fn user_fpu_save_current() {
    let p = fpu_slot().load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: `p` is the in-flight task's FpuArea on this CPU (≥
        // FPU_AREA_SIZE, 64-aligned); CR4.OSFXSR/OSXSAVE set; the kernel is
        // soft-float so user XMM/x87/AVX is still live at the preempt/park point.
        unsafe {
            narf_arch::x86_64::xsave::fpu_save(p as *mut u8);
        }
    }
}

/// FXRSTOR the running user task's FPU from its published area. Installed as the
/// scheduler's user-FPU restore hook (own-stack model). No-op if unpublished.
#[cfg(target_arch = "x86_64")]
pub fn user_fpu_restore_current() {
    let p = fpu_slot().load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: as `user_fpu_save_current`.
        unsafe {
            narf_arch::x86_64::xsave::fpu_restore(p as *const u8);
        }
    }
}

/// Which pointer `current_user_task` should resolve the current `UserTaskCtx`
/// from. Split out from the pointer dereferences so the own-stack-vs-legacy
/// precedence is unit-testable without toggling the global own-stack latch or
/// per-CPU scheduler state (both shared across the concurrent kernel-test run).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CurrentTaskSource {
    /// No current user task on this CPU.
    None,
    /// Deref the scheduler-published owner `Task` (own-stack model).
    OwnerContext,
    /// Read the legacy per-CPU `CURRENT` cell (longjmp model / kernel tests).
    LegacyCell,
}

/// Own-stack model: the scheduler-published owner context is the ONLY sound
/// source. It is lifetime-coupled to the live `KernelTask` (its pinned
/// `UserTaskFuture` owns the `Arc<Task>`) and follows direct kernel_switch
/// resume + CPU migration. When no owner is published yet — e.g. a freshly
/// polled task between `task_body_rust` arming CURRENT and its poll reaching
/// `publish_current_task` — the answer is None: such a task has not opened a
/// kernel span, so there is nothing to account against. The legacy per-CPU
/// `CURRENT` cell must NOT be consulted here, because own-stack execution never
/// runs its clear site (the longjmp poll tail), so the cell dangles at a prior
/// exited task's freed `uctx` and a timer-preempt accounting hook would store
/// through it. The legacy cell is authoritative only in the longjmp model,
/// where the poll publishes it before entering user mode and clears it on the
/// way back out.
#[inline]
fn current_user_task_source(
    own_stack: bool,
    owner_null: bool,
    legacy_cell_null: bool,
) -> CurrentTaskSource {
    if own_stack {
        return if owner_null {
            CurrentTaskSource::None
        } else {
            CurrentTaskSource::OwnerContext
        };
    }
    if legacy_cell_null {
        CurrentTaskSource::None
    } else {
        CurrentTaskSource::LegacyCell
    }
}

pub fn current_user_task() -> Option<*mut UserTaskCtx> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let (own_stack, owner) = {
        let own_stack = narf_scheduler::stackful::user_own_stack_enabled();
        // Only resolve the owner when the own-stack model is active; the legacy
        // model never publishes it.
        let owner = if own_stack {
            current_task_owner_ptr()
        } else {
            core::ptr::null()
        };
        (own_stack, owner)
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let (own_stack, owner) = (false, core::ptr::null::<crate::task::Task>());

    // Own-stack source selection never uses the legacy cell. Avoid another
    // CPU-id lookup and atomic load on every syscall/accounting hook.
    let legacy = if own_stack {
        core::ptr::null_mut()
    } else {
        current_slot().load(Ordering::Acquire)
    };
    match current_user_task_source(own_stack, owner.is_null(), legacy.is_null()) {
        CurrentTaskSource::None => None,
        CurrentTaskSource::OwnerContext => {
            // SAFETY: the CURRENT KernelTask's pinned UserTaskFuture owns the
            // Arc<Task> that published this pointer; it cannot be dropped while
            // its syscall continuation is executing.
            Some(unsafe { &(*owner).uctx as *const UserTaskCtx as *mut UserTaskCtx })
        }
        CurrentTaskSource::LegacyCell => Some(legacy),
    }
}

#[cfg(feature = "kernel-test")]
mod current_user_task_source_tests {
    use super::{current_user_task_source, CurrentTaskSource};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// C1 regression. In the own-stack model `current_user_task` must resolve
    /// the current `UserTaskCtx` ONLY from the scheduler-published owner
    /// context, never from the legacy per-CPU `CURRENT` cell. That cell is not
    /// cleared on the own-stack park/exit path (its clear site is the longjmp
    /// poll tail, which own-stack execution never reaches), so it dangles at a
    /// prior exited task's freed `uctx`. A timer-preempt accounting hook that
    /// fell back to it stored through freed memory — the KASAN store-to-poisoned
    /// panic in `close_kernel_span`. The pre-fix code fell through to the cell
    /// whenever no owner was published; this asserts the precedence stays split.
    fn smoke_own_stack_never_reads_stale_legacy_cell() -> TestResult {
        use CurrentTaskSource::{LegacyCell, None, OwnerContext};

        // Own-stack, owner published → use the owner context.
        if current_user_task_source(true, false, false) != OwnerContext {
            return TestResult::Fail("own-stack with a published owner must use the owner context");
        }
        // Own-stack, NO owner published, legacy cell NON-null (a prior task's
        // possibly-freed uctx) → None. This is the exact C1 window; the pre-fix
        // code returned the stale cell here.
        if current_user_task_source(true, true, false) != None {
            return TestResult::Fail(
                "own-stack without a published owner must be None, not the stale legacy cell",
            );
        }
        // Own-stack, nothing anywhere → None.
        if current_user_task_source(true, true, true) != None {
            return TestResult::Fail("own-stack with no context must be None");
        }
        // Own-stack must resolve the owner even when the legacy cell is null.
        if current_user_task_source(true, false, true) != OwnerContext {
            return TestResult::Fail("own-stack must use the owner even with a null legacy cell");
        }
        // Longjmp model: fall back to the legacy per-CPU cell.
        if current_user_task_source(false, true, false) != LegacyCell {
            return TestResult::Fail("longjmp model must use the legacy cell");
        }
        if current_user_task_source(false, true, true) != None {
            return TestResult::Fail("longjmp model with an empty cell must be None");
        }
        // Longjmp model ignores the owner pointer.
        if current_user_task_source(false, false, false) != LegacyCell {
            return TestResult::Fail("longjmp model must ignore the owner pointer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/process",
        smoke_own_stack_never_reads_stale_legacy_cell
    );
}

#[cfg(feature = "kernel-test")]
mod realtime_park_tests {
    use super::{
        arm_park_timer, note_alarm_park, note_clock_park, note_frozen_park, park_timer_target,
        park_timer_target_at, UserTaskCtx,
    };
    use core::sync::atomic::Ordering;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_scheduler::narf_time::hrtimer::{clock_base_offset, ClockId};

    /// An absolute park on a clock that programs read
    /// (`clock_nanosleep(TIMER_ABSTIME)`, `FUTEX_CLOCK_REALTIME`) runs its
    /// timer on that clock's base at the expiry the program gave, and its
    /// monotonic deadline follows a step of that clock and of no other, as
    /// Linux's hrtimer sleeper on that base does. A monotonic park is untouched
    /// by any.
    ///
    /// The exact checks give each clock's lead explicitly.
    fn smoke_realtime_park_follows_clock_step() -> TestResult {
        const STEP: i64 = 5_000_000_000;
        let uc = UserTaskCtx::new();
        let now = narf_scheduler::narf_time::monotonic_ns();
        let lead = |clock: ClockId| 1_000_000_000_000 * (clock as i64);
        for clock in [ClockId::Realtime, ClockId::Boottime, ClockId::Tai] {
            let mono = now + 60_000_000_000;
            let expires = mono + lead(clock) as u64;
            note_clock_park(&uc, clock, mono, expires);
            uc.sleep_deadline_ns.store(mono, Ordering::Release);
            if park_timer_target_at(&uc, mono, lead) != (clock, expires, mono) {
                return TestResult::Fail("a park did not run on its own clock's base");
            }
            let others = |other: ClockId| lead(other) + if other == clock { 0 } else { STEP };
            if park_timer_target_at(&uc, mono, others) != (clock, expires, mono) {
                return TestResult::Fail("a step of another clock moved the park");
            }
            // A step of +5 s: the expiry is 5 s of monotonic time nearer.
            // Callers pass the stored deadline, as the park loop does.
            let stepped = mono - STEP as u64;
            let deadline = uc.sleep_deadline_ns.load(Ordering::Acquire);
            let target = park_timer_target_at(&uc, deadline, |clock| lead(clock) + STEP);
            if target != (clock, expires, stepped)
                || uc.sleep_deadline_ns.load(Ordering::Acquire) != stepped
            {
                return TestResult::Fail("a clock step did not move the park's deadline");
            }
            if park_timer_target_at(&uc, now + 1_000, lead)
                != (ClockId::Monotonic, now + 1_000, now + 1_000)
            {
                return TestResult::Fail("a monotonic park was treated as another clock's");
            }
            note_clock_park(&uc, ClockId::Monotonic, mono, mono);
            if park_timer_target_at(&uc, mono, lead) != (ClockId::Monotonic, mono, mono) {
                return TestResult::Fail("a monotonic park was moved");
            }
        }

        // The live path reads the wall offset a settimeofday sets: a +5 s
        // step moves the park 5 s nearer.
        let mono = now + 60_000_000_000;
        let realtime = mono.saturating_add_signed(clock_base_offset(ClockId::Realtime as usize));
        note_clock_park(&uc, ClockId::Realtime, mono, realtime);
        uc.sleep_deadline_ns.store(mono, Ordering::Release);
        let saved = narf_scheduler::narf_time::wall_offset_ns();
        let before = park_timer_target(&uc, uc.sleep_deadline_ns.load(Ordering::Acquire));
        narf_scheduler::narf_time::set_wall_offset_uncapped(saved + STEP);
        let after = park_timer_target(&uc, uc.sleep_deadline_ns.load(Ordering::Acquire));
        let stored = uc.sleep_deadline_ns.load(Ordering::Acquire);
        narf_scheduler::narf_time::set_wall_offset_uncapped(saved);
        let moved = i128::from(before.2) - i128::from(after.2);
        if before.0 != ClockId::Realtime
            || after.0 != ClockId::Realtime
            || after.1 != realtime
            || stored != after.2
            || moved != i128::from(STEP)
        {
            return TestResult::Fail("a settimeofday step did not move a live REALTIME park");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/process", smoke_realtime_park_follows_clock_step);

    /// The timer of a sleep on an alarm clock is an alarm timer, so that a
    /// suspended machine wakes for it. If the freezer takes the sleeper first,
    /// the next suspend still hears when it was due (`alarmtimer_freezerset`).
    /// A park that follows on the same thread is an ordinary one again.
    fn smoke_alarm_park_wakes_a_suspended_machine() -> TestResult {
        use narf_scheduler::narf_time::alarmtimer::take_soonest;
        const MINUTE: u64 = 60_000_000_000;
        const SECOND: i64 = 1_000_000_000;
        let uc = UserTaskCtx::new();
        let mut handle = None;
        let due = |after: Option<i64>| {
            after.is_some_and(|ns| ns <= MINUTE as i64 && ns > MINUTE as i64 - SECOND)
        };
        // Whatever an earlier freeze left.
        let _ = take_soonest();
        for clock in [ClockId::Realtime, ClockId::Boottime] {
            let park = |note: fn(&UserTaskCtx, ClockId, u64, u64)| {
                let mono = narf_scheduler::narf_time::monotonic_ns() + MINUTE;
                let lead = clock_base_offset(clock as usize);
                note(&uc, clock, mono, mono.saturating_add_signed(lead));
                uc.sleep_deadline_ns.store(mono, Ordering::Release);
                park_timer_target(&uc, mono)
            };
            let target = park(note_alarm_park);
            arm_park_timer(&mut handle, &uc, target, core::task::Waker::noop());
            let queued = take_soonest();
            // `SleepHandle`'s drop cancels it, as the end of the park does.
            handle = None;
            if target.0 != clock || !due(queued) || take_soonest().is_some() {
                return TestResult::Fail("an alarm sleep is no alarm timer while it waits");
            }
            note_frozen_park(&uc);
            if !due(take_soonest()) {
                return TestResult::Fail("a frozen alarm sleep does not count for the suspend");
            }

            let target = park(note_clock_park);
            arm_park_timer(&mut handle, &uc, target, core::task::Waker::noop());
            note_frozen_park(&uc);
            let other = take_soonest();
            handle = None;
            uc.sleep_deadline_ns.store(0, Ordering::Release);
            note_frozen_park(&uc);
            if other.is_some() || take_soonest().is_some() {
                return TestResult::Fail("an ordinary sleep would wake a suspended machine");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/process",
        smoke_alarm_park_wakes_a_suspended_machine
    );
}

// ── Per-task-own-stack syscall park ─────────────────────────────────
//
// In the own-stack model a blocking syscall does NOT longjmp back to the
// poll's trap-back half (that half no longer runs — the poll diverges on first
// entry). Instead the handler sets its park state + rewinds RIP exactly as
// before, then calls `own_stack_park()`, which registers the task's executor
// slot-`Waker` (so the event source re-polls us) and `kernel_switch`es out via
// `yield_current_stackful`. On resume it RE-CHECKS the condition (a spurious or
// early wake re-parks) and only returns once the condition clears — then the
// caller returns and the sysret tail re-executes the syscall at the rewound RIP
// (the same "re-execute on wake" contract the longjmp path had). This is the
// relocation of the poll dispatch's waker-registration to the park site; it
// mirrors `UserTaskFuture::poll`'s sleep/futex/io/console/signal-stop arms but
// uses the slot-waker instead of `cx.waker()`. wait4 is NOT handled here (it
// returns a reaped result, not a re-execute) — that handler parks natively.

/// Register `waker` with the park condition's event source and report whether
/// the task should actually block (`true`) or proceed/re-execute now (`false`,
/// condition already satisfied or a wake raced us). Mirrors the poll dispatch.
/// Keep a stopped task off the CPU at the top of its poll: a job-control stop
/// until SIGCONT, a ptrace stop until the tracer resumes it — including a
/// child auto-attached by PTRACE_O_TRACEFORK/CLONE, which is born in its
/// SIGSTOP stop and must not run a single user instruction before its tracer
/// lets it. A pending SIGKILL always breaks through.
///
/// Arm-then-recheck: the waker is registered before the second look, so a
/// resume that lands between the two is not lost.
fn park_while_stopped(waker: &core::task::Waker) -> bool {
    let tp = crate::handlers::current_task_id();
    // A stop, a trap or the cgroup freezer (`crate::jobctl::parked`).
    let stopped = || crate::jobctl::parked(tp);
    if !stopped() {
        return false;
    }
    crate::handlers::register_signal_waker(tp, waker.clone());
    stopped()
}

/// Linux `ret_from_fork` leaves through `exit_to_user_mode_loop`, so a new task
/// takes the signals, stops and traps that are pending before its first
/// instruction. Here the first entry goes straight to user mode, and that work is
/// done on the way out of an interrupt: have one pending for the moment the task
/// is there. Without it a child that a tracer follows ran until something else
/// interrupted it, and one that only calls `_exit`, as after vfork, was gone
/// before it took the SIGSTOP it is born with.
///
/// Call it with interrupts masked, before the switch to user mode.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn interrupt_first_entry(uctx: &UserTaskCtx) {
    uctx.entered_user.store(true, Ordering::Release);
    if crate::handlers::has_work_before_user_mode(crate::handlers::current_task_id(), uctx) {
        let _ = narf_interrupts::interrupt_self();
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn park_should_block(
    uc: &UserTaskCtx,
    waker: &core::task::Waker,
    sleep_handle: &mut Option<narf_scheduler::narf_time::hrtimer::SleepHandle>,
) -> bool {
    let task_id = crate::handlers::current_task_id();
    // Watchdog liveness signal: this task's park loop ran (see
    // `UserTaskCtx::dbg_park_checks`).
    uc.dbg_park_checks.fetch_add(1, Ordering::Relaxed);

    // CLONE_VFORK parent (`wait_for_vfork_done`, TASK_KILLABLE): sleep until
    // the child releases the row on exec/exit or SIGKILL is pending; any other
    // signal stays pending without ending the sleep. Both the release and a
    // SIGKILL raise `wake_signal` this task, so arm its signal waker first and
    // then recheck, closing the check-to-sleep window.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let vfork_child = uc.vfork_wait_child.load(Ordering::Acquire);
        if vfork_child != 0 {
            crate::handlers::register_signal_waker(task_id, waker.clone());
            if !crate::handlers::vfork_is_pending(vfork_child)
                || (crate::handlers::signal_pending_bits(task_id) & crate::handlers::sig_bit(9))
                    != 0
            {
                crate::handlers::drop_signal_waker(task_id);
                return false;
            }
            return true;
        }
    }

    // A stop of the process, a trap or the cgroup freezer (`stop_sleep` in the
    // legacy model): parked until SIGCONT, the tracer, a thaw or SIGKILL
    // clears the flag and wakes the signal waker. Armed before the second look, so that a resume between the
    // two is not lost.
    if crate::jobctl::parked(task_id) {
        crate::handlers::register_signal_waker(task_id, waker.clone());
        if !crate::jobctl::parked(task_id) {
            crate::handlers::drop_signal_waker(task_id);
            uc.sleep_deadline_ns.store(0, Ordering::Release);
            return false;
        }
        return true;
    }

    // Deadline-based park (sleep / nanosleep / pause / blocking poll·epoll·futex).
    // A deadline on another clock is re-derived against that clock's current
    // offset first, so a clock step since the last evaluation counts.
    let (park_clock, park_expiry, deadline) =
        park_timer_target(uc, uc.sleep_deadline_ns.load(Ordering::Acquire));
    // Infinite SysV semaphore waits have a durable queue-local waker and no
    // timer. Keep their hot handoff out of the generic I/O/futex/timer
    // decision tree while preserving the same signal arm-then-recheck rule.
    // The routing-field guards make this fast path exclusive to a pure
    // semaphore park; any stale or combined state falls back to the full path.
    if deadline == u64::MAX
        && uc.sem_wait_pending.load(Ordering::Acquire)
        && !uc.net_io_wait.load(Ordering::Acquire)
        && !uc.msg_wait_pending.load(Ordering::Acquire)
        && uc.futex_uaddr.load(Ordering::Acquire) == 0
        && uc.sigwait_set.load(Ordering::Acquire) == 0
    {
        if crate::handlers::has_interrupting_signal(task_id) {
            uc.sleep_deadline_ns.store(0, Ordering::Release);
            return false;
        }
        uc.sigwait_reserve.store(0, Ordering::Release);
        let park_state = crate::sysvipc::register_sem_wait_waker_at(
            task_id,
            uc.sem_wait_ipc_ns.load(Ordering::Relaxed),
            uc.sem_wait_id.load(Ordering::Relaxed),
            waker.clone(),
        );
        if crate::handlers::is_signal_pending(task_id) {
            uc.sleep_deadline_ns.store(0, Ordering::Release);
            return false;
        }
        return match park_state {
            crate::sysvipc::SemParkState::Pending => true,
            crate::sysvipc::SemParkState::Ready | crate::sysvipc::SemParkState::NotWaiting => {
                uc.sem_wait_pending.store(false, Ordering::Release);
                uc.sleep_deadline_ns.store(0, Ordering::Release);
                false
            }
        };
    }
    if deadline != 0 {
        let now = narf_scheduler::narf_time::monotonic_ns();
        // Linux interruptible-sleep semantics: a deliverable pending signal
        // breaks ANY deadline park — finite ones included. nanosleep/futex/
        // poll are all signal-interruptible on Linux (-EINTR); restricting
        // this to infinite (u64::MAX) parks left a finite-deadline sleeper
        // deaf to signals until its deadline — with a long deadline that is
        // a de-facto permanent strand (stress-ng --futex: the SIGKILL'd/
        // SIGALRM'd fork child parked in a timed FUTEX_WAIT never woke, the
        // parent spun in kill→wait4 forever). Ignored-signal safety: the
        // return-to-user delivery path CONSUMES pending SIG_IGN/default-
        // Ignore bits (see `deliver_one_signal`), so breaking the park can't
        // busy-spin on a bit nobody clears.
        let signal_pending = crate::handlers::has_interrupting_signal(task_id);
        if now < deadline && !signal_pending {
            // rt_sigtimedwait park: register the signal waker FIRST (every
            // raise path calls `wake_signal`, which fires this entry), THEN
            // re-check the wake condition — a signal raised in the
            // check→register window is caught by the re-check, a later one
            // by the waker; no lost-wake window either way. The `set`
            // intersection deliberately ignores the block mask (sigwait
            // consumes blocked signals); a deliverable signal OUTSIDE the
            // set also breaks the park so the re-executed syscall can
            // return -EINTR (Linux rt_sigtimedwait(2)).
            let sw = uc.sigwait_set.load(Ordering::Acquire);
            if sw != 0 {
                crate::handlers::register_signal_waker(task_id, waker.clone());
                if crate::handlers::sigwait_should_wake(task_id, sw) {
                    crate::handlers::drop_signal_waker(task_id);
                    uc.sleep_deadline_ns.store(0, Ordering::Release);
                    uc.sigwait_set.store(0, Ordering::Release);
                    return false; // signal arrived → re-execute the syscall
                }
            } else {
                // Non-sigwait park: the task left its sigwaitinfo loop —
                // release the sticky waiter reservation so signals it was
                // waiting on resume normal handler delivery.
                uc.sigwait_reserve.store(0, Ordering::Release);
                // Signal-interruptible park: register the signal waker FIRST
                // (every raise path — kill, itimer expiry, child exit — fires
                // this entry via `wake_signal`), THEN re-check the pending
                // set. A signal raised in the gate-check→register window is
                // caught by the re-check; a later one fires the waker. This
                // is the wake channel that lets a cross-CPU `kill()` unpark a
                // finite-deadline sleeper immediately instead of relying on
                // the timer wheel alone (whose wake can be arbitrarily far
                // out — the stress-ng --futex SMP strand).
                crate::handlers::register_signal_waker(task_id, waker.clone());
                if crate::handlers::is_signal_pending(task_id) {
                    crate::handlers::drop_signal_waker(task_id);
                    uc.sleep_deadline_ns.store(0, Ordering::Release);
                    return false; // deliver on the re-executed syscall's return
                }
            }
            // Net I/O wait (epoll/poll flagged inbound TCP): register + lost-wake guard.
            let durable_io_wait = uc.durable_io_wait.load(Ordering::Acquire);
            if uc.net_io_wait.load(Ordering::Acquire) && !durable_io_wait {
                if crate::handlers::register_io_waiter(task_id, waker.clone()) {
                    // A targeted wake (wake_io_owner) landed in the scan→register
                    // window and was latched; re-execute instead of parking so the
                    // re-scan picks up the readiness. This closes the lost-wake
                    // race for the TARGETED wake path.
                    uc.sleep_deadline_ns.store(0, Ordering::Release);
                    #[cfg(feature = "syscall-trace")]
                    crate::syscall::syscall_trace_account_park(
                        crate::syscall::SyscallTraceParkEvent::IoLatch,
                    );
                    return false;
                }
                // Now close the window for the UNTARGETED / broadcast wake too
                // (net/src/readiness.rs contract): the scan site snapshotted the
                // pre-scan readiness generation into `epoll_park_gen`.
                let encoded_epfd = uc.epoll_wait_fd.load(Ordering::Acquire);
                if encoded_epfd != 0 {
                    // EPOLL: the per-fd ready-list re-check is authoritative, so
                    // advance the snapshot and consult it (no coarse-generation
                    // re-exec, which would spin on unrelated-fd activity).
                    uc.epoll_park_gen
                        .store(narf_net::readiness::generation(), Ordering::Release);
                    if crate::epoll::epoll_fd_has_ready(task_id, (encoded_epfd - 1) as u32) {
                        // Ready after the first userspace-facing scan but before
                        // waiter registration. The waiter is now installed, so a
                        // later transition is covered; do one immediate
                        // re-execution for the already-level-ready event.
                        crate::handlers::drop_io_waiter(task_id);
                        uc.sleep_deadline_ns.store(0, Ordering::Release);
                        return false;
                    }
                } else if crate::poll::installed_poll_files_ready(task_id) {
                    // NON-epoll poll(2)/select: authoritatively re-check THIS
                    // waiter's own installed poll files (not the coarse global
                    // generation). Re-execute iff one is ready now — including a
                    // readiness that raced the scan→register window — so the
                    // syscall's re-scan delivers it; otherwise fall through and
                    // park. Exact per-fd: no spin on unrelated fd activity, no
                    // dropped wake. A blocking recv (no poll files) returns false
                    // and parks on its socket's targeted io-owner wake.
                    crate::handlers::drop_io_waiter(task_id);
                    uc.sleep_deadline_ns.store(0, Ordering::Release);
                    #[cfg(feature = "syscall-trace")]
                    crate::syscall::syscall_trace_account_park(
                        crate::syscall::SyscallTraceParkEvent::PollRecheck,
                    );
                    return false;
                }
                // signalfd lost-wake guard. A signalfd reads BLOCKED signals,
                // which the `is_signal_pending` recheck above filters out
                // (pending & !SIGNAL_MASK). Re-check the block-agnostic raise
                // generation snapshotted before this poll/epoll's scan (beside
                // `epoll_park_gen`): if a signal was raised in the
                // scan→register window AND one is pending, re-execute so the
                // woken poller re-scans the signalfd now, instead of parking
                // until the ~10 ms backstop. The signal waker registered above
                // covers any raise AFTER this point. Edge (generation), not
                // level (raw pending), so a standing blocked-pending signal with
                // no fresh raise does not spin — the re-exec re-snapshots.
                let raise_gen = crate::handlers::signal_raise_generation(task_id);
                if uc.signal_park_gen.load(Ordering::Acquire) != raise_gen
                    && crate::handlers::signal_pending_of(task_id) != 0
                {
                    // Advance the snapshot before re-executing: poll/epoll/mqueue
                    // re-snapshot on their next park, but the other net_io_wait
                    // parks (blocking socket recv, etc.) do NOT — without this a
                    // standing blocked-pending signal would refire the guard and
                    // spin them. Storing the observed generation makes the next
                    // compare equal so they park, while a genuinely NEW raise
                    // still advances past it.
                    uc.signal_park_gen.store(raise_gen, Ordering::Release);
                    crate::handlers::drop_io_waiter(task_id);
                    crate::handlers::drop_signal_waker(task_id);
                    uc.sleep_deadline_ns.store(0, Ordering::Release);
                    return false;
                }
            }
            if uc.sem_wait_pending.load(Ordering::Acquire) {
                match crate::sysvipc::register_sem_wait_waker_at(
                    task_id,
                    uc.sem_wait_ipc_ns.load(Ordering::Relaxed),
                    uc.sem_wait_id.load(Ordering::Relaxed),
                    waker.clone(),
                ) {
                    crate::sysvipc::SemParkState::Pending => {}
                    crate::sysvipc::SemParkState::Ready => {
                        crate::handlers::drop_signal_waker(task_id);
                        uc.sem_wait_pending.store(false, Ordering::Release);
                        uc.sleep_deadline_ns.store(0, Ordering::Release);
                        return false;
                    }
                    crate::sysvipc::SemParkState::NotWaiting => {
                        uc.sem_wait_pending.store(false, Ordering::Release);
                    }
                }
            }
            if uc.msg_wait_pending.load(Ordering::Acquire) {
                match crate::sysvipc::register_msg_wait_waker(task_id, waker.clone()) {
                    crate::sysvipc::MsgParkState::Pending => {}
                    crate::sysvipc::MsgParkState::Ready => {
                        crate::handlers::drop_signal_waker(task_id);
                        uc.msg_wait_pending.store(false, Ordering::Release);
                        uc.sleep_deadline_ns.store(0, Ordering::Release);
                        return false;
                    }
                    crate::sysvipc::MsgParkState::NotWaiting => {
                        uc.msg_wait_pending.store(false, Ordering::Release);
                    }
                }
            }
            // FUTEX_WAIT: register on the per-uaddr queue + lost-wake guard.
            //
            // The stay-parked decision checks BOTH the per-uaddr wake
            // generation (a FUTEX_WAKE raced the check→register window)
            // AND the futex word itself (`futex_park_should_stay`). The
            // word re-validation is what keeps a wakeless word rewrite —
            // musl's condvar `unlock_requeue` barrier handoff, a robust
            // owner death — from re-parking this task forever on a word
            // nobody will ever wake again: Linux waiters get the same
            // safety from re-checking the word in userspace after any
            // (possibly spurious) futex_wait return, and this park loop
            // otherwise swallows the backstop wake inside the kernel.
            // FUTEX_WAIT registration + stay decision, seqlocked against a
            // concurrent FUTEX_REQUEUE retarget — the shared protocol lives
            // in `futex_park_register_and_check` (see `futex_park_seq`).
            match crate::handlers::futex_park_register_and_check(uc, task_id, waker) {
                crate::handlers::FutexParkCheck::NotWaiting
                | crate::handlers::FutexParkCheck::Stay => {}
                crate::handlers::FutexParkCheck::Wake => {
                    return false; // wake landed / word changed / retarget raced → re-execute
                }
            }
            // Park on the timer wheel. Finite sleeps/timeouts arm at their real
            // deadline; infinite parks with a durable condition arm no timer and
            // rely purely on their io/futex/signal/per-fd Readiness waker.
            //
            // No lost-wake backstop: an infinite `net_io_wait` park now arms NO
            // fallback timer because its check→register race is closed above
            // (targeted latch + generation compare / epoll ready-list re-check).
            // An infinite park with a durable condition waker needs no timer
            // slot. Registering an inert u64::MAX entry still takes the global
            // wheel lock on every park and cancel, serializing unrelated CPUs.
            if deadline == u64::MAX {
                if uc.net_io_wait.load(Ordering::Acquire) {
                    #[cfg(feature = "syscall-trace")]
                    crate::syscall::syscall_trace_account_park(
                        crate::syscall::SyscallTraceParkEvent::Block,
                    );
                }
                return true;
            }
            // `schedule_hrtimeout_range(deadline, slack)`: (re)arm this park's
            // hrtimer sleeper on this CPU's base, with `current->timer_slack_ns`
            // (nanosleep, futex) or, for a poll/select/epoll timeout,
            // `select_estimate_accuracy`. Re-arming the same sleeper on every
            // park keeps its expiry current (a futex park broken by its gen
            // guard re-parks here with a new deadline).
            let target = (park_clock, park_expiry, deadline);
            arm_park_timer(sleep_handle, uc, target, waker);
            if uc.net_io_wait.load(Ordering::Acquire) {
                #[cfg(feature = "syscall-trace")]
                crate::syscall::syscall_trace_account_park(
                    crate::syscall::SyscallTraceParkEvent::Block,
                );
            }
            return true;
        }
        // Deadline reached / signal pending → clear and proceed (re-execute).
        if uc.net_io_wait.load(Ordering::Acquire) {
            #[cfg(feature = "syscall-trace")]
            crate::syscall::syscall_trace_account_park(
                crate::syscall::SyscallTraceParkEvent::Deadline,
            );
        }
        // Drop any signal-waker entry this park registered (no-op if
        // `wake_signal` already consumed it when it fired us).
        crate::handlers::drop_signal_waker(task_id);
        uc.sleep_deadline_ns.store(0, Ordering::Release);
        uc.net_io_wait.store(false, Ordering::Release);
        uc.durable_io_wait.store(false, Ordering::Release);
        // Unqueue the futex waiter this park registered above. Linux's
        // `futex_unqueue` removes the waiter on EVERY exit — woken, timed out,
        // OR signal-interrupted. Leaving the entry queued makes a later
        // FUTEX_WAKE(1) pop this now-dead "ghost", report a wake that reached
        // no real waiter, and force-clear an unrelated park's deadline — the
        // genuine waiter then only recovers on the ~10 ms backstop. That was
        // the CachyOS greeter stall: Qt's timed condvar waits (pthread_cond_
        // timedwait) each left a ghost, so pthread_cond_signal woke ghosts.
        if let Some(key) = crate::handlers::futex_park_key(uc) {
            crate::handlers::futex_drop_waiter_key(key, task_id);
        }
        uc.futex_uaddr.store(0, Ordering::Release);
        uc.futex_namespace.store(0, Ordering::Release);
        // Sigwait routing: the re-executed rt_sigtimedwait re-arms it if it
        // parks again (timeout expiry is detected via blocking_deadline_ns).
        uc.sigwait_set.store(0, Ordering::Release);
        if let Some(h) = sleep_handle.take() {
            drop(h);
        }
        return false;
    }

    // Console blocking-read: register on the serial/keyboard IRQ byte-waker.
    if uc.console_read_pending.load(Ordering::Acquire) {
        // Non-sigwait park — release the sticky waiter reservation (see above).
        uc.sigwait_reserve.store(0, Ordering::Release);
        narf_input::register_byte_waker(waker);
        if crate::fd::console_input_ready(
            uc.console_read_tty.load(Ordering::Acquire),
            uc.console_read_hangups.load(Ordering::Acquire),
        ) {
            uc.console_read_pending.store(false, Ordering::Release);
            return false; // a byte is ready → re-execute the read
        }
        // A tty read is interruptible: a signal ends the park and the
        // return-to-user delivery runs it against the rewound (restart-
        // pending) read — -EINTR without SA_RESTART, termination for a
        // fatal default action. Parking only on input left a login shell
        // that systemd SIGHUP/SIGTERMs at power-off (bash ignores neither
        // while idle at its prompt) asleep until a keystroke, and its
        // session scope sat out the whole stop timeout.
        crate::handlers::register_signal_waker(task_id, waker.clone());
        if crate::handlers::has_interrupting_signal(task_id) {
            crate::handlers::drop_signal_waker(task_id);
            uc.console_read_pending.store(false, Ordering::Release);
            return false;
        }
        // ALSO arm a ~1-tick wheel fallback: the serial/keyboard byte-waker is a
        // single non-Arc registry slot, so a dropped/overwritten byte-ring wake
        // would otherwise wedge the reader (e.g. getty/login at boot) forever.
        // The fallback re-runs this check on the next tick — a robust net for
        // THIS non-durable mechanism. NOTE: this is NOT the task #32 poll/ppoll
        // backstop (deleted): that guarded per-fd `Readiness` parks, which are
        // now durable; the byte-waker slot is not, so its net stays.
        // A coarse backstop that is almost always cancelled by the byte
        // arriving first: a timer-wheel timeout (`schedule_timeout`), not an
        // hrtimer, as Linux uses for such waits. Not deferrable: it exists
        // for the case where the byte wake was lost, so it must fire.
        const BYTE_WAKER_FALLBACK_NS: u64 = 10_000_000; // ~1 tick @ 100 Hz
        use narf_scheduler::narf_time::timer;
        let expires = timer::jiffies() + timer::ns_to_jiffies(BYTE_WAKER_FALLBACK_NS);
        uc.coarse_timeout
            .lock()
            .get_or_insert_with(|| timer::TimeoutHandle::new(0))
            .arm(expires, waker);
        return true;
    }

    // No park state set (shouldn't happen on a park site) → proceed.
    false
}

/// Test-only: drive one iteration of the own-stack park decision against a
/// caller-supplied ctx, so kernel tests can pin the unpark paths' wait-queue
/// hygiene (Linux `futex_unqueue` parity — kernel/futex/waitwake.c) without
/// a live executor. Uses the production `park_should_block` unmodified.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub fn __test_park_should_block(
    uc: &UserTaskCtx,
    waker: &core::task::Waker,
    sleep_handle: &mut Option<narf_scheduler::narf_time::hrtimer::SleepHandle>,
) -> bool {
    park_should_block(uc, waker, sleep_handle)
}

/// Own-stack blocking-syscall park: register the slot-waker + `kernel_switch`
/// out, looping until the park condition clears. Returns to the caller (a
/// syscall handler that rewound RIP) so the sysret tail re-executes the syscall.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn own_stack_park() {
    own_stack_park_until(|| false);
}

/// A handler-owned completion is checked on each park iteration. A completion
/// racing this check still sets the scheduler's durable awake bit, so a yield
/// returns here to observe it. Only the sleeper clears its own deadline; a
/// delayed futex waker cannot clear a subsequent wait's state.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn own_stack_park_until(completed: impl Fn() -> bool) {
    let mut sleep_handle: Option<narf_scheduler::narf_time::hrtimer::SleepHandle> = None;
    loop {
        let waker = match narf_scheduler::stackful::current_stackful_waker() {
            Some(w) => w,
            None => break, // no executor (kernel-test) — degrade to one proceed
        };
        let uctx = match current_user_task() {
            Some(u) => u,
            None => break,
        };
        // A `TASK_FREEZABLE` sleep: every park, a timer-tick yield included,
        // is a freeze point. The wait's own state is untouched, so after
        // the thaw the condition below is re-checked as after any wake.
        refrigerator(uctx);
        // SAFETY: the in-flight task's poller-pinned UserTaskCtx; single-CPU
        // cooperative execution means no concurrent &mut to these fields.
        let uc = unsafe { &*uctx };
        if completed() {
            uc.sleep_deadline_ns.store(0, Ordering::Release);
            crate::handlers::drop_signal_waker(crate::handlers::current_task_id());
        }
        if !park_should_block(uc, &waker, &mut sleep_handle) {
            if let Some(h) = sleep_handle.take() {
                drop(h);
            }
            break;
        }
        // The sleep from here to the resume below is off-CPU: the scheduler's
        // CPU-time accounting stops charging this task at the switch.
        // SAFETY: CPL0 on our own kernel stack, a stackful task is current.
        unsafe {
            // `/proc/<pid>/stack`: a readiness/sleep park, named by this site.
            (*uctx).park_site.store(
                core::panic::Location::caller() as *const _ as usize,
                Ordering::Relaxed,
            );
            (*uctx).parked_in_syscall.store(true, Ordering::Release);
            narf_scheduler::stackful::yield_current_stackful();
            // Running again: parked on nothing until the next park.
            (*uctx).parked_in_syscall.store(false, Ordering::Release);
            (*uctx).park_site.store(0, Ordering::Relaxed);
        }
        // ── Resumed via kernel_switch (NOT a re-poll) ── re-publish this task's
        // `CURRENT` cell: `install_current` runs only in `UserTaskFuture::poll`,
        // which does not re-run on an own-stack resume, so the executor's
        // intervening fresh-polls of OTHER tasks left `CURRENT` pointing at the
        // wrong ctx. A syscall handler reading `current_user_task()` for this
        // resumed task would otherwise touch a DIFFERENT task's `UserTaskCtx`
        // (observed: a redis worker's futex wrote its wait-state into netserve's
        // ctx → netserve's accept() wedged into an infinite futex wait → net
        // echo hang).
        install_current(uctx);
        // An io-wait park (a readiness scan parked in poll/epoll/blocking
        // read) must RE-EXECUTE its syscall after ANY wake — including the
        // ~10 ms lost-wake backstop — so the readiness SCAN re-runs. Silent
        // sources (a pipe write, a timerfd expiry behind a nested epoll)
        // fire no readiness notify: re-checking only the park CONDITION
        // here finds the deadline unexpired + the generation unchanged and
        // re-parks forever, sleeping out an infinite-timeout poll no matter
        // how ready its fds are. Breaking out re-executes the rewound
        // syscall, whose pre-park sequence re-arms the park state — so a
        // spurious wake costs one bounded re-scan, matching the wake_one()
        // (clear-deadline → re-execute) contract. Non-io parks
        // (sleep/futex/console/job-stop) keep the re-check loop.
        if uc.net_io_wait.load(Ordering::Acquire) {
            #[cfg(feature = "syscall-trace")]
            crate::syscall::syscall_trace_account_park(
                crate::syscall::SyscallTraceParkEvent::ResumeIo,
            );
            uc.sleep_deadline_ns.store(0, Ordering::Release);
            uc.net_io_wait.store(false, Ordering::Release);
            uc.durable_io_wait.store(false, Ordering::Release);
            if let Some(h) = sleep_handle.take() {
                drop(h);
            }
            break;
        }
        // Resumed by the executor — loop and re-check the condition.
    }
}

/// Sleep on this task's own kernel stack until `done`. `arm` stores the waker
/// where whoever makes `done` true will fire it; it runs before each check, so
/// a wake between the check and the sleep is not lost. No signal ends the
/// sleep by itself, and the freezer does not stop it. `in_syscall` says
/// whether the task is to be seen as parked in its system call.
///
/// False if there is no stack to sleep on and `done` does not hold.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub(crate) fn own_stack_wait(
    in_syscall: bool,
    done: impl Fn() -> bool,
    arm: impl Fn(&core::task::Waker),
) -> bool {
    loop {
        if done() {
            return true;
        }
        let (Some(waker), Some(uctx)) = (
            narf_scheduler::stackful::current_stackful_waker(),
            current_user_task(),
        ) else {
            return false;
        };
        arm(&waker);
        if done() {
            return true;
        }
        // SAFETY: the in-flight task's poller-pinned context; atomics only.
        let uc = unsafe { &*uctx };
        if in_syscall {
            uc.park_site.store(
                core::panic::Location::caller() as *const _ as usize,
                Ordering::Relaxed,
            );
            uc.parked_in_syscall.store(true, Ordering::Release);
        }
        // SAFETY: in kernel mode on this task's own stack, as `current_stackful_waker`
        // showed.
        unsafe { narf_scheduler::stackful::yield_current_stackful() };
        // A resume by kernel_switch does not publish the task's context.
        install_current(uctx);
        if in_syscall {
            uc.parked_in_syscall.store(false, Ordering::Release);
            uc.park_site.store(0, Ordering::Relaxed);
        }
    }
}

/// Sleep in a stop, `TASK_STOPPED` or `TASK_TRACED`, or in the cgroup freezer,
/// until none of `flags` ([`crate::jobctl::STOPPED`], [`crate::jobctl::TRACED`],
/// [`crate::jobctl::CGROUP_FROZEN`]) holds the running thread any more:
/// SIGCONT, its tracer, a thaw or SIGKILL ends it. Whoever
/// clears the flag wakes the thread's signal waker, which is armed before each
/// look. A freeze stops the thread here too.
///
/// On its own kernel stack the thread returns here when the stop is over. In
/// the legacy model the stop parks the task and it goes back to user mode from
/// its saved registers, without returning. False if there is no stack to sleep
/// on, as in the test harness: the stop stays.
#[track_caller]
pub(crate) fn stop_sleep(ctx: &mut dyn crate::syscall::TrapContext, flags: u32) -> bool {
    let task = crate::handlers::current_task_id();
    let stopped = || crate::jobctl::holds(task, flags);
    if !stopped() {
        return true;
    }
    let Some(uctx) = current_user_task() else {
        return false;
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if narf_scheduler::stackful::user_own_stack_enabled() {
        let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
            return false;
        };
        loop {
            refrigerator(uctx);
            crate::handlers::register_signal_waker(task, waker.clone());
            if !stopped() {
                crate::handlers::drop_signal_waker(task);
                return true;
            }
            // SAFETY: in kernel mode on this task's own stack, as
            // `current_stackful_waker` showed; the context's fields are atomics.
            unsafe {
                (*uctx).park_site.store(
                    core::panic::Location::caller() as *const _ as usize,
                    Ordering::Relaxed,
                );
                (*uctx).parked_in_syscall.store(true, Ordering::Release);
                narf_scheduler::stackful::yield_current_stackful();
                (*uctx).parked_in_syscall.store(false, Ordering::Release);
                (*uctx).park_site.store(0, Ordering::Relaxed);
            }
            // A resume by kernel_switch does not publish the task's context.
            install_current(uctx);
        }
    }
    let Some(hook) = yield_hook() else {
        return false;
    };
    // SAFETY: the running task's own context. The hook hands the task to the
    // executor, whose poll keeps it parked while it is stopped
    // (`park_while_stopped`) and then resumes user mode from `state`.
    unsafe {
        let uc = &*uctx;
        uc.sleep_deadline_ns.store(u64::MAX, Ordering::Release);
        ctx.save_user_state(uc.state.get() as *mut u8);
        *uc.exit_reason.get() = EXIT_REASON_YIELDED;
        hook(uctx)
    }
}

/// `__refrigerator`: park the current own-stack task in place while the
/// freezer runs. Only [`narf_power::freezer::thaw_processes`] ends it; any
/// other wake finds the task still frozen. A no-op outside a freeze or
/// outside a stackful task.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub(crate) fn refrigerator(uctx: *mut UserTaskCtx) {
    // Every park passes here: outside a freeze, one atomic load.
    if !narf_power::freezer::freezing() {
        return;
    }
    // SAFETY: the current task's poller-pinned context; atomic fields only.
    note_frozen_park(unsafe { &*uctx });
    let task = crate::handlers::current_task_id();
    loop {
        let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
            return;
        };
        if !narf_power::freezer::try_to_freeze(task, &waker) {
            return;
        }
        // SAFETY: CPL0 on this task's own kernel stack; `uctx` is its
        // poller-pinned context, valid while the task lives.
        unsafe {
            (*uctx).park_site.store(
                core::panic::Location::caller() as *const _ as usize,
                Ordering::Relaxed,
            );
            (*uctx).parked_in_syscall.store(true, Ordering::Release);
            narf_scheduler::stackful::yield_current_stackful();
            (*uctx).parked_in_syscall.store(false, Ordering::Release);
            (*uctx).park_site.store(0, Ordering::Relaxed);
        }
        // Resumed by kernel_switch: re-publish this task's ctx, as every
        // own-stack resume must.
        install_current(uctx);
    }
}

/// The live user tasks, for the freezer: every registered task that has
/// not exited.
fn freezer_live_tasks() -> alloc::vec::Vec<u64> {
    let mut live = crate::task::task_ids();
    live.retain(|&tid| !crate::task::task_has_exited(tid));
    live
}

/// Install the freezer's hooks (the live tasks, and `fake_signal_wake_up`,
/// a non-delivering signal wake that sends a parked task round its park
/// loop to the freeze point).
fn install_freezer_hooks() {
    narf_power::freezer::install(narf_power::freezer::Hooks {
        live: freezer_live_tasks,
        kick: crate::handlers::wake_signal,
    });
}

/// Run `f` against a task's `UserTaskCtx`, resolved through the
/// refcounted task registry (`crate::task`). The returned `Arc<Task>`
/// keeps the ctx alive for the duration of `f` WITHOUT holding any
/// registry lock across the callback — the refcount, not a
/// deref-under-lock convention, is what makes this sound. Zombie
/// (exited-but-unreaped) tasks still resolve; poking their park state
/// is harmless and matches Linux's find-task-by-vpid semantics.
pub fn with_user_task_ctx<R>(task_id: u64, f: impl FnOnce(&UserTaskCtx) -> R) -> Option<R> {
    let t = crate::task::task_get_local(task_id)?;
    Some(f(&t.uctx))
}

// ── Polling-routine hooks ─────────────────────────────────────────
//
// A polling routine that lives outside this crate (typically the
// `UserTaskFuture::poll` body in a verification test or higher-
// level crate) registers a "what to do when the user yields /
// exits" hook here. The `Yield` and `ExitTask` syscall handlers
// consult these hooks; if a UserTaskCtx is installed AND a hook
// is registered, the handler stores the trap reason in
// `ctx.exit_reason` and tail-calls the hook (which does the
// `longjmp` back into the polling routine and never returns).
//
// Without a hook the handlers fall back to their pre-existing
// behaviour (Yield = Ok, ExitTask = `set_exit_landing` redirect).

type ExitHook = unsafe fn(*mut UserTaskCtx) -> !;

static YIELD_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static EXIT_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static EXECVE_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install the `Yield`-from-user-mode hook. Call once at boot per
/// CPU's polling executor.
pub fn install_yield_hook(hook: ExitHook) {
    YIELD_HOOK.store(hook as *mut (), Ordering::Release);
}

/// Install the `ExitTask`-from-user-mode hook.
pub fn install_exit_hook(hook: ExitHook) {
    EXIT_HOOK.store(hook as *mut (), Ordering::Release);
}

/// Install the `Execve`-from-user-mode hook. Same shape as the
/// other hooks; longjmps the polling routine with
/// `EXIT_REASON_EXECVE` after the syscall handler has published
/// the new image's `ExecRequest` into `ctx.pending_exec`.
pub fn install_execve_hook(hook: ExitHook) {
    EXECVE_HOOK.store(hook as *mut (), Ordering::Release);
}

// ── Process/thread-exit observers ─────────────────────────────────
//
// Exit teardown splits by SCOPE, exactly as Linux splits per-task
// `do_exit` work from the `group_dead` process-wide work:
//
//   * THREAD-scoped observers fire for EVERY exiting thread, keyed on
//     its unique `tid` (clear_child_tid futex, the thread's fd-table
//     ref, per-task signal tables).
//   * PROCESS-scoped observers fire EXACTLY ONCE per thread group —
//     when its LAST live thread exits (Linux `group_dead =
//     atomic_dec_and_test(&signal->live)`). These do per-`pid`
//     teardown (parent SIGCHLD/wait4 reap, pidfd notify, cgroup
//     membership, per-pid IPC/FB resources). Running them once per
//     thread double-frees process-global state — that was the OCI
//     container-teardown #UD, where a multi-threaded exit_group ran
//     `release_pid` twice concurrently and scribbled this very
//     observer list (a corrupt `fn(u64,u64)` slot → ring-0 call to a
//     wild low address).
//
// Observers are append-only — there's no unregister. The intent is
// boot-time wiring, not runtime hot-swap. Both fan-outs run in plain
// kernel context (not the trap path) and may take spinlocks.

pub type ExitObserver = fn(pid: u64, tid: u64);

static THREAD_EXIT_OBSERVERS: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<ExitObserver>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

static PROCESS_EXIT_OBSERVERS: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<ExitObserver>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Register a THREAD-scoped exit callback — fires for every exiting
/// thread with `(pid, tid)`:
///   * `pid` — the user-visible thread-group id (shared by
///     `CLONE_THREAD` siblings).
///   * `tid` — the scheduler's `TaskId.raw()`, unique per thread;
///     per-thread bookkeeping (clear_child_tid, fd-table ref, signal
///     tables) keys on this.
pub fn register_thread_exit_observer(o: ExitObserver) {
    THREAD_EXIT_OBSERVERS.lock().push(o);
}

/// Register a PROCESS-scoped exit callback — fires exactly once, on the
/// `group_dead` transition (the last thread of `pid` to exit). `tid` is
/// that last thread's id; process teardown must key on `pid`, not `tid`
/// (the last thread need not be the group leader).
pub fn register_process_exit_observer(o: ExitObserver) {
    PROCESS_EXIT_OBSERVERS.lock().push(o);
}

/// Fan out the exit notification. Called by `UserTaskFuture::poll` (or
/// the own-stack exit path) when a task hits `EXIT_REASON_EXITED`. Also
/// exposed for test harnesses that drive the fan-out directly.
///
/// Every exiting thread runs the THREAD-scoped observers; the LAST
/// thread of the group additionally runs the PROCESS-scoped ones. The
/// `group_dead` decision is `thread_group_live_dec` — the atomic
/// decrement-and-test of the group's live-thread count (Linux
/// `signal->live`). Must be called EXACTLY ONCE per task exit, or the
/// count under/over-shoots.
pub fn notify_task_exited(pid: u64, tid: u64) {
    crate::task_events::exiting(pid, tid);
    let thread = THREAD_EXIT_OBSERVERS.lock().clone();
    for o in thread.iter() {
        o(pid, tid);
    }
    let (group_dead, was_multithreaded) = crate::handlers::thread_group_live_dec_state(pid);
    // Taken now: the parent may reap the process from `on_child_exit` on.
    let group = was_multithreaded
        .then(|| crate::group_exec::of(tid))
        .flatten();
    if !group_dead {
        // `exit_notify`: a leader waits for the other threads.
        if crate::handlers::pid_to_task_raw(pid) == Some(tid) {
            crate::task_events::became_zombie(tid);
        }
        // Linux `exit_mm` for a thread whose group lives on: its user
        // reference goes in its own context, after the thread observers'
        // last user-memory access (clear_child_tid). The group's last
        // thread does this among the process observers instead
        // (`release_exiting_process_mm`), after the ones that still read the
        // address space and before the parent is told.
        narf_scheduler::exit_mm(narf_scheduler::TaskId(tid));
    }
    if let Some(code) = crate::handlers::exit_code_of_system_init(pid, tid, group_dead) {
        // There is nobody left to adopt orphans, to start anything or to shut
        // the system down. The address space is still there for a dump. The
        // kernel-test image has no init: pid 1 is the first process that a test
        // happens to start.
        if !cfg!(feature = "kernel-test") {
            panic!("Attempted to kill init! exitcode={code:#010x}");
        }
    }
    if group_dead {
        // `do_exit`, while the address space is still there.
        crate::handlers::note_peak_memory(tid);
        let process = PROCESS_EXIT_OBSERVERS.lock().clone();
        for o in process.iter() {
            o(pid, tid);
        }
    }
    // CLONE_THREAD siblings are never wait4-reapable zombies. Their future
    // still owns an Arc until this poll returns, so the process registry can
    // drop its reference immediately after every exit observer has run.
    // The group leader remains registered through the ordinary process-zombie
    // window and is released when its parent reaps the shared PID.
    // Avoid a PID_TO_TASK registry lookup on the overwhelmingly common
    // single-threaded fork/exit path. Only a group that was ever tracked can
    // contain a non-leader task that needs this early release.
    if was_multithreaded {
        crate::handlers::release_exited_thread_task(pid, tid);
    }
    if let Some(group) = group {
        group.thread_gone(group_dead);
    }
}

/// Test-only reset.
#[doc(hidden)]
pub fn __test_clear_exit_observers() {
    THREAD_EXIT_OBSERVERS.lock().clear();
    PROCESS_EXIT_OBSERVERS.lock().clear();
}

/// Test-only: the registered exit observers (thread, process), for a test
/// that installs its own set and must give every other test the boot set
/// back afterwards ([`__test_restore_exit_observers`]).
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_take_exit_observers(
) -> (alloc::vec::Vec<ExitObserver>, alloc::vec::Vec<ExitObserver>) {
    (
        core::mem::take(&mut *THREAD_EXIT_OBSERVERS.lock()),
        core::mem::take(&mut *PROCESS_EXIT_OBSERVERS.lock()),
    )
}

/// Test-only: put back what [`__test_take_exit_observers`] took.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_restore_exit_observers(
    saved: (alloc::vec::Vec<ExitObserver>, alloc::vec::Vec<ExitObserver>),
) {
    *THREAD_EXIT_OBSERVERS.lock() = saved.0;
    *PROCESS_EXIT_OBSERVERS.lock() = saved.1;
}

/// Test-only reset.
#[doc(hidden)]
pub fn __test_clear_hooks() {
    YIELD_HOOK.store(core::ptr::null_mut(), Ordering::Release);
    EXIT_HOOK.store(core::ptr::null_mut(), Ordering::Release);
    clear_current();
    #[cfg(feature = "kernel-test")]
    narf_scheduler::stackful::__reset_user_own_stack_for_test();
}

/// Test-only reset of the execve hook (a test that installs its own
/// longjmp hook must not leave it behind for later execve tests).
#[doc(hidden)]
pub fn __test_clear_execve_hook() {
    EXECVE_HOOK.store(core::ptr::null_mut(), Ordering::Release);
}

// ── wait4 cooperative parking support ────────────────────────────────
//
// Two global tables coordinate the "parent parked in wait4" pattern:
//
//   WAIT_CHILD_CHECK_FN — a single registered fn(parent_id, want_pid,
//     status_ptr) -> i64 that tries to drain one entry from the parent's
//     pending-exits queue.  Returns the reaped child pid (> 0) on
//     success, or 0 if the queue is empty.  Registered at boot by
//     `handlers::wait_init`.  The fn must NOT take any lock that could
//     be held concurrently by a caller of `register_wait_child_waker`
//     (both run from the kernel-side polling path, single-CPU today).
//
//   WAIT_CHILD_WAKERS — per-task Waker slots stored when a task parks
//     in wait4.  `on_child_exit` in handlers.rs pulls the parent's slot
//     and calls wake() so the executor re-polls the task.
//
// Mirror of the `BYTE_RING_WAKER` pattern in narf-input.

/// fn(parent_id: u64, want_pid: i64, options: u32, out_status) -> i64
///   Returns the child pid (> 0) of a matching exit, stop, trap or continue,
///   which it writes to `out_status`, or 0 if there is none.
pub type WaitChildCheckFn = fn(
    parent_id: u64,
    want_pid: i64,
    options: u32,
    out_status: *mut crate::handlers::WaitStatus,
) -> i64;

static WAIT_CHILD_CHECK_FN: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Register the wait4 reap-check callback.  Called once at boot by
/// `handlers::wait_init`.
pub fn register_wait_child_check(f: WaitChildCheckFn) {
    WAIT_CHILD_CHECK_FN.store(f as *mut (), Ordering::Release);
}

/// Invoke the registered check callback.  Returns 0 if no callback
/// is installed (test/fallback context without real wait4 tables).
pub fn call_wait_child_check(
    parent_id: u64,
    want_pid: i64,
    options: u32,
    out_status: *mut crate::handlers::WaitStatus,
) -> i64 {
    let p = WAIT_CHILD_CHECK_FN.load(Ordering::Acquire);
    if p.is_null() {
        return 0;
    }
    // SAFETY: p was stored by `register_wait_child_check` with a valid
    // WaitChildCheckFn; the static lifetime outlives any call.
    // SAFETY: Valid memory or trusted environment
    let f: WaitChildCheckFn = unsafe { core::mem::transmute(p) };
    f(parent_id, want_pid, options, out_status)
}

/// Per-task Waker slots for tasks parked in a blocking wait4.
/// Keyed by the parent task's pid (u64).  The slot is populated by
/// `UserTaskFuture::poll` when it finds `wait_child_pending = true`
/// and no reap is immediately available; it is consumed (wake called)
/// by `on_child_exit` in handlers.rs.
const WAIT_CHILD_WAKER_SHARDS: usize = 64;

#[repr(align(64))]
struct WaitChildWakerShard {
    wakers: narf_lib::sync::IrqSafeSpinLock<
        Option<alloc::collections::BTreeMap<u64, core::task::Waker>>,
    >,
}

impl WaitChildWakerShard {
    const fn new() -> Self {
        Self {
            wakers: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

static WAIT_CHILD_WAKERS: [WaitChildWakerShard; WAIT_CHILD_WAKER_SHARDS] =
    [const { WaitChildWakerShard::new() }; WAIT_CHILD_WAKER_SHARDS];

#[inline]
fn wait_child_waker_shard(parent_id: u64) -> usize {
    parent_id as usize & (WAIT_CHILD_WAKER_SHARDS - 1)
}

/// Initialise the waker table (called once at boot alongside `wait_init`).
pub fn wait_child_waker_init() {
    for shard in &WAIT_CHILD_WAKERS {
        *shard.wakers.lock() = Some(alloc::collections::BTreeMap::new());
    }
}

/// Store a waker for `parent_id`.  The waker fires when the parent's
/// child exits and `on_child_exit` is invoked.
pub fn register_wait_child_waker(parent_id: u64, waker: core::task::Waker) {
    let mut g = WAIT_CHILD_WAKERS[wait_child_waker_shard(parent_id)]
        .wakers
        .lock();
    if let Some(m) = g.as_mut() {
        m.insert(parent_id, waker);
    }
}

/// Take and wake the stored waker for `parent_id`, if any. Called by
/// `on_child_exit` after pushing to the pending-exits queue.
pub fn wake_wait_child(parent_id: u64) {
    let waker = {
        let mut g = WAIT_CHILD_WAKERS[wait_child_waker_shard(parent_id)]
            .wakers
            .lock();
        g.as_mut().and_then(|m| m.remove(&parent_id))
    };
    if let Some(w) = waker {
        w.wake();
    }
}

/// Remove (drop, don't wake) the stored waker for `parent_id`.
/// Used by `UserTaskFuture::poll` when the double-check after
/// registering the waker finds a result — we clear the table slot
/// without scheduling a spurious re-poll.
pub fn drop_wait_child_waker(parent_id: u64) {
    let mut g = WAIT_CHILD_WAKERS[wait_child_waker_shard(parent_id)]
        .wakers
        .lock();
    if let Some(m) = g.as_mut() {
        m.remove(&parent_id);
    }
}

/// Test-only: drain the waker table.
#[doc(hidden)]
pub fn __test_wait_child_waker_reset() {
    wait_child_waker_init();
}

#[inline]
pub(crate) fn yield_hook() -> Option<ExitHook> {
    let p = YIELD_HOOK.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: `p` is non-null and was stored by `install_yield_hook`
        // as `hook as *mut ()` from a real `ExitHook` fn pointer; the
        // round-trip back to `ExitHook` recovers the original fn ptr
        // (same ABI, pointer-sized).
        // SAFETY: Valid memory or trusted environment
        Some(unsafe { core::mem::transmute::<*mut (), ExitHook>(p) })
    }
}

#[inline]
pub(crate) fn exit_hook() -> Option<ExitHook> {
    let p = EXIT_HOOK.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: `p` is non-null and was stored by `install_exit_hook`
        // as `hook as *mut ()` from a real `ExitHook` fn pointer; the
        // round-trip recovers the original fn ptr (same ABI,
        // pointer-sized).
        // SAFETY: Valid memory or trusted environment
        Some(unsafe { core::mem::transmute::<*mut (), ExitHook>(p) })
    }
}

#[inline]
pub fn execve_hook() -> Option<ExitHook> {
    let p = EXECVE_HOOK.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: `p` is non-null and was stored by `install_execve_hook`
        // as `hook as *mut ()` from a real `ExitHook` fn pointer; the
        // round-trip recovers the original fn ptr (same ABI,
        // pointer-sized).
        // SAFETY: Valid memory or trusted environment
        Some(unsafe { core::mem::transmute::<*mut (), ExitHook>(p) })
    }
}

// ── UserTaskFuture ────────────────────────────────────────────────
//
// The Stage-4 polling-future that lets a user-mode task ride the
// scheduler's ready queue. Each `poll`:
//   1. installs `&mut self.ctx` as the current user-task slot,
//   2. publishes `&mut self.jmp` via `CURRENT_JMP` so the static
//      yield/exit hooks (registered once at boot) can reach it,
//   3. snapshots kernel CR3 + clears IF,
//   4. setjmps. Returning 0 → enter or resume user mode (never
//      returns). Returning a non-zero longjmp value → a hook fired,
//      we map it to Yielded → Pending or Exited → Ready(()).
//
// The hooks are static fn pointers; both call `longjmp(CURRENT_JMP,
// reason)`. Single-CPU cooperative executor → exactly one task is
// in flight at any time → a single global `AtomicPtr<JmpBuf>` slot
// is sufficient. SMP bring-up will swap this for a per-CPU slot.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub use narf_scheduler::JmpBuf;

/// Stub `JmpBuf` for arches without a real implementation. The
/// arch-specific `JmpBuf` lives in
/// `narf_arch::<arch>::user_mode::JmpBuf` and is re-exported via
/// `narf_scheduler` for x86_64 / aarch64.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct JmpBuf {
    pub regs: [u64; 16],
}

/// Lifecycle stamp on a [`UserTaskFuture`]. `Initial` → first poll
/// will `enter_user_mode`; `Running` → re-poll will
/// `enter_user_mode_resume`; `Exited` → the future has reported
/// `Poll::Ready(())` and will not be polled again.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TaskState {
    Initial,
    Running,
    Exited,
}

/// Per-CPU current-jmpbuf slot. Set by `UserTaskFuture::poll` before
/// transitioning to user mode; consulted by the static yield/exit
/// hooks to find the polling routine to longjmp into. Cleared on
/// the trap-back path so a stale pointer can't be picked up by an
/// unrelated trap. Per-CPU because each CPU runs its own poller +
/// in-flight task, and a yielding task longjmps back into *its* CPU's
/// poll routine — the trap that drives the hook runs on the same CPU.
static CURRENT_JMP: [AtomicPtr<JmpBuf>; narf_lib::percpu::MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const NULL: AtomicPtr<JmpBuf> = AtomicPtr::new(core::ptr::null_mut());
    [NULL; narf_lib::percpu::MAX_CPUS]
};

/// This CPU's current-jmpbuf cell.
#[inline]
fn jmp_slot() -> &'static AtomicPtr<JmpBuf> {
    &CURRENT_JMP[narf_lib::percpu::current_cpu()]
}

#[cfg(target_arch = "x86_64")]
unsafe fn user_task_yield_hook(_uctx: *mut UserTaskCtx) -> ! {
    // The syscall handler already populated `*uctx.exit_reason` and
    // `*uctx.state` before tail-calling us. Our job is just to
    // longjmp back to the polling routine; the polling routine
    // reads `exit_reason` after setjmp returns non-zero.
    let p = jmp_slot().load(Ordering::Acquire);
    // SAFETY: the polling routine guarantees CURRENT_JMP points at
    // a live JmpBuf for the duration of the user-mode round-trip.
    // If a hook fires without a polling routine in flight, that's
    // a kernel bug — better to halt than to longjmp through a
    // dangling pointer.
    if p.is_null() {
        narf_scheduler::halt_forever();
    }
    // SAFETY: `p` is the non-null `JmpBuf` the in-flight polling
    // routine published in `CURRENT_JMP`; `longjmp` restores that
    // routine's setjmp context, which is live for the whole user-mode
    // round-trip. The null case is handled above.
    // SAFETY: Valid memory or trusted environment
    unsafe { narf_scheduler::longjmp(p as *const _, EXIT_REASON_YIELDED as u64) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn user_task_exit_hook(_uctx: *mut UserTaskCtx) -> ! {
    let p = jmp_slot().load(Ordering::Acquire);
    if p.is_null() {
        narf_scheduler::halt_forever();
    }
    // SAFETY: same as above.
    unsafe { narf_scheduler::longjmp(p as *const _, EXIT_REASON_EXITED as u64) }
}

/// Longjmp helper used by `sys_execve`: signals the polling
/// routine that the task is being re-imaged. The handler has
/// already published the new image's `ExecRequest` into
/// `ctx.pending_exec`; the polling routine reads it after
/// setjmp returns and swaps `process.address_space` /
/// `process.entry` / `process.stack_top` accordingly.
///
/// # Safety
///
/// Must be called only from the `Execve` syscall handler on the
/// in-flight task's trap path, with a live polling routine having
/// published its `JmpBuf` in `CURRENT_JMP` and the new image's
/// `ExecRequest` published in the task's `ctx.pending_exec`. The
/// caller must guarantee `CURRENT_JMP`'s setjmp context is still
/// valid. This function never returns — it longjmps into the poller.
#[cfg(target_arch = "x86_64")]
pub unsafe fn user_task_execve_hook(_uctx: *mut UserTaskCtx) -> ! {
    let p = jmp_slot().load(Ordering::Acquire);
    if p.is_null() {
        narf_scheduler::halt_forever();
    }
    // SAFETY: see exit_hook — CURRENT_JMP points at a live
    // JmpBuf for the duration of the user-mode round-trip.
    // SAFETY: Valid memory or trusted environment
    unsafe { narf_scheduler::longjmp(p as *const _, EXIT_REASON_EXECVE as u64) }
}

/// Wire the static yield + exit hooks into the syscall handlers'
/// hook slots. Idempotent — safe to call once at boot or on every
/// test setup; subsequent calls just re-store the same fn ptrs.
///
/// Without this call, `Yield` from a user task running under a
/// `UserTaskFuture` falls through to the legacy "Ok return" path
/// and `ExitTask` falls through to the `set_exit_landing` redirect,
/// neither of which gives the polling routine its longjmp back.
#[cfg(target_arch = "x86_64")]
pub fn install_user_task_hooks() {
    install_yield_hook(user_task_yield_hook);
    install_exit_hook(user_task_exit_hook);
    install_execve_hook(user_task_execve_hook);
    install_freezer_hooks();
    crate::io_mux::install_clock_was_set_hook();
    // CPU time needs no hook: the scheduler's `cputime` accounting follows
    // the trap boundary and every switch of the own-stack continuation.
    narf_scheduler::stackful::set_user_perf_switch_hook(crate::perf_event::on_task_switch);
    narf_scheduler::stackful::set_user_perf_idle_hook(crate::perf_event::on_idle);
    crate::perf_event::install_rdpmc_attr_hooks();
    // Task-bound software counters (page faults, migrations, alignment,
    // cgroup switches) are attributed through this hook by `narf_lib::perf`.
    narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
    narf_bpf::prog::set_unload_hook(crate::perf_event::on_bpf_unload);
    crate::perf_event::hotplug::install_hooks();
    narf_lib::kstat::set_task_fault_hook(crate::task::count_current_faults);
    // Lets the scheduler's park-with-CPU-local-state report name the system
    // call the offending task is in.
    narf_scheduler::stackful::set_park_syscall_hook(crate::handlers::park_syscall_frame);
    // Per-task-own-stack model: flips a trap/syscall from a user task onto that
    // task's OWN kernel stack with preemption via a clean kernel_switch
    // (try_preempt_user), retiring the longjmp-out-of-trap-handler path.
    //
    // STATUS 2026-06-26: DEFAULT (ON). Validated on x86_64: boot-smoke clean,
    // kernel-test 5878 pass / 0 fail, the whole interactive system runs
    // (init→getty→shell→redis→netserve), stress-ng fork/exec/memcpy churn
    // survives (12+ rounds) — and it retires the longjmp model's intractable
    // stress-ng rip=0x3 executor-dispatch crash. A long list of own-stack bugs
    // were fixed to get here: the by-value wheel-drain array smash; CR3/EXEC_CTX/
    // CURRENT_STACKFUL_TASK/rsp0 clobber across NESTED poll_to_yield; the
    // all-parked fire_due wheel-service gap; the ns_to_cycles park deadline; and
    // the cross-task UserTaskCtx clobber (current_user_task resolved the wrong
    // task after a kernel_switch resume — fixed by resolving via the executor
    // slot id). KNOWN FOLLOW-UP: net-smoke is ~4/5 — an occasional virtio-net/
    // SLIRP inbound-delivery race (the guest NIC receives no frames post-connect
    // in the failing runs), host-side networking timing, tracked separately.
    if true {
        narf_scheduler::stackful::enable_user_own_stack();
    }
}

/// Per-task x87/SSE register file for `FXSAVE`/`FXRSTOR`.
///
/// The kernel is built `+soft-float,-sse`, so it never reads or writes
/// XMM / x87 registers — but USER tasks do (musl/busybox `memcpy` /
/// `memset` / string ops are SSE). The user-task `UserState` snapshot
/// only carries GPRs, so across a *preemptive* trap (timer IRQ) a
/// task's live XMM state is left in the hardware registers and then
/// clobbered by whatever user task the executor polls next. A task
/// preempted mid-`memcpy` would resume with another task's XMM and
/// write garbage — observed as a NULL-deref in musl `free()`'s bin
/// unlink after a torn heap write, and (under user-task migration,
/// where the resuming CPU's XMM are guaranteed to differ) the dominant
/// cause of the busybox-pipe flake. `FXSAVE` on the way out of user
/// mode and `FXRSTOR` on the way back in preserves it per task.
///
/// [`FPU_AREA_SIZE`](narf_arch::x86_64::xsave::FPU_AREA_SIZE) bytes, 64-byte
/// aligned per the `XSAVE`/`XRSTOR` memory-operand alignment requirement (also
/// satisfies `FXSAVE`'s 16-byte requirement for the fallback path). Sized for
/// the full boot-enabled state (x87+SSE+AVX+AVX-512+PKRU), not just the
/// 512-byte `FXSAVE` legacy region — so AVX/AVX-512 (`zmm`) register state is
/// preserved across preemption + migration.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(64))]
struct FpuArea([u8; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);

#[cfg(target_arch = "x86_64")]
impl FpuArea {
    /// A canonical reset FPU image used for a task's first entry:
    /// `FCW = 0x037F` (all x87 exceptions masked, 64-bit precision),
    /// `MXCSR = 0x1F80` (all SSE exceptions masked). Everything else
    /// zero — including the `XSAVE` header at offset 512 (`XSTATE_BV = 0`,
    /// `XCOMP_BV = 0`), so a standard `XRSTOR` re-inits every component and
    /// still loads `MXCSR`/`FCW` from the legacy region. An all-zero legacy
    /// area would restore `MXCSR = 0` (SSE exceptions UNmasked), so the first
    /// denormal/inexact in user SSE would raise a spurious `#XF` — hence the
    /// two control words are seeded explicitly.
    /// Heap-first construction of the reset image. A by-value
    /// `FpuArea` return would materialise a 4 KiB temporary on the
    /// caller's kernel stack — the exact frame bloat that overflowed
    /// the 16 KiB own-stack in `sys_fork` (see the `fpu` field doc);
    /// zero-allocating the Box and poking the two control words in
    /// place keeps every frame small.
    fn reset_boxed() -> alloc::boxed::Box<Self> {
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: `FpuArea` is a plain `[u8; N]` wrapper — the all-zero
        // bit pattern is a valid value — and `layout` is its exact
        // (non-zero-size, 64-aligned) layout, so a zeroed allocation of
        // it is a fully-initialized `FpuArea` the Box may own.
        let mut b = unsafe {
            let p = alloc::alloc::alloc_zeroed(layout) as *mut Self;
            if p.is_null() {
                alloc::alloc::handle_alloc_error(layout);
            }
            alloc::boxed::Box::from_raw(p)
        };
        b.0[0] = 0x7F; // FCW byte 0
        b.0[1] = 0x03; // FCW byte 1  → 0x037F
        b.0[24] = 0x80; // MXCSR byte 0
        b.0[25] = 0x1F; // MXCSR byte 1 → 0x1F80
        b
    }
}

/// User-task futures own their FPU areas, whereas ptrace resolves a stopped
/// tracee by task id.  This small registry bridges those identities.  Its lock
/// protects area lifetime against a concurrent future drop; ptrace itself has
/// already stopped the tracee before it reads the image, so the saved memory is
/// stable instead of the CPU's live xstate.
#[cfg(target_arch = "x86_64")]
static TASK_FPU_AREAS: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, usize>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

#[cfg(target_arch = "x86_64")]
fn register_task_fpu(task: u64, area: &FpuArea) {
    let mut registry = TASK_FPU_AREAS.lock();
    registry
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(task, area as *const FpuArea as usize);
}

#[cfg(target_arch = "x86_64")]
fn unregister_task_fpu(task: u64, area: &FpuArea) {
    let mut registry = TASK_FPU_AREAS.lock();
    let expected = area as *const FpuArea as usize;
    if let Some(entries) = registry.as_mut() {
        if entries.get(&task).copied() == Some(expected) {
            entries.remove(&task);
        }
    }
}

/// Run `f` on the FPU area of the ptrace-stopped thread `task`: its standard
/// XSAVE (or FXSAVE) image of `FPU_AREA_SIZE` bytes, which a tracer may read
/// and write. None if the thread has no area. A thread in a ptrace stop is
/// switched out, so its image is the current one (the switch saved it) and
/// it loads what the area holds when it next uses FP/SIMD.
#[cfg(target_arch = "x86_64")]
pub(crate) fn with_task_fpu<R>(task: u64, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
    let registry = TASK_FPU_AREAS.lock();
    let area = registry
        .as_ref()
        .and_then(|entries| entries.get(&task).copied())?;
    // SAFETY: registration stores the address of the future-owned,
    // FPU_AREA_SIZE-byte allocation, which the registry lock pins against
    // Drop for this call. The thread is stopped and switched out, so no CPU
    // saves into it meanwhile.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(area as *mut u8, narf_arch::x86_64::xsave::FPU_AREA_SIZE)
    };
    Some(f(bytes))
}

/// The running user thread's FP/SIMD state, as a standard XSAVE (or FXSAVE)
/// image: its deferred image made live, then saved. For a core dump of the
/// thread that dies. None outside a user thread.
#[cfg(target_arch = "x86_64")]
pub(crate) fn current_fpu_image() -> Option<alloc::vec::Vec<u8>> {
    current_user_task()?;
    let mut area = FpuArea::reset_boxed();
    let _ = narf_scheduler::stackful::materialize_current_user_fpu();
    // SAFETY: `area` is a live FPU_AREA_SIZE-byte, 64-byte-aligned image and
    // CR4.OSXSAVE/OSFXSR is set on every CPU; the user state is live after
    // the materialisation above (the kernel is soft-float).
    unsafe {
        narf_arch::x86_64::xsave::fpu_save(&mut *area as *mut FpuArea as *mut u8);
    }
    Some(area.0.to_vec())
}

/// Give `task` a reset FPU area for as long as `f` runs: a kernel test's
/// thread has none.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub(crate) fn __test_with_task_fpu<R>(task: u64, f: impl FnOnce() -> R) -> R {
    let area = FpuArea::reset_boxed();
    register_task_fpu(task, &area);
    let result = f();
    unregister_task_fpu(task, &area);
    result
}

/// Complete Linux's CLONE_CHILD_SETTID contract after the scheduler has made
/// the child's address space active but before its first userspace instruction.
/// Linux does this in schedule_tail() and deliberately ignores put_user faults.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn write_set_child_tid(task: &crate::task::Task, uaddr: u64) {
    let tid = crate::handlers::linux_tid_for_task(task.tid) as u32;
    let bytes = tid.to_ne_bytes();
    // SAFETY: the caller has activated this task's address space. The guarded
    // copy validates the range and converts an unmapped/write-protected target
    // into an ignored EFAULT, matching Linux schedule_tail's best-effort write.
    unsafe {
        let _ = crate::handlers::copy_to_user(uaddr, &bytes);
    }
}

/// Consume a prepared child-TID write exactly once. Keeping the take and write
/// in one helper makes the Linux schedule_tail failure rule testable: an EFAULT
/// is ignored and never causes the next poll to retry the user access.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn complete_set_child_tid(slot: &mut Option<u64>, task: &crate::task::Task) {
    if let Some(uaddr) = slot.take() {
        write_set_child_tid(task, uaddr);
    }
}

/// Polling future that drives a user-mode process to completion via
/// the scheduler's ready queue. Construct with [`UserTaskFuture::new`]
/// and spawn via `narf_scheduler::spawn_user`.
///
/// Each `poll` performs the setjmp/longjmp dance described in the
/// module-level docs. The future returns `Pending` on every
/// cooperative yield (`EXIT_REASON_YIELDED`) and `Ready(())` on
/// `EXIT_REASON_EXITED`.
#[cfg(target_arch = "x86_64")]
pub struct UserTaskFuture {
    process: crate::UserProcess,
    /// The refcounted task object (registered in `crate::task::TASKS`
    /// at spawn). The future's clone keeps `task.uctx` alive for as
    /// long as the executor can possibly run this task, so every raw
    /// `*mut UserTaskCtx` the trap/park paths publish stays valid even
    /// if the task is concurrently reaped by its parent.
    task: alloc::sync::Arc<crate::task::Task>,
    jmp: UnsafeCell<JmpBuf>,
    state: TaskState,
    /// Snapshot of the kernel's CR3 captured on the first poll so
    /// we can restore it on the return path. `None` until the first
    /// poll runs.
    saved_cr3: core::cell::Cell<Option<u64>>,
    /// Timer-wheel slot this task is parked on while sleeping
    /// (`sys_sleep`/`nanosleep` with a finite deadline). The poll
    /// registers the slot once and refreshes it across spurious
    /// re-polls instead of self-waking every 1ms; the wheel fires the
    /// task's waker at the deadline. Cleared (cancelled) on wake.
    sleep_handle: Option<narf_scheduler::narf_time::hrtimer::SleepHandle>,
    /// This task's saved x87/SSE register file. `FXRSTOR`'d before
    /// every entry into user mode and `FXSAVE`'d on every trap-return,
    /// so the task's XMM/x87 state survives preemption + migration.
    /// See [`FpuArea`].
    ///
    /// Boxed, NOT inline: `UserTaskFuture` and `PendingUserProcess`
    /// travel by value through `sys_fork` / `do_clone3` / the spawn
    /// helpers, and an inline 4 KiB `FpuArea` multiplied into ~14 KiB
    /// of inlined stack frame in `sys_fork` — which overflowed the
    /// 16 KiB per-task own kernel stack into the heap below it (the
    /// wl_xdg slab free-block canary corruption). The Box keeps the
    /// future a small struct; the FPU image lives on the heap.
    fpu: alloc::boxed::Box<FpuArea>,
    /// One-shot CLONE_CHILD_SETTID target. Consumed only after the child's
    /// address space is active, immediately before its first userspace entry,
    /// matching Linux schedule_tail().
    set_child_tid: Option<u64>,
    /// What its PKRU register starts with ([`narf_arch::x86_64::pku`]).
    pkru: u32,
}

#[cfg(target_arch = "x86_64")]
impl core::fmt::Debug for UserTaskFuture {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserTaskFuture")
            .field("pid", &self.process.pid)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[cfg(target_arch = "x86_64")]
// SAFETY: the future is polled only on a single CPU at a time
// (single-CPU cooperative executor); the UnsafeCell-wrapped JmpBuf
// is only written by `poll` (between the install_current and the
// setjmp) and only read by the longjmp targeting it. The hooks
// reach it via the global CURRENT_JMP atomic, so cross-thread
// publication is the atomic, not the cell. The future never escapes
// the executor's `Pin<Box<...>>`.
unsafe impl Send for UserTaskFuture {}

#[cfg(target_arch = "x86_64")]
impl UserTaskFuture {
    /// Construct a fresh polling future for `process`, bound to its
    /// pre-registered refcounted `task` (see
    /// `crate::task::Task::new_registered`). The future is not yet on
    /// any ready queue — hand it to `narf_scheduler::spawn_user`
    /// under the same reserved `TaskId`.
    pub fn new(process: crate::UserProcess, task: alloc::sync::Arc<crate::task::Task>) -> Self {
        let fpu = FpuArea::reset_boxed();
        register_task_fpu(task.tid, &fpu);
        Self {
            process,
            task,
            jmp: UnsafeCell::new(JmpBuf::default()),
            state: TaskState::Initial,
            saved_cr3: core::cell::Cell::new(None),
            sleep_handle: None,
            fpu,
            set_child_tid: None,
            pkru: narf_arch::x86_64::pku::INIT,
        }
    }

    /// Construct a polling future seeded with a pre-populated
    /// `UserState`. The first poll calls `enter_user_mode_resume`
    /// instead of `enter_user_mode(entry, rsp)`, so the task wakes
    /// up at the saved (rip, rsp) with all GPRs / RFLAGS restored
    /// from `state` rather than at `process.entry` / `process.stack_top`.
    ///
    /// Used by `sys_fork`: the child inherits the parent's trap-
    /// frame snapshot with `rax` rewritten to 0 so user code reads
    /// the POSIX "child got 0 from fork()" return value when its
    /// `int 0x80` returns. The `process.entry` / `process.stack_top`
    /// fields on the parent's `UserProcess` aren't consulted here —
    /// they're only meaningful for the load-time path.
    pub fn resume_with(
        process: crate::UserProcess,
        task: alloc::sync::Arc<crate::task::Task>,
        state: UserState,
        _parent_fp: Option<crate::syscall::UserFpBytes>,
    ) -> Self {
        // SAFETY: the task was just registered and has never been
        // enqueued — no other CPU can touch its `uctx` yet, so the
        // cell write cannot race.
        unsafe {
            *task.uctx.state.get() = state;
        }
        let mut fpu = FpuArea::reset_boxed();
        // Linux's fpu_clone() snapshots the parent's live user xstate into
        // every fork/clone child.  A syscall does not reset FP/SIMD state:
        // control words and live x87/XMM/YMM/ZMM registers must therefore be
        // identical when the child resumes at the post-syscall continuation.
        // Materialize a deferred parent image first, then save the still-live
        // hardware state directly into the child's independently owned area.
        // The kernel is built soft-float, so nothing in this path changes the
        // user register file between trap entry and this snapshot.
        let _ = narf_scheduler::stackful::materialize_current_user_fpu();
        // SAFETY: `fpu` is a live FPU_AREA_SIZE-byte, 64-byte-aligned standard
        // xstate image and CR4.OSXSAVE/OSFXSR is initialized on every CPU.
        unsafe {
            narf_arch::x86_64::xsave::fpu_save(&mut *fpu as *mut FpuArea as *mut u8);
        }
        register_task_fpu(task.tid, &fpu);
        // `copy_thread`: "Clone current's PKRU value from hardware". It is not
        // in the image: the scheduler switches PKRU by itself.
        let pkru = if narf_arch::x86_64::pku::enabled() {
            // SAFETY: kernel code, and CR4.PKE is set. The register is the
            // calling parent's.
            unsafe { narf_arch::x86_64::pku::read() }
        } else {
            narf_arch::x86_64::pku::INIT
        };
        Self {
            process,
            task,
            jmp: UnsafeCell::new(JmpBuf::default()),
            // Skip `Initial` so the first poll takes the
            // `enter_user_mode_resume` arm and walks the saved
            // state instead of the (entry, stack_top) pair.
            state: TaskState::Running,
            saved_cr3: core::cell::Cell::new(None),
            sleep_handle: None,
            fpu,
            set_child_tid: None,
            pkru,
        }
    }

    /// Borrow the inner process — useful for inspection from tests.
    pub fn process(&self) -> &crate::UserProcess {
        &self.process
    }

    /// Inspect the current lifecycle stamp.
    pub fn task_state(&self) -> TaskState {
        self.state
    }

    fn set_child_tid(&mut self, uaddr: u64) {
        self.set_child_tid = Some(uaddr);
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for UserTaskFuture {
    fn drop(&mut self) {
        unregister_task_fpu(self.task.tid, &self.fpu);
    }
}

#[cfg(target_arch = "x86_64")]
impl core::future::Future for UserTaskFuture {
    type Output = ();

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        // Slot 17: UserTaskFuture::poll heartbeat. Toggles each
        // poll. If this toggles but no shell prompt, the executor
        // IS polling user tasks but they're not running their
        // user-mode code (stuck in trap/return path). If it never
        // toggles, the executor isn't reaching user task slots at
        // all.
        // (Slot 17 user-task heartbeat lives in the scheduler,
        // before activate(). A beacon here would page-fault: this
        // body runs with the user AS active, which lacks the low-
        // half identity map that the FB phys lives in.)
        // Pin guarantees we're not moved between polls. We need
        // &mut access to the inner struct so the hooks see a stable
        // address for `self.ctx` and `self.jmp`.
        // SAFETY: we don't move out of the Pin; we only project &mut
        // to fields whose address stability we own.
        // SAFETY: Valid memory or trusted environment
        let this = unsafe { self.get_unchecked_mut() };

        // Retain the scheduler-owned wake handle independently of whichever
        // wait-specific registry is armed. Signals use this as the durable
        // `try_to_wake_up` fallback when they land between park registrations.
        this.task.uctx.install_scheduler_waker(cx.waker());

        if this.state == TaskState::Exited {
            // Defensive — the executor drops Ready slots, so this
            // shouldn't be reached, but if a future somehow gets
            // re-polled after Ready it stays Ready.
            return core::task::Poll::Ready(());
        }

        // Job-control stop: a task halted by SIGSTOP/SIGTSTP/SIGTTIN/
        // SIGTTOU stays parked — never re-entering user mode — until
        // SIGCONT clears its stopped flag and fires the signal waker.
        // SIGKILL still breaks through so a stop can't make a task
        // un-killable. We register the signal waker (consumed +
        // fired by `wake_signal`) and return Pending without a
        // wake_by_ref, so the task truly idles until woken.
        // Freezer: no user code runs during a freeze. The thaw fires
        // `cx.waker()`; under own-stack this is the first entry only, and
        // the park loops' `refrigerator` holds the task after that.
        if narf_power::freezer::try_to_freeze(crate::handlers::current_task_id(), cx.waker()) {
            note_frozen_park(&this.task.uctx);
            return core::task::Poll::Pending;
        }
        if park_while_stopped(cx.waker()) {
            return core::task::Poll::Pending;
        }

        // sys_sleep parks the task by stashing an absolute deadline
        // here and longjmp'ing back. Until the deadline fires,
        // re-poll without re-entering user mode — that gives the
        // executor a chance to round-robin other ready tasks
        // (kernel async work, other user tasks) instead of
        // burning the CPU inside an iretq loop.
        //
        // Throttle: pure `wake_by_ref()` re-poll burns the executor
        // hot — every round visits every slot, so a 5-second user
        // sleep in a tight `puts+sleep` loop generates millions of
        // poll round-trips and surfaced as a heap OOM in practice
        // (some allocator path on the way to/from each visit).
        // Busy-wait a small fixed chunk here, ticking the sleep
        // pumps so kernel async tasks still make forward progress,
        // then return Pending. The scale is tuned for ~1 ms per
        // park iteration: short enough not to perturb other tasks,
        // long enough to keep heap pressure flat.
        // A park deadline on another clock is re-derived first.
        let (park_clock, park_expiry, deadline) = park_timer_target(
            &this.task.uctx,
            this.task.uctx.sleep_deadline_ns.load(Ordering::Acquire),
        );
        if deadline != 0 {
            // Watchdog liveness signal (see `UserTaskCtx::dbg_park_checks`).
            this.task
                .uctx
                .dbg_park_checks
                .fetch_add(1, Ordering::Relaxed);
            let now = narf_scheduler::narf_time::monotonic_ns();
            // An asynchronously-raised signal (e.g. SIGALRM from an
            // interval timer, a cross-process kill) must break ANY park —
            // finite deadlines included: nanosleep/futex/poll are signal-
            // interruptible on Linux (-EINTR). The old `deadline ==
            // u64::MAX` restriction (guarding against a busy-spin on a
            // pending *ignored* signal) is obsolete: the return-to-user
            // delivery path consumes SIG_IGN/default-Ignore pending bits,
            // so the break costs one spurious re-execution at most. A
            // finite-deadline park that ignored signals was a de-facto
            // permanent strand when the deadline was far out (the
            // stress-ng --futex SMP hang).
            let signal_pending =
                crate::handlers::is_signal_pending(crate::handlers::current_task_id());
            if now < deadline && !signal_pending {
                // rt_sigtimedwait park: same register-then-re-check shape as
                // the own-stack `park_should_block` sigwait arm — register the
                // signal waker (every raise path fires it via `wake_signal`)
                // and break the park when a signal in the waited set (mask
                // ignored) or any deliverable signal is pending; the rewound
                // syscall re-executes and consumes / returns -EINTR.
                let sw = this.task.uctx.sigwait_set.load(Ordering::Acquire);
                if sw != 0 {
                    let tid = crate::handlers::current_task_id();
                    crate::handlers::register_signal_waker(tid, cx.waker().clone());
                    if crate::handlers::sigwait_should_wake(tid, sw) {
                        crate::handlers::drop_signal_waker(tid);
                        this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                        this.task.uctx.sigwait_set.store(0, Ordering::Release);
                        cx.waker().wake_by_ref();
                        return core::task::Poll::Pending;
                    }
                } else {
                    // Non-sigwait park — release the sticky waiter
                    // reservation (see `UserTaskCtx::sigwait_reserve`).
                    this.task.uctx.sigwait_reserve.store(0, Ordering::Release);
                    // Signal-interruptible park: register the signal waker
                    // FIRST (every raise path fires it via `wake_signal`),
                    // then RE-CHECK pending — closes the check→register
                    // window; see the own-stack `park_should_block` twin.
                    let tid = crate::handlers::current_task_id();
                    crate::handlers::register_signal_waker(tid, cx.waker().clone());
                    if crate::handlers::is_signal_pending(tid) {
                        crate::handlers::drop_signal_waker(tid);
                        this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                        if let Some(h) = this.sleep_handle.take() {
                            drop(h);
                        }
                        cx.waker().wake_by_ref();
                        return core::task::Poll::Pending;
                    }
                }
                // Parking on a blocking wait. If `sys_epoll_wait`/
                // `sys_poll` flagged this as a net I/O wait, register
                // our waker so inbound TCP data wakes us immediately
                // (crate::handlers::wake_io_waiters via the net
                // readiness hook) instead of waiting out the deadline.
                let durable_io_wait = this.task.uctx.durable_io_wait.load(Ordering::Acquire);
                if this.task.uctx.net_io_wait.load(Ordering::Acquire) && !durable_io_wait {
                    if crate::handlers::register_io_waiter(
                        crate::handlers::current_task_id(),
                        cx.waker().clone(),
                    ) {
                        // A targeted wake landed in the scan→register window and
                        // was latched; re-execute instead of parking. Closes the
                        // lost-wake race for the TARGETED wake path.
                        this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                        cx.waker().wake_by_ref();
                        return core::task::Poll::Pending;
                    }
                    // Close the window for the UNTARGETED / broadcast wake too
                    // (net/src/readiness.rs contract): the scan site snapshotted
                    // the pre-scan readiness generation into `epoll_park_gen`.
                    let encoded_epfd = this.task.uctx.epoll_wait_fd.load(Ordering::Acquire);
                    if encoded_epfd != 0 {
                        // EPOLL: the per-fd ready-list re-check is authoritative,
                        // so advance the snapshot and consult it (no coarse-
                        // generation re-exec that would spin on unrelated fds).
                        this.task
                            .uctx
                            .epoll_park_gen
                            .store(narf_net::readiness::generation(), Ordering::Release);
                        if crate::epoll::epoll_fd_has_ready(
                            crate::handlers::current_task_id(),
                            (encoded_epfd - 1) as u32,
                        ) {
                            crate::handlers::drop_io_waiter(crate::handlers::current_task_id());
                            this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                            cx.waker().wake_by_ref();
                            return core::task::Poll::Pending;
                        }
                    } else if crate::poll::installed_poll_files_ready(
                        crate::handlers::current_task_id(),
                    ) {
                        // NON-epoll poll(2)/select: authoritatively re-check THIS
                        // waiter's own installed poll files (not the coarse global
                        // generation) — re-execute iff one is ready now (including a
                        // readiness that raced the scan→register window), else park.
                        // Exact per-fd: no 100% spin on unrelated fd activity, no
                        // dropped wake. A blocking recv (no poll files) returns false
                        // and parks on its socket's targeted io-owner wake.
                        crate::handlers::drop_io_waiter(crate::handlers::current_task_id());
                        this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                        cx.waker().wake_by_ref();
                        return core::task::Poll::Pending;
                    }
                }
                if this.task.uctx.sem_wait_pending.load(Ordering::Acquire) {
                    match crate::sysvipc::register_sem_wait_waker_at(
                        crate::handlers::current_task_id(),
                        this.task.uctx.sem_wait_ipc_ns.load(Ordering::Relaxed),
                        this.task.uctx.sem_wait_id.load(Ordering::Relaxed),
                        cx.waker().clone(),
                    ) {
                        crate::sysvipc::SemParkState::Pending => {}
                        crate::sysvipc::SemParkState::Ready => {
                            crate::handlers::drop_signal_waker(crate::handlers::current_task_id());
                            this.task
                                .uctx
                                .sem_wait_pending
                                .store(false, Ordering::Release);
                            this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                            cx.waker().wake_by_ref();
                            return core::task::Poll::Pending;
                        }
                        crate::sysvipc::SemParkState::NotWaiting => {
                            this.task
                                .uctx
                                .sem_wait_pending
                                .store(false, Ordering::Release);
                        }
                    }
                }
                if this.task.uctx.msg_wait_pending.load(Ordering::Acquire) {
                    match crate::sysvipc::register_msg_wait_waker(
                        crate::handlers::current_task_id(),
                        cx.waker().clone(),
                    ) {
                        crate::sysvipc::MsgParkState::Pending => {}
                        crate::sysvipc::MsgParkState::Ready => {
                            crate::handlers::drop_signal_waker(crate::handlers::current_task_id());
                            this.task
                                .uctx
                                .msg_wait_pending
                                .store(false, Ordering::Release);
                            this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
                            cx.waker().wake_by_ref();
                            return core::task::Poll::Pending;
                        }
                        crate::sysvipc::MsgParkState::NotWaiting => {
                            this.task
                                .uctx
                                .msg_wait_pending
                                .store(false, Ordering::Release);
                        }
                    }
                }
                // FUTEX_WAIT: `sys_futex` published the futex word here.
                // Register our waker on the per-uaddr wait queue so a
                // `FUTEX_WAKE` on that word wakes us promptly (a real blocking
                // futex). Same lost-wakeup guard as net I/O: if the per-uaddr
                // wake counter advanced since the syscall's snapshot, a wake
                // raced us — clear the park and self-wake to re-enter user
                // mode (musl re-checks the word) instead of sleeping it out.
                // FUTEX_WAIT registration + stay decision, seqlocked against
                // a concurrent FUTEX_REQUEUE retarget — shared protocol in
                // `futex_park_register_and_check` (see `futex_park_seq`).
                {
                    let waker = cx.waker().clone();
                    match crate::handlers::futex_park_register_and_check(
                        &this.task.uctx,
                        crate::handlers::current_task_id(),
                        &waker,
                    ) {
                        crate::handlers::FutexParkCheck::NotWaiting
                        | crate::handlers::FutexParkCheck::Stay => {}
                        crate::handlers::FutexParkCheck::Wake => {
                            cx.waker().wake_by_ref();
                            return core::task::Poll::Pending;
                        }
                    }
                }
                if deadline == u64::MAX {
                    // Infinite park (pause / blocking poll/epoll/futex wait).
                    // Earlier this BUSY-SPUN for 1 ms per poll running the
                    // sleep pumps, then self-woke. That had two bad effects
                    // under a real HLT-ing executor (KVM): (1) the 1 ms spin
                    // charged a full burst against the fair-share budget every
                    // poll, so an I/O-bound task (epoll-parked redis) looked
                    // like a CPU hog and got Throttled — after which only an
                    // external wake, NOT the timer tick, could revive it, so a
                    // single lost readiness wake wedged it permanently; and
                    // (2) the self-wake tick-paced its re-poll, gating off-box
                    // round-trips at ~16.7 ms. NO lost-wake backstop: every
                    // infinite park — futex/signal (word/gen re-check), per-fd
                    // Readiness (durable arm-vs-set lock), AND now generic
                    // NET_IO_WAIT (targeted latch + generation compare / epoll
                    // ready-list re-check above) — closes its own check→register
                    // race, so none needs a fallback timer. Arm NO timer and rely
                    // purely on the durable wake. sleep_pumps still run in the
                    // executor's own idle path.
                    return core::task::Poll::Pending;
                }
                // Finite sleep (sys_sleep / nanosleep): PARK on the timer
                // wheel instead of self-waking. The wheel fires our waker at
                // the deadline (via the timer IRQ → take_due → deferred_wake,
                // or the executor idle path's fire_due fallback), so the
                // executor can round-robin other tasks / idle instead of
                // re-polling us every 1ms. Register once; refresh across any
                // spurious re-poll so we never leak a slot.

                // Finite io-wait park (poll/epoll with a real timeout): arm the
                // wheel at its REAL deadline. No lost-wake clamp — the io-waiter
                // fires a durable wake that normally revives us long before the
                // timeout, and the check→register race is closed above.
                let target = (park_clock, park_expiry, deadline);
                arm_park_timer(&mut this.sleep_handle, &this.task.uctx, target, cx.waker());
                if !narf_scheduler::narf_time::hrtimer::arm_callback_installed() {
                    // No clockevent programmer: self-wake so the task still
                    // makes progress (degraded, never wedged).
                    cx.waker().wake_by_ref();
                }
                return core::task::Poll::Pending;
            }
            // Deadline reached or a signal is pending — clear so the next
            // sys_sleep call doesn't see stale state, cancel any wheel slot,
            // then fall through to the normal resume path (which re-enters
            // user mode; a pending signal is delivered on the next return).
            // Drop any signal-waker entry this park registered (no-op if
            // `wake_signal` already consumed it when it fired us).
            crate::handlers::drop_signal_waker(crate::handlers::current_task_id());
            this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
            this.task.uctx.net_io_wait.store(false, Ordering::Release);
            this.task
                .uctx
                .durable_io_wait
                .store(false, Ordering::Release);
            this.task
                .uctx
                .sem_wait_pending
                .store(false, Ordering::Release);
            this.task
                .uctx
                .msg_wait_pending
                .store(false, Ordering::Release);
            // Unqueue the futex waiter this park registered (see the own-stack
            // twin above): Linux's futex_unqueue removes it on timeout/signal
            // too, so a later FUTEX_WAKE(1) can't pop a ghost.
            if let Some(key) = crate::handlers::futex_park_key(&this.task.uctx) {
                crate::handlers::futex_drop_waiter_key(key, crate::handlers::current_task_id());
            }
            this.task.uctx.futex_uaddr.store(0, Ordering::Release);
            this.task.uctx.futex_namespace.store(0, Ordering::Release);
            this.task.uctx.sigwait_set.store(0, Ordering::Release);
            if let Some(h) = this.sleep_handle.take() {
                drop(h);
            }
        }

        // sys_wait4 cooperative parking: when a blocking wait4 finds
        // no exited child yet, it sets `wait_child_pending = true`
        // and longjmps back here.  We try to reap first; if that
        // fails we store our waker (so `on_child_exit` can fire it)
        // and return `Pending` — NO `wake_by_ref`, so the task truly
        // parks until the waker fires.  On re-poll after the wake,
        // the reap should succeed and we write the result into the
        // saved UserState.rax before falling through to re-enter
        // user mode.
        if this.task.uctx.wait_child_pending.load(Ordering::Acquire) {
            let want_pid = this.task.uctx.wait_child_want_pid.load(Ordering::Acquire);
            let wait_options = this.task.uctx.wait_child_options.load(Ordering::Acquire);
            let status_ptr = this.task.uctx.wait_child_status_ptr.load(Ordering::Acquire);
            // Use the scheduler TaskId (set by CURRENT_TASK before this poll)
            // as the key to look up PENDING_EXITS. `sys_fork` stores the
            // parent's TaskId (`current_task_id()`) into PARENT_OF and
            // PENDING_EXITS, so the lookup key must also be the TaskId.
            let task_pid = crate::handlers::current_task_id();
            let mut child_status = crate::handlers::WaitStatus::default();
            let reaped = call_wait_child_check(task_pid, want_pid, wait_options, &mut child_status);
            if reaped > 0 {
                // Reap succeeded — write the wstatus (wait4) or
                // siginfo_t (waitid) to the user pointer and put the
                // syscall result (reaped pid for wait4, 0 for waitid)
                // into the saved RAX, then clear the pending flags.
                let is_waitid = this.task.uctx.wait_child_is_waitid.load(Ordering::Acquire);
                let rax = crate::handlers::finish_wait_child(
                    status_ptr,
                    is_waitid,
                    wait_options,
                    reaped,
                    child_status,
                );
                // SAFETY: `state.get()` is the `*mut UserState` (== `*mut
                // narf_scheduler::UserState`) backing this future's saved
                // frame; we own it (Pin-stable) and no other handle
                // aliases it here.
                unsafe {
                    #[cfg(target_arch = "x86_64")]
                    {
                        let us = &mut *this.task.uctx.state.get();
                        us.rax = rax;
                    }
                }
                this.task
                    .uctx
                    .wait_child_pending
                    .store(false, Ordering::Release);
                this.task
                    .uctx
                    .wait_child_is_waitid
                    .store(false, Ordering::Release);
                // Fall through to re-enter user mode with the result.
            } else {
                // No child has exited yet — register our waker so
                // `on_child_exit` can wake us, then park.
                // Double-check after registering (race: child exits
                // between the reap check above and registering here).
                register_wait_child_waker(task_pid, cx.waker().clone());
                let mut child_status2 = crate::handlers::WaitStatus::default();
                let reaped2 =
                    call_wait_child_check(task_pid, want_pid, wait_options, &mut child_status2);
                if reaped2 > 0 {
                    // Child exited in the window — remove the waker
                    // we just stored (no spurious self-wake needed),
                    // write the result, clear pending, fall through.
                    drop_wait_child_waker(task_pid);
                    let is_waitid = this.task.uctx.wait_child_is_waitid.load(Ordering::Acquire);
                    let rax = crate::handlers::finish_wait_child(
                        status_ptr,
                        is_waitid,
                        wait_options,
                        reaped2,
                        child_status2,
                    );
                    // SAFETY: `state.get()` is the `*mut UserState`
                    // backing this future's saved frame; we own it
                    // (Pin-stable) and no other handle aliases it in
                    // this scope.
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        #[cfg(target_arch = "x86_64")]
                        {
                            let us = &mut *this.task.uctx.state.get();
                            us.rax = rax;
                        }
                    }
                    this.task
                        .uctx
                        .wait_child_pending
                        .store(false, Ordering::Release);
                    this.task
                        .uctx
                        .wait_child_is_waitid
                        .store(false, Ordering::Release);
                    // Fall through to re-enter user mode.
                } else {
                    // Truly no child yet. wait4 is signal-interruptible
                    // (Linux): register a SIGNAL waker so an asynchronously
                    // raised signal — e.g. the parent's own ITIMER_REAL
                    // SIGALRM that stops its workers, fired from the timer
                    // tick while we park here — wakes us even though no child
                    // has exited. If a deliverable signal is already pending,
                    // abandon the wait with EINTR: bake -EINTR into the saved
                    // frame, clear the wait state, and fall through to
                    // re-enter user mode, where the delivery hook runs the
                    // handler. Tasks have stacks of their own outside the test
                    // harness, and there `own_stack_wait_child` restarts the
                    // call as SA_RESTART says; this arm cannot. Without this
                    // a parent blocked in wait4 while CPU-bound children spin
                    // never takes its SIGALRM — the SMP chroot_run/stress-ng
                    // hang.
                    crate::handlers::register_signal_waker(task_pid, cx.waker().clone());
                    if crate::handlers::has_interrupting_signal(task_pid) {
                        drop_wait_child_waker(task_pid);
                        // SAFETY: `state.get()` is the `*mut UserState` backing
                        // this future's saved frame; we own it (Pin-stable) and
                        // no other handle aliases it here.
                        unsafe {
                            #[cfg(target_arch = "x86_64")]
                            {
                                let us = &mut *this.task.uctx.state.get();
                                us.rax = (-4i64) as u64; // -EINTR
                            }
                        }
                        this.task
                            .uctx
                            .wait_child_pending
                            .store(false, Ordering::Release);
                        this.task
                            .uctx
                            .wait_child_is_waitid
                            .store(false, Ordering::Release);
                        // Fall through to re-enter user mode (delivers SIGALRM).
                    } else {
                        // Truly park until `on_child_exit` or `wake_signal`
                        // fires our waker.  Do NOT call wake_by_ref here.
                        return core::task::Poll::Pending;
                    }
                }
            }
        }

        // Console blocking-read park: sys_read found the input ring empty
        // and rewound RIP to re-execute the read on resume. Register our
        // waker so the serial/keyboard IRQ (push_global → BYTE_RING_WAKER →
        // deferred_wake) reschedules us. If a byte is already available
        // (raced in, or this is the wake), clear the flag and fall through
        // to re-enter user mode so the read re-runs and drains it. Else
        // return Pending with NO wake_by_ref — the task truly idles until a
        // keystroke, so the executor can halt instead of busy-polling.
        if this.task.uctx.console_read_pending.load(Ordering::Acquire) {
            narf_input::register_byte_waker(cx.waker());
            // A signal interrupts the tty read too (see `park_should_block`).
            let signal_task = crate::handlers::current_task_id();
            crate::handlers::register_signal_waker(signal_task, cx.waker().clone());
            // pending_input() (serial bytes + keyboard keys), not
            // pending_bytes() — the unified discipline drains both rings,
            // so a keystroke alone must un-park a blocked console read.
            if crate::fd::console_input_ready(
                this.task.uctx.console_read_tty.load(Ordering::Acquire),
                this.task.uctx.console_read_hangups.load(Ordering::Acquire),
            ) || crate::handlers::has_interrupting_signal(signal_task)
            {
                crate::handlers::drop_signal_waker(signal_task);
                this.task
                    .uctx
                    .console_read_pending
                    .store(false, Ordering::Release);
                // fall through to resume + re-execute the read
            } else {
                return core::task::Poll::Pending;
            }
        }

        // (Task registration happens at spawn time — `crate::task::
        // Task::new_registered` runs before the slot is enqueued, so
        // the task is resolvable from its very first instruction.)

        // Snapshot kernel CR3 EVERY poll, not once. The kernel
        // root can shift between polls — when the page allocator
        // hands out a phys-frame that was previously a PML4 page
        // (e.g. a freed init/shell user-AS root) for a fresh user
        // mmap, the OLD PML4 page contents get overwritten and
        // restoring to that phys triple-faults. The scheduler
        // already does a per-poll save/restore around the call
        // (`scheduler/src/lib.rs:1357`), so the CR3 we read here
        // is whatever it just handed us — guaranteed live for at
        // least the duration of this poll body. Cache it in
        // `saved_cr3` for the post-trap-back restore.
        {
            let cr3: u64;
            // SAFETY: reading CR3 has no side effects.
            unsafe {
                core::arch::asm!("mov {v}, cr3", v = out(reg) cr3,
                    options(nostack, preserves_flags));
            }
            this.saved_cr3.set(Some(cr3));
        }

        // Publish the per-task pointers the trap handler + hooks
        // need. The hooks dereference `current_user_task()` to find
        // the UserTaskCtx; CURRENT_JMP gives them this future's
        // JmpBuf to longjmp through. Stored before any state
        // transition so a trap that lands mid-setup still finds
        // valid slots.
        install_current(&this.task.uctx as *const UserTaskCtx as *mut UserTaskCtx);
        publish_current_task(&this.task);
        this.task.uctx.record_kernel_stack_top();
        this.task.uctx.publish_process(&mut this.process);
        jmp_slot().store(this.jmp.get(), Ordering::Release);

        // Activate the user AS. `addr_space.activate()` does the
        // MOV CR3 on x86_64.
        let _ = this.process.address_space.activate();

        // Demand-paged pages fault in on first touch after entry —
        // there is no eager page-in inside execve, matching Linux's
        // `binfmt_elf`.
        // Own-stack model: publish the just-loaded CR3 so the scheduler can
        // re-activate this AS on every kernel_switch resume (preempt/park) —
        // the poll runs only ONCE, so this is the sole point that records it.
        #[cfg(target_arch = "x86_64")]
        if narf_scheduler::stackful::user_own_stack_enabled() {
            let cr3: u64;
            // SAFETY: Reading the current CPU's CR3 register has no side-effects.
            unsafe {
                core::arch::asm!("mov {v}, cr3", v = out(reg) cr3,
                    options(nostack, nomem, preserves_flags));
            }
            narf_scheduler::stackful::set_current_user_cr3(cr3);
        }

        // Linux schedule_tail performs this only after switching to the new
        // task's mm. Taking the slot makes a fault one-shot as well: put_user
        // failure does not make clone fail and is not retried.
        complete_set_child_tid(&mut this.set_child_tid, &this.task);
        crate::task_events::fork_returned(&this.task.uctx);
        // The segment state the task starts with (`UserProcess::segs`: empty
        // for a fresh image, the parent's for fork/clone): TLS descriptors
        // and DS/ES/FS/GS, before the FS/GS bases below since a selector load
        // replaces the base. Own-stack runs this poll once per task; from then
        // on the scheduler's per-task copy is saved and restored on every
        // switch.
        if narf_scheduler::stackful::user_own_stack_enabled() {
            let segs = this.process.segs;
            narf_scheduler::stackful::set_current_user_segments(
                segs.tls,
                narf_arch::x86_64::segments::UserSelectors {
                    ds: segs.ds,
                    es: segs.es,
                    fs: segs.fs,
                    gs: segs.gs,
                },
            );
        }
        // Program the per-task TLS thread pointer. Done after CR3
        // is in place — `IA32_FS_BASE` doesn't depend on the
        // page-table root, but pairing the writes here keeps the
        // "this batch of MSRs reflects the outgoing user task"
        // mental model intact. Skipped when the binary has no
        // PT_TLS (`fs_base = None`), in which case the previous
        // task's FS base is left in place; the user code wouldn't
        // dereference `fs:` if its image declared no TLS.
        // arch_prctl-set override takes precedence over the
        // load-time process.fs_base. Without this, a user-mode
        // `arch_prctl(ARCH_SET_FS, ...)` would only stick until
        // the next preempting trap re-entered the poll body —
        // ld-musl, which does ARCH_SET_FS early in
        // `__init_libc`, would then read a stale FS_BASE and
        // SIGSEGV on the next TCB-pointer access.
        let override_fs = this.task.uctx.pending_fs_base.load(Ordering::Acquire);
        let effective_fs = if override_fs != u64::MAX {
            Some(override_fs)
        } else {
            this.process.fs_base
        };
        if let Some(fs_base) = effective_fs {
            // SAFETY: writing IA32_FS_BASE is unconditional at
            // CPL=0 long-mode; `fs_base` is a canonical user vaddr
            // (came from `stage_tls` or arch_prctl).
            // SAFETY: Valid memory or trusted environment
            unsafe {
                narf_scheduler::set_user_fs_base(fs_base);
            }
            // Publish for the own-stack kernel_switch resume path: a
            // preempted/parked task resumes WITHOUT re-running this poll, so
            // `poll_to_yield` must reload FS_BASE from the per-task slot or the
            // task runs on another thread's TLS (SMP multithread TLS corruption).
            #[cfg(target_arch = "x86_64")]
            narf_scheduler::stackful::set_current_user_fs_base(fs_base);
        }
        // The task's initial user GS base: 0 for a fresh image, the parent's
        // for a fork/clone child. Own-stack runs this poll once per task; from
        // then on the scheduler's per-task slot carries it across switches.
        #[cfg(target_arch = "x86_64")]
        if narf_scheduler::stackful::user_own_stack_enabled() {
            // SAFETY: CPL0 with the kernel GS live; the exit `swapgs` makes
            // this the user's GS.base.
            unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(this.process.gs_base) };
            narf_scheduler::stackful::set_current_user_gs_base(this.process.gs_base);
        }

        // Interrupts off across the iretq. The trap handler
        // re-enables them on its swapgs path; the hook + longjmp
        // path keeps IF=0 (per the kernel-test build's "no LAPIC
        // timer → leaving IF=1 turns the next halt_until_irq into a
        // wedge" rationale captured in commit 401b073).
        // SAFETY: cli has no memory effect.
        unsafe {
            core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
        }

        // Core scheduling: the way in is closed to a task that was evicted from
        // its core since it was dispatched (Linux enters through
        // `ret_from_fork` and its `exit_to_user_mode_loop`).
        // SAFETY: the task's own stack with no lock held, and what the task has
        // published above is what a switch restores. Interrupts stay masked.
        unsafe { narf_scheduler::stackful::settle_core_before_user_entry() };

        // CPU time: every branch below enters user mode without passing the
        // trap/syscall return hooks, so start the user span here (Linux
        // `vtime_user_enter`). The trap that ends it closes it on entry. Runs
        // before setjmp: the longjmp return lands after it, in kernel context.
        narf_scheduler::cputime::user_enter();

        // ── Per-task-own-stack model (the new path) ──────────────────
        // The task runs on its OWN kernel stack with TSS.rsp0 / SYSCALL gs:[8]
        // pointed at it (set by `poll_to_yield`). Enter user mode at the TOP of
        // that stack — `*_at_top` resets RSP so the kernel stack is EMPTY while
        // the user runs — and let the task live via traps (`try_preempt_user`)
        // + the scheduler park/exit primitives. This diverges; the poll is NOT
        // re-entered (the trap continuation is saved in the KernelTask ctx).
        if narf_scheduler::stackful::user_own_stack_enabled() {
            // Publish the FPU area so the scheduler's preempt/park can
            // preserve it across a kernel_switch. Restore is deferred until
            // this task's first FP/SIMD instruction; integer-only slices avoid
            // both XSAVE and XRSTOR.
            narf_scheduler::stackful::set_current_user_fpu(&*this.fpu as *const FpuArea as *mut u8);
            narf_scheduler::stackful::set_current_user_pkru(this.pkru);
            narf_scheduler::stackful::arm_current_user_fpu();
            interrupt_first_entry(&this.task.uctx);
            let top = narf_scheduler::stackful::current_stackful_stack_top();
            match this.state {
                TaskState::Initial => {
                    this.state = TaskState::Running;
                    let entry = this.process.entry.0.as_u64();
                    let rsp = this.process.stack_top.as_u64();
                    if this.process.ia32 {
                        // An IA-32 image (Linux `start_thread_ia32`): CS =
                        // __USER32_CS with the fresh-image data segments. The
                        // i386 ABI has no register argument at entry.
                        // SAFETY: AS activated + entry/rsp mapped (below 4 GiB)
                        // by construction; never returns (iretq into CPL=3 in
                        // compatibility mode on this task's stack top).
                        unsafe {
                            narf_arch::x86_64::user_mode::enter_user_mode_compat_at_top(
                                entry, rsp, top,
                            )
                        }
                    }
                    if let Some(arg) = this.process.entry_arg {
                        // SAFETY: AS activated + entry/rsp mapped by construction;
                        // never returns (iretq into CPL=3 on this task's stack top).
                        unsafe {
                            narf_scheduler::enter_user_mode_with_arg_at_top(entry, rsp, arg, top)
                        }
                    } else {
                        // SAFETY: AS activated + entry/rsp mapped by construction;
                        // never returns (iretq into CPL=3 on this task's stack top).
                        unsafe { narf_scheduler::enter_user_mode_at_top(entry, rsp, top) }
                    }
                }
                TaskState::Running => {
                    narf_lib::perf::ctx_switch();
                    if this.process.ia32 {
                        // SAFETY: as below; the child resumes in compatibility
                        // mode, as its parent trapped (`in_compat_mode`).
                        unsafe {
                            narf_arch::x86_64::user_mode::enter_user_mode_compat_resume_at_top(
                                this.task.uctx.state.get(),
                                top,
                            )
                        }
                    }
                    // SAFETY: `ctx.state` holds a prior trap-from-user snapshot
                    // (fork child / re-image); resume it on the empty stack top.
                    unsafe {
                        narf_scheduler::enter_user_mode_resume_at_top(
                            this.task.uctx.state.get(),
                            top,
                        )
                    }
                }
                TaskState::Exited => unreachable!("guarded above"),
            }
            // unreachable — the `*_at_top` calls diverge.
        }

        // ── Legacy longjmp model (the old path) ──────────────────────
        // setjmp. On the initial call returns 0; the hooks longjmp
        // back here with a non-zero EXIT_REASON_*.
        // SAFETY: jmp is a valid, properly-aligned JmpBuf for the
        // duration of this `poll` body (Pin guarantees stable
        // address; UnsafeCell gives interior mutability without
        // creating an aliased &mut while the longjmp executes).
        // SAFETY: Valid memory or trusted environment
        let saved = unsafe { narf_scheduler::setjmp(this.jmp.get()) };

        if saved == 0 {
            // Restore this task's x87/SSE register file before re-entering
            // user mode. Without this a task resuming after preemption
            // (especially on a different CPU under migration) would run
            // with whatever XMM/x87 the previously-polled user task left
            // behind — corrupting an in-flight `memcpy`/`memset`. The
            // kernel is `+soft-float` so nothing has touched the FPU since
            // the matching `FXSAVE` on the last trap-return.
            // SAFETY: `fpu` is a live FpuArea (≥FPU_AREA_SIZE, 64-aligned; Pin
            // keeps the future's address stable); CR4.OSFXSR/OSXSAVE is set on
            // every CPU; the buffer lives in kernel memory mapped in the
            // active (user) AS's kernel half.
            unsafe {
                narf_arch::x86_64::xsave::fpu_restore(&*this.fpu as *const FpuArea as *const u8);
            }
            match this.state {
                TaskState::Initial => {
                    this.state = TaskState::Running;
                    let entry = this.process.entry.0.as_u64();
                    let rsp = this.process.stack_top.as_u64();
                    // SAFETY: the AS is activated and the user
                    // mappings cover entry + rsp by construction
                    // (load_user_process_with mapped them). Never
                    // returns — control reaches CPL=3. When the
                    // process carries an entry_arg (clone(2) for
                    // pthread start), deliver it as the first
                    // SysV integer arg (RDI). An IA-32 image enters
                    // in compatibility mode instead, with no argument.
                    if this.process.ia32 {
                        // SAFETY: as below; entry/rsp are below 4 GiB.
                        unsafe { narf_arch::x86_64::user_mode::enter_user_mode_compat(entry, rsp) }
                    }
                    if let Some(arg) = this.process.entry_arg {
                        // SAFETY: the AS is activated and the user
                        // mappings cover `entry` + `rsp` by construction
                        // (`load_user_process_with` mapped them); `arg`
                        // is the clone(2) start argument delivered in
                        // RDI. Never returns — control reaches CPL=3.
                        // SAFETY: Valid memory or trusted environment
                        unsafe { narf_scheduler::enter_user_mode_with_arg(entry, rsp, arg) }
                    } else {
                        // SAFETY: as above — AS activated, `entry`/`rsp`
                        // mapped by construction; never returns (iretq
                        // into CPL=3).
                        // SAFETY: Valid memory or trusted environment
                        unsafe { narf_scheduler::enter_user_mode(entry, rsp) }
                    }
                }
                TaskState::Running => {
                    // SAFETY: a prior poll's trap path populated
                    // `ctx.state` via `TrapContext::save_user_state`;
                    // the AS is re-activated and kernel state (TSS rsp0,
                    // GS) is still correct from first entry. Never
                    // returns — iretq resumes the saved user frame.
                    narf_lib::perf::ctx_switch();
                    if this.process.ia32 {
                        // SAFETY: as below, resuming in compatibility mode.
                        unsafe {
                            narf_arch::x86_64::user_mode::enter_user_mode_compat_resume(
                                this.task.uctx.state.get(),
                            )
                        }
                    }
                    // SAFETY: Valid memory or trusted environment
                    unsafe { narf_scheduler::enter_user_mode_resume(this.task.uctx.state.get()) }
                }
                TaskState::Exited => unreachable!("guarded above"),
            }
        }

        // The trap returned control here: this user run-slice just ended.
        // Save this task's x87/SSE register file. The trap left the
        // user's live XMM/x87 in the hardware registers (the kernel is
        // `+soft-float` and never touches them), and the executor is
        // about to poll other user tasks that WILL clobber them. FXSAVE
        // snapshots them so the next resume's FXRSTOR restores exactly
        // this task's FPU state — the crux of preserving an in-flight
        // user `memcpy` across preemption + migration.
        // SAFETY: `fpu` is a live FpuArea (≥FPU_AREA_SIZE, 64-aligned); the
        // user AS is still active here (CR3 restore is below) and `fpu`
        // is in its kernel half; CR4.OSFXSR/OSXSAVE is set.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            narf_arch::x86_64::xsave::fpu_save(&mut *this.fpu as *mut FpuArea as *mut u8);
        }

        // Longjmp path: a hook fired, control is back on the
        // kernel-side stack. Restore the kernel's saved CR3 + zero
        // KERNEL_GS_BASE + keep IF=0 (cli, NOT sti — see commit
        // 401b073 for the rationale: the kernel-test build never
        // enables the LAPIC timer, so a halt_until_irq with IF=1
        // wedges).
        let cr3 = this.saved_cr3.get().expect("saved_cr3 set on entry");
        // SAFETY: CR3 came from a `mov cr3` snapshot taken on the
        // same kernel root; restoring it is safe.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!("mov cr3, {v}", v = in(reg) cr3,
                options(nostack, preserves_flags));
            const IA32_KERNEL_GS_BASE: u32 = 0xC0000102;
            core::arch::asm!(
                "wrmsr",
                in("ecx") IA32_KERNEL_GS_BASE,
                in("eax") 0u32,
                in("edx") 0u32,
                options(nostack, preserves_flags),
            );
            core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
        }

        // Tear down the published per-task pointers before we
        // return to the executor; an unrelated trap on the next
        // round must not see this future's slots.
        clear_current();
        jmp_slot().store(core::ptr::null_mut(), Ordering::Release);

        let reason = saved as u32;
        if reason == EXIT_REASON_EXITED {
            // Flip the refcounted task to ZOMBIE. It stays resolvable
            // (carrying its exit code) until the parent reaps it —
            // `crate::task::release_task` drops the registry ref there.
            // The future's own `Arc<Task>` keeps the `UserTaskCtx`
            // alive until the executor drops this slot, so no wake can
            // dangle regardless of ordering.
            crate::task::mark_zombie(crate::handlers::current_task_id());
            // Fan out to per-pid observers (FB connections, fd
            // tables, future ipc rings) before flipping state so
            // any subsystem that wants to inspect the live process
            // sees it pre-teardown.
            notify_task_exited(this.process.pid.raw(), crate::handlers::current_task_id());
            this.state = TaskState::Exited;
            core::task::Poll::Ready(())
        } else if reason == EXIT_REASON_EXECVE {
            // sys_execve handed us a pre-built ExecRequest: swap
            // the future's UserProcess to point at the new image's
            // AS / entry / stack, transition back to Initial so
            // the next iteration of the polling routine enters
            // user mode at the new entry, and immediately re-poll.
            // POSIX execve(2) preserves the task's PID, fd table,
            // brk top, and signal handler table — those live in
            // crate-side tables keyed by pid, untouched here.
            let req_ptr = this
                .task
                .uctx
                .pending_exec
                .swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !req_ptr.is_null() {
                // SAFETY: the syscall handler allocated this with
                // `Box::into_raw(Box::new(ExecRequest{..}))` and
                // published the pointer into `pending_exec` before
                // longjmp'ing here; we're the sole consumer.
                // SAFETY: Valid memory or trusted environment
                let req = unsafe { alloc::boxed::Box::from_raw(req_ptr) };
                #[cfg(feature = "native-ring")]
                crate::handlers::native_exec_commit(&this.task);
                this.process.address_space = req.new_as;
                crate::perf_event::exec_mm_switched(this.process.address_space.identity());
                this.process.entry = crate::EntryPoint(narf_memory::VirtAddr::new(req.entry));
                this.process.stack_top = narf_memory::VirtAddr::new(req.stack_top);
                this.process.fs_base = req.fs_base;
                // The new image's mode, and no TLS slots or selectors from the
                // old one (Linux `flush_thread` / `start_thread_common`).
                this.process.ia32 = req.ia32;
                this.process.segs = crate::UserSegments::default();
                this.state = TaskState::Initial;
            }
            // Repoll — the next iteration runs the Initial-state
            // path which calls activate() on the new AS and
            // enter_user_mode at the new entry.
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        } else {
            // EXIT_REASON_YIELDED or any unknown reason — repoll.
            // Wake immediately so the executor visits us again on
            // the next round.
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        }
    }
}

// ── aarch64 polling future ─────────────────────────────────────────

/// Aarch64 sibling of the x86_64 UserTaskFuture. Same lifecycle:
/// install_current → activate user TTBR0 → setjmp → eret to EL0 →
/// trap-back longjmps into the polling routine via CURRENT_JMP.
///
/// `activate()` on aarch64 swaps TTBR0_EL1 to the AS's root; the
/// kernel keeps reading/writing through TTBR1's high-half mapping
/// (every kernel-side phys access goes through
/// `PhysAddr::kernel_ptr` / `kernel_mut_ptr`). If `activate()`
/// returns Err (e.g. unset root, unsupported arch fallback), we
/// degrade gracefully — fan out exit observers + return
/// `Poll::Ready(())` — so the future never crashes the executor.
#[cfg(target_arch = "aarch64")]
pub struct UserTaskFuture {
    process: crate::UserProcess,
    /// Refcounted task object — see the x86_64 sibling's field doc.
    task: alloc::sync::Arc<crate::task::Task>,
    jmp: UnsafeCell<JmpBuf>,
    /// Complete EL0 FP/SIMD register file. Boxed so the pointer published to
    /// the scheduler remains stable across task migration and adapter moves.
    fp: alloc::boxed::Box<narf_scheduler::UserFpState>,
    state: TaskState,
    /// One-shot CLONE_CHILD_SETTID target, consumed after TTBR0 switches to
    /// the child and before its first EL0 instruction.
    set_child_tid: Option<u64>,
}

#[cfg(target_arch = "aarch64")]
impl core::fmt::Debug for UserTaskFuture {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserTaskFuture")
            .field("pid", &self.process.pid)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[cfg(target_arch = "aarch64")]
// SAFETY: identical reasoning to the x86_64 impl — single-CPU
// cooperative executor, the future never escapes the executor's
// Pin<Box<...>>, the UnsafeCell-wrapped JmpBuf is only written by
// poll between install_current and setjmp.
unsafe impl Send for UserTaskFuture {}

#[cfg(target_arch = "aarch64")]
impl UserTaskFuture {
    /// Construct a fresh polling future for `process`, bound to its
    /// pre-registered refcounted `task`. Hand to
    /// `narf_scheduler::spawn_user` under the same reserved `TaskId`.
    pub fn new(process: crate::UserProcess, task: alloc::sync::Arc<crate::task::Task>) -> Self {
        Self {
            process,
            task,
            jmp: UnsafeCell::new(JmpBuf::default()),
            fp: alloc::boxed::Box::new(narf_scheduler::UserFpState::zeroed()),
            state: TaskState::Initial,
            set_child_tid: None,
        }
    }

    /// Construct a polling future seeded with a pre-populated
    /// `UserState`. First poll calls `enter_user_mode_resume`
    /// against the saved state instead of `enter_user_mode(pc,
    /// sp)`. Used by `sys_fork` so the child wakes at the
    /// parent's post-`svc #0` PC with x0=0 / x1=0 (POSIX fork
    /// return).
    pub fn resume_with(
        process: crate::UserProcess,
        task: alloc::sync::Arc<crate::task::Task>,
        state: UserState,
        parent_fp: Option<crate::syscall::UserFpBytes>,
    ) -> Self {
        // SAFETY: the task was just registered and never enqueued —
        // no other CPU can touch its `uctx` yet.
        unsafe {
            *task.uctx.state.get() = state;
        }
        let mut fp = alloc::boxed::Box::new(narf_scheduler::UserFpState::zeroed());
        // The child starts with the parent's Q/FPCR/FPSR as they stood at the
        // `svc`, AAPCS64's callee-saved d8-d15 included (Linux
        // `arch_dup_task_struct`, arch/arm64/kernel/process.c, saves the
        // effective FPSIMD state, a tracer's writes included, before copying
        // it). That image is the one the exception entry saved in the
        // parent's trap frame: kernel code is hard-float, so the live
        // registers no longer hold it here.
        // Synthetic test contexts carry no frame image: their child starts
        // with the zeroed state, never the live registers, which hold kernel
        // values.
        if let Some(bytes) = parent_fp {
            // SAFETY: `fp` is a live 528-byte UserFpState and `bytes` is the
            // same layout (Q0..Q31, FPCR, FPSR); they do not overlap.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), fp.as_mut_ptr(), bytes.len()) };
        }
        Self {
            process,
            task,
            jmp: UnsafeCell::new(JmpBuf::default()),
            fp,
            state: TaskState::Running,
            set_child_tid: None,
        }
    }

    pub fn process(&self) -> &crate::UserProcess {
        &self.process
    }

    pub fn task_state(&self) -> TaskState {
        self.state
    }

    fn set_child_tid(&mut self, uaddr: u64) {
        self.set_child_tid = Some(uaddr);
    }
}

#[cfg(target_arch = "aarch64")]
impl core::future::Future for UserTaskFuture {
    type Output = ();

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        // SAFETY: don't move out of Pin; only project to fields
        // whose address stability we own.
        // SAFETY: Valid memory or trusted environment
        let this = unsafe { self.get_unchecked_mut() };

        this.task.uctx.install_scheduler_waker(cx.waker());

        if this.state == TaskState::Exited {
            return core::task::Poll::Ready(());
        }

        // Job-control stop: keep a stopped task parked until SIGCONT
        // (or SIGKILL) — see the x86_64 sibling body for rationale.
        // Freezer: no user code runs during a freeze. The thaw fires
        // `cx.waker()`; under own-stack this is the first entry only, and
        // the park loops' `refrigerator` holds the task after that.
        if narf_power::freezer::try_to_freeze(crate::handlers::current_task_id(), cx.waker()) {
            note_frozen_park(&this.task.uctx);
            return core::task::Poll::Pending;
        }
        if park_while_stopped(cx.waker()) {
            return core::task::Poll::Pending;
        }

        // sys_sleep park-via-deadline + throttle (mirrors x86_64 —
        // see the sibling poll body for the rationale).
        let deadline = this.task.uctx.sleep_deadline_ns.load(Ordering::Acquire);
        if deadline != 0 {
            let now = narf_scheduler::narf_time::monotonic_ns();
            // Break ANY park (finite deadlines included — Linux
            // interruptible-sleep semantics; see the x86_64 sibling) on an
            // async deliverable pending signal. A sigwait park (non-zero
            // `sigwait_set`, finite deadline or not) additionally breaks on
            // a pending signal in its waited set (mask ignored) so the
            // rewound rt_sigtimedwait re-executes and consumes it.
            let tid = crate::handlers::current_task_id();
            let sw = this.task.uctx.sigwait_set.load(Ordering::Acquire);
            let signal_pending = crate::handlers::has_interrupting_signal(tid)
                || (sw != 0 && crate::handlers::sigwait_should_wake(tid, sw));
            if now < deadline && !signal_pending {
                const PARK_CHUNK_NS: u64 = 1_000_000;
                let chunk_end = now.saturating_add(PARK_CHUNK_NS).min(deadline);
                while narf_scheduler::narf_time::monotonic_ns() < chunk_end {
                    crate::handlers::sleep_pumps::run();
                    core::hint::spin_loop();
                }
                cx.waker().wake_by_ref();
                return core::task::Poll::Pending;
            }
            this.task.uctx.sleep_deadline_ns.store(0, Ordering::Release);
            this.task.uctx.sigwait_set.store(0, Ordering::Release);
        }

        // sys_wait4 cooperative parking (mirrors x86_64 poll body).
        if this.task.uctx.wait_child_pending.load(Ordering::Acquire) {
            let want_pid = this.task.uctx.wait_child_want_pid.load(Ordering::Acquire);
            let wait_options = this.task.uctx.wait_child_options.load(Ordering::Acquire);
            let status_ptr = this.task.uctx.wait_child_status_ptr.load(Ordering::Acquire);
            // Use the scheduler TaskId (set by CURRENT_TASK before this poll)
            // as the key to look up PENDING_EXITS. `sys_fork` stores the
            // parent's TaskId (`current_task_id()`) into PARENT_OF and
            // PENDING_EXITS, so the lookup key must also be the TaskId.
            let task_pid = crate::handlers::current_task_id();
            let mut child_status = crate::handlers::WaitStatus::default();
            let reaped = call_wait_child_check(task_pid, want_pid, wait_options, &mut child_status);
            if reaped > 0 {
                let is_waitid = this.task.uctx.wait_child_is_waitid.load(Ordering::Acquire);
                let rax = crate::handlers::finish_wait_child(
                    status_ptr,
                    is_waitid,
                    wait_options,
                    reaped,
                    child_status,
                );
                // SAFETY: `state.get()` is the `*mut UserState`
                // (== `*mut narf_scheduler::UserState`) backing this
                // future's saved frame; we own it (Pin-stable) and no
                // other handle aliases it here.
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    #[cfg(target_arch = "aarch64")]
                    {
                        // On aarch64 x0 is the return register.
                        let us = &mut *this.task.uctx.state.get();
                        us.x[0] = rax;
                    }
                }
                this.task
                    .uctx
                    .wait_child_pending
                    .store(false, Ordering::Release);
                this.task
                    .uctx
                    .wait_child_is_waitid
                    .store(false, Ordering::Release);
            } else {
                register_wait_child_waker(task_pid, cx.waker().clone());
                let mut child_status2 = crate::handlers::WaitStatus::default();
                let reaped2 =
                    call_wait_child_check(task_pid, want_pid, wait_options, &mut child_status2);
                if reaped2 > 0 {
                    drop_wait_child_waker(task_pid);
                    let is_waitid = this.task.uctx.wait_child_is_waitid.load(Ordering::Acquire);
                    let rax = crate::handlers::finish_wait_child(
                        status_ptr,
                        is_waitid,
                        wait_options,
                        reaped2,
                        child_status2,
                    );
                    // SAFETY: `state.get()` is the `*mut UserState`
                    // backing this future's saved frame; we own it
                    // (Pin-stable) and no other handle aliases it here.
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        #[cfg(target_arch = "aarch64")]
                        {
                            let us = &mut *this.task.uctx.state.get();
                            us.x[0] = rax;
                        }
                    }
                    this.task
                        .uctx
                        .wait_child_pending
                        .store(false, Ordering::Release);
                    this.task
                        .uctx
                        .wait_child_is_waitid
                        .store(false, Ordering::Release);
                } else {
                    // wait4 is signal-interruptible (Linux): register a SIGNAL
                    // waker so an async signal (e.g. ITIMER_REAL SIGALRM fired
                    // from the timer tick while parked) wakes us even with no
                    // child exit; if a deliverable signal is already pending,
                    // abandon the wait with EINTR and fall through to deliver.
                    // See the x86_64 poll for the full rationale.
                    crate::handlers::register_signal_waker(task_pid, cx.waker().clone());
                    if crate::handlers::has_interrupting_signal(task_pid) {
                        drop_wait_child_waker(task_pid);
                        // SAFETY: `state.get()` is the `*mut UserState` backing
                        // this future's saved frame; we own it (Pin-stable) and
                        // no other handle aliases it here.
                        unsafe {
                            #[cfg(target_arch = "aarch64")]
                            {
                                let us = &mut *this.task.uctx.state.get();
                                us.x[0] = (-4i64) as u64; // -EINTR
                            }
                        }
                        this.task
                            .uctx
                            .wait_child_pending
                            .store(false, Ordering::Release);
                        this.task
                            .uctx
                            .wait_child_is_waitid
                            .store(false, Ordering::Release);
                        // Fall through to re-enter user mode (delivers SIGALRM).
                    } else {
                        return core::task::Poll::Pending;
                    }
                }
            }
        }

        // (Task registration happens at spawn time — see the x86_64
        // sibling poll for the rationale.)

        // Confirm and activate the user AS. The scheduler already installed
        // this root for the poll; AddressSpace::activate detects the identical
        // `(root, ASID)` and takes its no-op fast path. Preserve the error path
        // for an unset root or unsupported architecture fallback.
        if this.process.address_space.activate().is_err() {
            // No state change — the task essentially never ran
            // user code. Fan out the exit observers and resolve.
            crate::task::mark_zombie(crate::handlers::current_task_id());
            notify_task_exited(this.process.pid.raw(), crate::handlers::current_task_id());
            this.state = TaskState::Exited;
            return core::task::Poll::Ready(());
        }

        // Publish per-task pointers the trap path consults.
        install_current(&this.task.uctx as *const UserTaskCtx as *mut UserTaskCtx);
        publish_current_task(&this.task);
        this.task.uctx.record_kernel_stack_top();
        this.task.uctx.publish_process(&mut this.process);
        jmp_slot().store(this.jmp.get(), Ordering::Release);

        // Linux schedule_tail performs this only after switching to the new
        // task's mm. Faults are ignored and the slot is never retried.
        complete_set_child_tid(&mut this.set_child_tid, &this.task);
        crate::task_events::fork_returned(&this.task.uctx);

        // Program an explicit per-task TPIDR_EL0 after activating the task AS.
        // `process.fs_base` now carries a kernel-staged variant-I thread
        // pointer for every image: `process.rs` runs `tls::stage_tls` on both
        // arches, synthesising a TCB-only template when the binary has no
        // PT_TLS. It used to be `None` here (staging was x86_64-only), so this
        // wrote 0 and a fresh aarch64 image entered EL0 with no thread pointer
        // at all — anything reading `tpidr_el0` got zero until its own runtime
        // wrote one. clone/fork still supplies Some(live_parent_tls), including
        // Some(0). Never inherit whichever user thread ran previously here.
        let tls_base = this.process.fs_base.unwrap_or(0);
        // SAFETY: TPIDR_EL0 is writable at EL1 without affecting EL1 TLS.
        unsafe {
            narf_scheduler::set_user_tls_base(tls_base);
        }
        if narf_scheduler::stackful::user_own_stack_enabled() {
            narf_scheduler::stackful::set_current_user_tls_base(tls_base);
        }

        // Core scheduling: see the x86_64 poll.
        // SAFETY: the task's own stack with no lock held, and what the task has
        // published above is what a switch restores. Interrupts stay masked
        // until the `eret`, which takes EL0's DAIF from SPSR.
        unsafe { narf_scheduler::stackful::settle_core_before_user_entry() };

        // CPU time: start the user span (see the x86_64 poll). Before
        // setjmp, so the legacy longjmp return lands in kernel context.
        narf_scheduler::cputime::user_enter();

        // Own-stack AArch64 execution mirrors x86_64: reset SP_EL1 to the
        // task stack top before ERET, then preserve the live vector frame via
        // kernel_switch on preemption/park. This branch never re-enters the
        // polling future; exit_current_stackful completes the adapter directly.
        if narf_scheduler::stackful::user_own_stack_enabled() {
            // Masked from here to the `eret`, which takes EL0's DAIF from
            // SPSR. A preemption between publishing `fp` and loading it would
            // otherwise save this CPU's live kernel vector registers over it.
            // SAFETY: msr DAIFSet has no memory effect.
            unsafe {
                core::arch::asm!(
                    "msr DAIFSet, #0xF",
                    options(nomem, nostack, preserves_flags)
                );
            }
            narf_scheduler::stackful::set_current_user_fpu(this.fp.as_mut_ptr());
            interrupt_first_entry(&this.task.uctx);
            let top = narf_scheduler::stackful::current_stackful_stack_top();
            // The user FP/SIMD state goes in last, right before each `eret`:
            // kernel code is hard-float, so any call after the restore could
            // overwrite vector registers the task is about to see.
            let fp = this.fp.as_ptr();
            match this.state {
                TaskState::Initial => {
                    this.state = TaskState::Running;
                    let pc = this.process.entry.0.as_u64();
                    let sp = this.process.stack_top.as_u64();
                    if let Some(arg) = this.process.entry_arg {
                        // SAFETY: `fp` is a live, aligned UserFpState and FPEN
                        // is enabled; active TTBR0 maps pc/sp; top is this
                        // task's dedicated EL1 exception-stack top.
                        unsafe {
                            narf_arch::aarch64::restore_user_fp_state(fp);
                            narf_scheduler::enter_user_mode_with_arg_at_top(pc, sp, arg, top)
                        }
                    } else {
                        // SAFETY: same FP-state, mapping and stack ownership
                        // invariants.
                        unsafe {
                            narf_arch::aarch64::restore_user_fp_state(fp);
                            narf_scheduler::enter_user_mode_at_top(pc, sp, top)
                        }
                    }
                }
                TaskState::Running => {
                    narf_lib::perf::ctx_switch();
                    // SAFETY: `fp` is a live, aligned UserFpState and FPEN is
                    // enabled; state came from a prior EL0 trap/fork snapshot;
                    // top is the current stackful task's empty exception stack.
                    unsafe {
                        narf_arch::aarch64::restore_user_fp_state(fp);
                        narf_scheduler::enter_user_mode_resume_at_top(
                            this.task.uctx.state.get(),
                            top,
                        )
                    }
                }
                TaskState::Exited => unreachable!("guarded above"),
            }
        }

        // Mask all DAIF (IRQ/FIQ/SError/Debug) across the eret —
        // the EL0 entry's SPSR carries the user-mode DAIF; the
        // trap-back path keeps DAIF masked through the longjmp.
        // SAFETY: msr DAIFSet has no memory effect.
        unsafe {
            core::arch::asm!(
                "msr DAIFSet, #0xF",
                options(nomem, nostack, preserves_flags)
            );
        }

        // setjmp. On the initial call returns 0; the hooks
        // longjmp back here with a non-zero EXIT_REASON_*.
        // SAFETY: jmp is a valid JmpBuf for the duration of this
        // poll body; Pin pins the address.
        // SAFETY: Valid memory or trusted environment
        let saved = unsafe { narf_scheduler::setjmp(this.jmp.get()) };

        if saved == 0 {
            match this.state {
                TaskState::Initial => {
                    this.state = TaskState::Running;
                    let pc = this.process.entry.0.as_u64();
                    let sp = this.process.stack_top.as_u64();
                    // SAFETY: AS is activated; the user mappings
                    // for pc + sp live in the now-active TTBR0.
                    // SAFETY: Valid memory or trusted environment
                    unsafe { narf_scheduler::enter_user_mode(pc, sp) }
                }
                TaskState::Running => {
                    // SAFETY: a prior poll's trap path populated
                    // ctx.state via TrapContext::save_user_state.
                    narf_lib::perf::ctx_switch();
                    // SAFETY: Valid memory or trusted environment
                    unsafe { narf_scheduler::enter_user_mode_resume(this.task.uctx.state.get()) }
                }
                TaskState::Exited => unreachable!("guarded above"),
            }
        }

        // Longjmp path: a hook fired, control is back on the kernel-side
        // stack. TTBR0 still names this task's tagged user root; the scheduler
        // owns restoration of the saved incoming `(root, ASID)` immediately
        // after this poll returns. Restoring here would be redundant and a
        // full TLBI would defeat lifetime-scoped ASID retention.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!(
                "msr DAIFSet, #0xF",
                options(nomem, nostack, preserves_flags)
            );
        }

        clear_current();
        jmp_slot().store(core::ptr::null_mut(), Ordering::Release);

        let reason = saved as u32;
        if reason == EXIT_REASON_EXITED {
            crate::task::mark_zombie(crate::handlers::current_task_id());
            notify_task_exited(this.process.pid.raw(), crate::handlers::current_task_id());
            this.state = TaskState::Exited;
            core::task::Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn user_task_yield_hook(_uctx: *mut UserTaskCtx) -> ! {
    let p = jmp_slot().load(Ordering::Acquire);
    if p.is_null() {
        narf_scheduler::halt_forever();
    }
    // SAFETY: same contract as the x86_64 sibling — the polling
    // routine guarantees CURRENT_JMP points at a live JmpBuf for
    // the duration of the user-mode round-trip.
    // SAFETY: Valid memory or trusted environment
    unsafe { narf_scheduler::longjmp(p as *const _, EXIT_REASON_YIELDED as u64) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn user_task_exit_hook(_uctx: *mut UserTaskCtx) -> ! {
    let p = jmp_slot().load(Ordering::Acquire);
    if p.is_null() {
        narf_scheduler::halt_forever();
    }
    // SAFETY: same as above.
    unsafe { narf_scheduler::longjmp(p as *const _, EXIT_REASON_EXITED as u64) }
}

#[cfg(target_arch = "aarch64")]
unsafe fn user_task_execve_hook(_uctx: *mut UserTaskCtx) -> ! {
    let p = jmp_slot().load(Ordering::Acquire);
    if p.is_null() {
        narf_scheduler::halt_forever();
    }
    // SAFETY: legacy-only fallback; CURRENT_JMP names this poll's live buffer.
    unsafe { narf_scheduler::longjmp(p as *const _, EXIT_REASON_EXECVE as u64) }
}

#[cfg(target_arch = "aarch64")]
pub fn install_user_task_hooks() {
    install_yield_hook(user_task_yield_hook);
    install_exit_hook(user_task_exit_hook);
    install_execve_hook(user_task_execve_hook);
    install_freezer_hooks();
    crate::io_mux::install_clock_was_set_hook();
    narf_scheduler::stackful::set_user_perf_switch_hook(crate::perf_event::on_task_switch);
    narf_scheduler::stackful::set_user_perf_idle_hook(crate::perf_event::on_idle);
    // Task-bound software counters (page faults, migrations, alignment,
    // cgroup switches) are attributed through this hook by `narf_lib::perf`.
    narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
    narf_bpf::prog::set_unload_hook(crate::perf_event::on_bpf_unload);
    crate::perf_event::hotplug::install_hooks();
    narf_lib::kstat::set_task_fault_hook(crate::task::count_current_faults);
    narf_scheduler::stackful::set_park_syscall_hook(crate::handlers::park_syscall_frame);
    narf_scheduler::stackful::enable_user_own_stack();
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[derive(Debug)]
pub struct UserTaskFuture {
    _process: crate::UserProcess,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
impl UserTaskFuture {
    pub fn new(process: crate::UserProcess, _task: alloc::sync::Arc<crate::task::Task>) -> Self {
        Self { _process: process }
    }

    pub fn resume_with(
        process: crate::UserProcess,
        _task: alloc::sync::Arc<crate::task::Task>,
        _state: UserState,
        _parent_fp: Option<crate::syscall::UserFpBytes>,
    ) -> Self {
        Self { _process: process }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
impl core::future::Future for UserTaskFuture {
    type Output = ();
    fn poll(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        core::task::Poll::Ready(())
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn install_user_task_hooks() {}

// ── User-task spawn entry points ────────────────────────────────────
//
// ALL user-task spawns (boot init, fork, clone) go through these helpers so
// the refcounted `Task` is registered under its reserved `TaskId` BEFORE the
// slot is enqueued — the task must be resolvable via `crate::task::task_get`
// from its very first instruction.

/// A registered user task which has not yet been made runnable.
///
/// Fork-like syscalls must install all of the child's inherited kernel state
/// (fd table, namespaces, signal state, cgroup membership, and so on) before
/// its first instruction can run.  In particular, `posix_spawn` commonly
/// performs an immediate `execveat(AT_EMPTY_PATH)` through an inherited fd;
/// enqueuing before `fd::fork` creates an SMP race where that lookup observes
/// no child table and spuriously returns `ENOENT`.
pub struct PendingUserProcess {
    id: narf_scheduler::TaskId,
    future: Option<UserTaskFuture>,
    owner: alloc::sync::Arc<crate::task::Task>,
    spec: narf_scheduler::TaskSpec,
    addr_space: alloc::sync::Arc<narf_memory::AddressSpace>,
    /// Its kernel stack, if that was made first.
    stack: Option<narf_scheduler::stackful::UserStack>,
}

impl core::fmt::Debug for PendingUserProcess {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingUserProcess")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl PendingUserProcess {
    /// The reserved task id, usable as the key for inheritance state before
    /// [`Self::spawn`] publishes the task to the scheduler.
    pub const fn task_id(&self) -> narf_scheduler::TaskId {
        self.id
    }

    /// The kernel stack that the task is to run on.
    pub(crate) fn set_kernel_stack(&mut self, stack: narf_scheduler::stackful::UserStack) {
        self.stack = Some(stack);
    }

    /// Arm the one-shot CLONE_CHILD_SETTID write before publishing this task.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn set_child_tid(&mut self, uaddr: u64) {
        self.future
            .as_mut()
            .expect("pending future")
            .set_child_tid(uaddr);
    }

    /// Publish this fully initialized task to the scheduler.
    pub fn spawn(mut self) -> narf_scheduler::TaskId {
        let future = self.future.take().expect("pending future");
        let (addr_space, stack) = (self.addr_space.clone(), self.stack.take());
        narf_scheduler::spawn_user_on(self.id, future, self.spec, addr_space, stack)
    }
}

impl Drop for PendingUserProcess {
    fn drop(&mut self) {
        if self.future.is_some() {
            crate::task::abort_prepared_registration(&self.owner);
        }
    }
}

fn prepare_user_process(
    process: crate::UserProcess,
    future: impl FnOnce(crate::UserProcess, alloc::sync::Arc<crate::task::Task>) -> UserTaskFuture,
    spec: narf_scheduler::TaskSpec,
) -> PendingUserProcess {
    let id = narf_scheduler::alloc_user_task_id();
    let addr_space = process.address_space.clone();
    let task = crate::task::Task::new_registered(id.raw(), process.pid.raw());
    PendingUserProcess {
        id,
        future: Some(future(process, task.clone())),
        owner: task,
        spec,
        addr_space,
        stack: None,
    }
}

/// Register a fresh user task without making it runnable.  Callers that need
/// no child-state setup should use [`spawn_user_process`] instead.
pub fn prepare_user_process_initial(
    process: crate::UserProcess,
    spec: narf_scheduler::TaskSpec,
) -> PendingUserProcess {
    prepare_user_process(process, UserTaskFuture::new, spec)
}

/// Register a fork/clone child with its saved user state, but do not make it
/// runnable until the caller has installed all inherited kernel state.
///
/// `parent_fp` is the parent's user FP/SIMD image from its trap frame
/// ([`crate::syscall::TrapContext::user_fp_state`]), where the frame holds
/// one (AArch64); the child starts with it.
pub fn prepare_user_process_resume(
    process: crate::UserProcess,
    state: UserState,
    parent_fp: Option<crate::syscall::UserFpBytes>,
    spec: narf_scheduler::TaskSpec,
) -> PendingUserProcess {
    prepare_user_process(
        process,
        move |process, task| UserTaskFuture::resume_with(process, task, state, parent_fp),
        spec,
    )
}

/// Reserve a `TaskId`, register the refcounted `Task`, and enqueue a
/// fresh polling future for `process` under that id.
pub fn spawn_user_process(
    process: crate::UserProcess,
    spec: narf_scheduler::TaskSpec,
) -> narf_scheduler::TaskId {
    prepare_user_process_initial(process, spec).spawn()
}

/// Same as [`spawn_user_process`] but seeds the child with a saved
/// `UserState` snapshot (fork/clone resume-into-child).
pub fn spawn_user_process_resume(
    process: crate::UserProcess,
    state: UserState,
    spec: narf_scheduler::TaskSpec,
) -> narf_scheduler::TaskId {
    prepare_user_process_resume(process, state, None, spec).spawn()
}

/// The scheduling spec the distro init (PID 1) starts with: an ordinary user
/// task, allowed on every online CPU and placed on an AP first
/// ([`narf_scheduler::TaskSpec::user_task`]).
///
/// Linux starts `kernel_init` on the boot CPU and moves it to every
/// housekeeping CPU before it execs init (`sched_init_smp`:
/// `set_cpus_allowed_ptr(current, housekeeping_cpumask(HK_TYPE_DOMAIN))`).
/// Pinned to the boot CPU, PID 1 shared it with every boot-pinned kernel task
/// and every device interrupt, could not be taken by an idle CPU, and was not
/// preemptible in the kernel: one long section there held PID 1 — and any
/// filesystem transaction it had joined — for as long as it lasted. Nothing
/// PID 1 does depends on running on the boot CPU; its children already run
/// on any CPU with this spec.
///
/// Asking for it also ends in-kernel boot for RCU, as `kernel_init` calls
/// `rcu_end_inkernel_boot()` just before `run_init_process`:
/// `rcupdate.rcu_normal_after_boot` takes effect here.
pub fn init_task_spec() -> narf_scheduler::TaskSpec {
    narf_rcu::gp_mode::apply_boot_params(narf_boot::cmdline());
    narf_rcu::gp_mode::end_inkernel_boot();
    narf_scheduler::TaskSpec::user_task()
}

#[cfg(feature = "kernel-test")]
mod init_spec_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// PID 1 may run on any online CPU once user tasks may leave the boot
    /// CPU, as Linux's init may. Pinned to the boot CPU it waits behind
    /// every boot-pinned kernel task and every device interrupt there, and
    /// a filesystem transaction it has joined waits with it.
    fn smoke_init_task_is_not_boot_pinned() -> TestResult {
        let online = narf_lib::smp::online_bitmap();
        if online.count() < 2 {
            return TestResult::Skip("needs a second online CPU");
        }
        let was = narf_scheduler::__test_set_user_task_smp(true);
        let spec = super::init_task_spec();
        narf_scheduler::__test_set_user_task_smp(was);
        let boot = narf_scheduler::affinity::CpuId::BOOT.0 as usize;
        if (spec.affinity.allowed.mask() & online)
            .without(boot)
            .is_empty()
        {
            return TestResult::Fail("PID 1 may run only on the boot CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/init_spec", smoke_init_task_is_not_boot_pinned);
}
