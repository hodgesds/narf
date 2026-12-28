// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — signal group.
use crate::abi_test_support::*;

/// Interleave a competing shared-set consumer with signal-frame construction.
/// The frame must own the first instance before the competitor takes the next.
fn smoke_signal_handler_and_waiter_dequeue_distinct_instances() -> TestResult {
    struct RacingContext {
        args: SyscallArgs,
        source: u64,
        delivered: u64,
        waited: Option<u64>,
    }
    impl TrapContext for RacingContext {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, _: SyscallReturn) {}
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _: u64) {}
        fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
            false
        }
        fn returning_to_user(&self) -> bool {
            true
        }
        fn deliver_signal(&mut self, params: &crate::SigDeliveryParams) -> bool {
            self.delivered = params.si_value;
            self.waited = crate::handlers::sigwait_take_locked(
                self.source,
                crate::handlers::sig_bit(params.signum),
            )
            .and_then(|(_, info)| info.map(|info| info.value));
            true
        }
    }
    with_setup(|| {
        const SIG: u32 = 38;
        if call(Syscall::Sigaction.raw(), a1(SIG as u64, 0x400000)) != Some(0) {
            return Err("cannot install queued-signal handler");
        }
        let source = crate::handlers::shared_pending_key(FAKE_TASK);
        for value in [11, 22] {
            if crate::handlers::__test_queue_signal(source, SIG, -1, value, 1).is_none() {
                return Err("cannot queue signal instance");
            }
        }
        let mut ctx = RacingContext {
            args: SyscallArgs::default(),
            source,
            delivered: 0,
            waited: None,
        };
        if !crate::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE)
            || ctx.delivered != 11
            || ctx.waited != Some(22)
        {
            return Err("handler and competing waiter did not own distinct queued instances");
        }
        if crate::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(SIG) != 0
            || crate::handlers::sigwait_take_locked(source, crate::handlers::sig_bit(SIG)).is_some()
        {
            return Err("dequeued signal left a phantom pending instance");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/signals",
    smoke_signal_handler_and_waiter_dequeue_distinct_instances
);

struct FailingSignalFrame {
    args: SyscallArgs,
    attempts: usize,
}

impl TrapContext for FailingSignalFrame {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, _: SyscallReturn) {}
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _: u64) {}
    fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
        false
    }
    fn returning_to_user(&self) -> bool {
        true
    }
    fn deliver_signal(&mut self, _: &crate::SigDeliveryParams) -> bool {
        self.attempts += 1;
        false
    }
}

fn check_failed_signal_frame(signum: u32, block_and_ignore_segv: bool) -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    static FAULT: AtomicU64 = AtomicU64::new(0);
    fn fault_hook(_: &mut dyn TrapContext, vector: u64, info: crate::SyncFaultInfo) -> bool {
        FAULT.store(
            if info.addr == 0 { vector } else { u64::MAX },
            Ordering::Relaxed,
        );
        true
    }
    with_setup(|| {
        if call(Syscall::Sigaction.raw(), a1(signum as u64, 0x400000)) != Some(0) {
            return Err("cannot install failing-frame handler");
        }
        if block_and_ignore_segv {
            if call(Syscall::Sigaction.raw(), a1(11, 1)) != Some(0) {
                return Err("cannot ignore SIGSEGV for forced-fault regression");
            }
            crate::handlers::set_signal_mask_for_task(FAKE_TASK, crate::handlers::sig_bit(11));
        }
        let source = crate::handlers::shared_pending_key(FAKE_TASK);
        let values: &[u64] = if signum >= 32 { &[11, 22] } else { &[11] };
        for &value in values {
            if crate::handlers::__test_queue_signal(source, signum, -1, value, 1).is_none() {
                return Err("cannot queue failing-frame signal");
            }
        }
        let previous = crate::sync_signal_hook().ok_or("missing sync-signal hook")?;
        FAULT.store(0, Ordering::Relaxed);
        crate::install_sync_signal_hook(fault_hook);
        let mut ctx = FailingSignalFrame {
            args: SyscallArgs::default(),
            attempts: 0,
        };
        let delivered = crate::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE);
        crate::install_sync_signal_hook(previous);
        if !delivered || ctx.attempts != 1 || FAULT.load(Ordering::Relaxed) != 13 {
            return Err("failed signal frame did not force exactly one SIGSEGV");
        }
        if crate::handlers::sigaction_lookup_full(FAKE_TASK, 11).is_some()
            || crate::signal_mask_of(FAKE_TASK) & crate::handlers::sig_bit(11) != 0
        {
            return Err("forced frame-failure SIGSEGV was still caught, ignored or blocked");
        }
        let next = crate::handlers::sigwait_take_locked(source, crate::handlers::sig_bit(signum))
            .and_then(|(_, info)| info.map(|info| info.value));
        if next != (signum >= 32).then_some(22)
            || crate::handlers::sigwait_take_locked(source, crate::handlers::sig_bit(signum))
                .is_some()
        {
            return Err("failed frame retried its consumed instance or consumed the following one");
        }
        Ok(())
    })
}

fn smoke_signal_bad_frame_forces_unblocked_default_segv() -> TestResult {
    check_failed_signal_frame(38, true)
}
kernel_test_in!(
    "userspace/signals",
    smoke_signal_bad_frame_forces_unblocked_default_segv
);

fn smoke_signal_bad_segv_frame_resets_handler() -> TestResult {
    check_failed_signal_frame(11, false)
}
kernel_test_in!(
    "userspace/signals",
    smoke_signal_bad_segv_frame_resets_handler
);

fn smoke_signal_ignored_queue_has_no_phantom_pending_bit() -> TestResult {
    with_setup(|| {
        const SIG: u32 = 38;
        if call(Syscall::Sigaction.raw(), a1(SIG as u64, 1)) != Some(0) {
            return Err("cannot install SIG_IGN");
        }
        let source = crate::handlers::shared_pending_key(FAKE_TASK);
        for value in [11, 22] {
            if crate::handlers::__test_queue_signal(source, SIG, -1, value, 1).is_none() {
                return Err("cannot seed ignored queued signals");
            }
        }
        let mut ctx = FailingSignalFrame {
            args: SyscallArgs::default(),
            attempts: 0,
        };
        if !crate::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE)
            || ctx.attempts != 0
            || crate::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(SIG) != 0
            || crate::handlers::sigwait_take_locked(source, crate::handlers::sig_bit(SIG)).is_some()
        {
            return Err("ignored queue retained a payload or phantom pending bit");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/signals",
    smoke_signal_ignored_queue_has_no_phantom_pending_bit
);

fn smoke_signal_ptrace_owns_only_its_pending_instance() -> TestResult {
    struct Detach;
    impl Drop for Detach {
        fn drop(&mut self) {
            crate::ptrace::__test_set_tracer(FAKE_TASK, None);
            crate::jobctl::__test_reset(FAKE_TASK);
        }
    }
    with_setup(|| {
        const SIG: u32 = 38;
        let shared = crate::handlers::shared_pending_key(FAKE_TASK);
        for (source, value) in [(FAKE_TASK, 11), (shared, 22), (shared, 33)] {
            if crate::handlers::__test_queue_signal(source, SIG, -1, value, 1).is_none() {
                return Err("cannot queue ptrace regression signals");
            }
        }
        crate::ptrace::__test_set_tracer(FAKE_TASK, Some(FAKE_TASK + 1));
        let _detach = Detach;
        let mut ctx = FailingSignalFrame {
            args: SyscallArgs::default(),
            attempts: 0,
        };
        // `ptrace_signal`: the delivery takes one instance and stops with it.
        // There is no stack to sleep on here, so the stop stays.
        if !crate::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE)
            || !crate::ptrace::is_task_ptrace_stopped(FAKE_TASK)
        {
            return Err("queued signal did not enter ptrace stop");
        }
        let captured = crate::ptrace::__test_last_siginfo(FAKE_TASK)
            .ok_or("ptrace did not capture owned siginfo")?;
        if u64::from_ne_bytes(captured[24..32].try_into().unwrap()) != 11 {
            return Err("ptrace captured a different instance's payload");
        }
        for expected in [22, 33] {
            let value = crate::handlers::sigwait_take_locked(shared, crate::handlers::sig_bit(SIG))
                .and_then(|(_, info)| info.map(|info| info.value));
            if value != Some(expected) {
                return Err("ptrace stop discarded another pending queued instance");
            }
        }
        if crate::handlers::sigwait_take(FAKE_TASK, crate::handlers::sig_bit(SIG)).is_some() {
            return Err("ptrace stop left its consumed instance pending");
        }
        crate::ptrace::__test_set_tracee_stopped(FAKE_TASK, false);
        // A synchronous fault has supplied siginfo and owns no queued send.
        if crate::handlers::__test_queue_signal(shared, 11, -1, 44, 1).is_none() {
            return Err("cannot queue signal alongside synchronous fault");
        }
        let fault = crate::handlers::SyncFaultInfo {
            addr: 0x1234,
            ..Default::default()
        };
        if !crate::handlers::default_sync_signal_delivery(&mut ctx, 14, fault)
            || !crate::ptrace::is_task_ptrace_stopped(FAKE_TASK)
        {
            return Err("synchronous fault did not enter ptrace stop");
        }
        let captured = crate::ptrace::__test_last_siginfo(FAKE_TASK)
            .ok_or("ptrace did not capture the fault's siginfo")?;
        if captured[0..4] != 11i32.to_ne_bytes()
            || u64::from_ne_bytes(captured[16..24].try_into().unwrap()) != 0x1234
        {
            return Err("the fault's stop did not carry the fault's siginfo");
        }
        let pending = crate::handlers::sigwait_take_locked(shared, crate::handlers::sig_bit(11))
            .and_then(|(_, info)| info.map(|info| info.value));
        if pending != Some(44) {
            return Err("synchronous ptrace stop consumed an unrelated pending signal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/signals",
    smoke_signal_ptrace_owns_only_its_pending_instance
);

/// A tracer that answers every forced SIGSEGV with a signal whose frame cannot
/// be written either is asked again and again, on the same kernel stack.
#[cfg(feature = "kernel-test")]
fn smoke_signal_replaced_segv_keeps_the_kernel_stack() -> TestResult {
    const SIG: u32 = 10;
    const TRAPS: usize = 8;

    struct Fixture;
    impl Drop for Fixture {
        fn drop(&mut self) {
            crate::ptrace::__test_answer_traps(0, 0);
            crate::ptrace::__test_set_tracer(FAKE_TASK, None);
            crate::jobctl::__test_reset(FAKE_TASK);
        }
    }

    /// No frame can be written. Notes how deep the stack is at each try.
    #[derive(Default)]
    struct Frame {
        args: SyscallArgs,
        depths: alloc::vec::Vec<usize>,
    }
    impl TrapContext for Frame {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, _: SyscallReturn) {}
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _: u64) {}
        fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
            false
        }
        fn returning_to_user(&self) -> bool {
            true
        }
        #[inline(never)]
        fn deliver_signal(&mut self, _: &crate::SigDeliveryParams) -> bool {
            let here = 0u8;
            self.depths
                .push(core::hint::black_box(&here) as *const u8 as usize);
            false
        }
    }

    with_setup(|| {
        if call(Syscall::Sigaction.raw(), a1(u64::from(SIG), 0x400000)) != Some(0) {
            return Err("cannot install a handler");
        }
        let shared = crate::handlers::shared_pending_key(FAKE_TASK);
        if crate::handlers::__test_queue_signal(shared, SIG, -1, 1, 1).is_none() {
            return Err("cannot queue a signal");
        }
        crate::ptrace::__test_set_tracer(FAKE_TASK, Some(FAKE_TASK + 1));
        let _fixture = Fixture;
        crate::ptrace::__test_answer_traps(SIG, TRAPS);
        let mut ctx = Frame::default();
        if !crate::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE) {
            return Err("the signal was not delivered");
        }
        // The first trap was for the queued signal, the others for a SIGSEGV.
        // The one after the last answer stays.
        if ctx.depths.len() != TRAPS || !crate::ptrace::is_task_ptrace_stopped(FAKE_TASK) {
            return Err("the tracer was not asked about each forced SIGSEGV");
        }
        let captured =
            crate::ptrace::__test_last_siginfo(FAKE_TASK).ok_or("the last trap has no siginfo")?;
        if captured[0..4] != 11i32.to_ne_bytes() {
            return Err("the last trap is not for a SIGSEGV");
        }
        let forced = &ctx.depths[1..];
        if forced.iter().any(|depth| depth.abs_diff(forced[0]) > 256) {
            return Err("every forced SIGSEGV took more of the kernel stack");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "userspace/signals",
    smoke_signal_replaced_segv_keeps_the_kernel_stack
);

// ── Kill ────────────────────────────────────────────────────────────
// sys_kill(pid, sig): sig>=32 → invalid_op(); else ORs the pending bit
// and returns ok(0). FAKE_TASK targeting itself is reachable.

fn smoke_abi_signal_kill_pos() -> TestResult {
    with_setup(|| {
        // SIGUSR1 (10) to ourselves: in-range signum → ok(0).
        let r = call(Syscall::Kill.raw(), a1(FAKE_TASK, 10));
        if r != Some(0) {
            return Err("smoke_abi_signal_kill_pos: unexpected syscall return");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_kill_pos);

// `pid` is a pid_t (SYSCALL_DEFINE2(kill, pid_t, pid, int, sig)): only the
// low 32 bits count. A pid with stray upper bits names the same process, so
// the null-signal probe of ourselves succeeds; NARF read the full register
// and answered ESRCH for a pid of 4 billion.
fn smoke_abi_signal_kill_pid_is_int() -> TestResult {
    with_setup(|| {
        if call(Syscall::Kill.raw(), a1((1u64 << 32) | FAKE_TASK, 0)) != Some(0) {
            return Err("kill(pid with high bits set, 0) should probe the low-32-bit pid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_kill_pid_is_int);

// POSIX null signal: `kill(pid, 0)` does existence/permission checking only
// and queues NOTHING. Regression for the stress-ng bug where a parent probing
// a child's liveness with kill(child, 0) set pending bit 0, which the delivery
// loop took as "signal 0" → default-action Terminate, killing the freshly-
// exec'd child at its entry point before it ran an instruction. The fix must
// (a) return ok(0) and (b) leave the target's pending mask untouched.
fn smoke_abi_signal_kill_null_signal() -> TestResult {
    with_setup(|| {
        let before = crate::handlers::signal_pending_of(FAKE_TASK);
        if before != 0 {
            return Err("precondition: FAKE_TASK should start with no pending signals");
        }
        // kill(self, 0): existence probe → ok(0), nothing queued.
        let r = call(Syscall::Kill.raw(), a1(FAKE_TASK, 0));
        if r != Some(0) {
            return Err("kill(self, 0) (null signal) should return 0");
        }
        let after = crate::handlers::signal_pending_of(FAKE_TASK);
        if after != 0 {
            return Err("kill(self, 0) must NOT set any pending bit (esp. bit 0)");
        }
        // Same contract for tkill/tgkill, which share the send path.
        if call(Syscall::Tkill.raw(), a1(FAKE_TASK, 0)) != Some(0)
            || call(Syscall::Tgkill.raw(), a2(FAKE_TASK, FAKE_TASK, 0)) != Some(0)
        {
            return Err("tkill/tgkill with sig 0 should return 0");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) != 0 {
            return Err("tkill/tgkill(self, 0) must NOT set any pending bit");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_kill_null_signal);

fn smoke_abi_signal_stop_continue_pending_cancellation() -> TestResult {
    with_setup(|| {
        const SIGCONT: u64 = 18;
        const SIGSTOP: u64 = 19;
        let cont_bit = crate::handlers::sig_bit(SIGCONT as u32);
        let stop_bit = crate::handlers::sig_bit(SIGSTOP as u32);

        // Linux discards default-action SIGCONT when it is unblocked, after
        // applying its resume/cancellation side effects. Block it here so the
        // pending-set cancellation itself remains observable.
        crate::handlers::set_signal_mask_for_task(FAKE_TASK, cont_bit);

        if call(Syscall::Kill.raw(), a1(FAKE_TASK, SIGCONT)) != Some(0)
            || call(Syscall::Kill.raw(), a1(FAKE_TASK, SIGSTOP)) != Some(0)
        {
            return Err("kill(self, SIGCONT/SIGSTOP) failed");
        }
        let after_stop = crate::handlers::signal_pending_of(FAKE_TASK);
        if after_stop & stop_bit == 0 || after_stop & cont_bit != 0 {
            return Err("pending SIGSTOP did not atomically cancel SIGCONT");
        }

        crate::handlers::clear_signal_pending(FAKE_TASK, SIGSTOP as u32);
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, SIGSTOP)) != Some(0)
            || call(Syscall::Kill.raw(), a1(FAKE_TASK, SIGCONT)) != Some(0)
        {
            return Err("kill(self, SIGSTOP/SIGCONT) failed");
        }
        let after_cont = crate::handlers::signal_pending_of(FAKE_TASK);
        if after_cont & cont_bit == 0 || after_cont & stop_bit != 0 {
            return Err("pending SIGCONT did not atomically cancel stop signals");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_stop_continue_pending_cancellation
);

/// A default STOP can be delivered from a timer return at any user RIP. Linux
/// preserves the complete interrupted register file; it does not synthesize a
/// syscall result. Clobbering RAX here turns a perfectly valid pointer held
/// across the interrupt into NULL (musl's `__syscall_ret` then faults while
/// storing errno after a repeatedly stopped `pause`).
fn smoke_abi_signal_job_stop_preserves_interrupted_return_register() -> TestResult {
    struct StopCtx {
        args: SyscallArgs,
        ret: SyscallReturn,
    }

    impl TrapContext for StopCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }

        fn set_return(&mut self, ret: SyscallReturn) {
            self.ret = ret;
        }

        fn user_rsp(&self) -> u64 {
            0
        }

        fn rip(&self) -> u64 {
            0x1234_5678
        }

        fn set_rip(&mut self, _rip: u64) {}

        fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
            false
        }

        fn returning_to_user(&self) -> bool {
            true
        }
    }

    with_setup(|| {
        const INTERRUPTED_RAX: u64 = 0xfeed_face_cafe_beef;
        let mut ctx = StopCtx {
            args: SyscallArgs::default(),
            ret: SyscallReturn::ok(INTERRUPTED_RAX),
        };

        crate::handlers::raise_signal_pending(FAKE_TASK, 19);
        if !crate::handlers::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE) {
            return Err("default SIGSTOP was not consumed");
        }
        if ctx.ret != SyscallReturn::ok(INTERRUPTED_RAX) {
            return Err("job-control stop clobbered the interrupted return register");
        }
        if !crate::handlers::is_task_stopped(FAKE_TASK) {
            return Err("default SIGSTOP did not publish stopped state");
        }
        if !crate::handlers::__test_continue_stopped_task(FAKE_TASK) {
            return Err("test cleanup could not resume stopped task");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_job_stop_preserves_interrupted_return_register
);

/// The cgroup v2 freezer (`cgroup_freeze_task`, `do_freezer_trap`) is not job
/// control: a frozen thread sleeps in the freezer with its signals pending,
/// is not "stopped" (no SIGCHLD, `/proc` state 'S'), wakes for a stop that
/// becomes pending, and a thaw lets it go. With no stack to sleep on, as
/// here, the sleep stays, which leaves its state to look at.
#[cfg(feature = "cgroup")]
fn smoke_abi_signal_cgroup_freeze_traps_one_thread() -> TestResult {
    struct FreezeCtx {
        args: SyscallArgs,
        ret: SyscallReturn,
    }

    impl TrapContext for FreezeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }

        fn set_return(&mut self, ret: SyscallReturn) {
            self.ret = ret;
        }

        fn user_rsp(&self) -> u64 {
            0
        }

        fn rip(&self) -> u64 {
            0x1234_5678
        }

        fn set_rip(&mut self, _rip: u64) {}

        fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
            false
        }

        fn returning_to_user(&self) -> bool {
            true
        }
    }

    use crate::jobctl::{CGROUP_FROZEN, TRAP_FREEZE, TRAP_STOP};
    with_setup(|| {
        crate::jobctl::__test_reset(FAKE_TASK);
        let mut ctx = FreezeCtx {
            args: SyscallArgs::default(),
            ret: SyscallReturn::ok(0),
        };
        crate::jobctl::set_cgroup_freeze(FAKE_TASK, true);
        if crate::jobctl::flags(FAKE_TASK) & TRAP_FREEZE == 0
            || !crate::handlers::is_signal_pending(FAKE_TASK)
        {
            return Err("a freeze did not leave the freezer trap pending");
        }
        let _ =
            crate::handlers::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE);
        if crate::jobctl::flags(FAKE_TASK) & CGROUP_FROZEN == 0 {
            return Err("the thread did not enter the freezer");
        }
        if crate::handlers::is_task_stopped(FAKE_TASK) || !crate::jobctl::parked(FAKE_TASK) {
            return Err("a frozen thread must be parked but not stopped");
        }
        // An ordinary signal stays pending and does not end the sleep.
        crate::handlers::raise_signal_pending(FAKE_TASK, 10);
        if !crate::jobctl::parked(FAKE_TASK) {
            return Err("an ordinary signal woke a frozen thread");
        }
        // A trap that becomes pending (PTRACE_INTERRUPT's path) comes first:
        // it ends the sleep, and the freeze waits behind it.
        crate::jobctl::interrupt(FAKE_TASK);
        let word = crate::jobctl::flags(FAKE_TASK);
        if word & CGROUP_FROZEN != 0 || crate::jobctl::freezer_trap(word) {
            return Err("a pending trap did not take the thread out of the freezer");
        }
        crate::jobctl::__test_update(FAKE_TASK, TRAP_STOP, 0);
        if !crate::jobctl::freezer_trap(crate::jobctl::flags(FAKE_TASK)) {
            return Err("the freeze did not come back once the stop was gone");
        }
        crate::jobctl::set_cgroup_freeze(FAKE_TASK, false);
        if crate::jobctl::flags(FAKE_TASK) & (TRAP_FREEZE | CGROUP_FROZEN) != 0
            || crate::jobctl::parked(FAKE_TASK)
        {
            return Err("a thaw did not release the thread");
        }
        crate::jobctl::__test_reset(FAKE_TASK);
        Ok(())
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_cgroup_freeze_traps_one_thread
);

fn smoke_abi_signal_pending_task_count_tracks_transitions() -> TestResult {
    with_setup(|| {
        const OTHER_TASK: u64 = FAKE_TASK + 1;
        if crate::handlers::__test_pending_signal_task_count() != 0 {
            return Err("pending-task count was not reset");
        }

        crate::handlers::raise_signal_pending(FAKE_TASK, 10);
        crate::handlers::raise_signal_pending(FAKE_TASK, 10); // coalesced
        crate::handlers::raise_signal_pending(FAKE_TASK, 12);
        if crate::handlers::__test_pending_signal_task_count() != 1 {
            return Err("one task with multiple pending signals was counted more than once");
        }

        crate::handlers::raise_signal_pending(OTHER_TASK, 10);
        if crate::handlers::__test_pending_signal_task_count() != 2 {
            return Err("second pending task did not advance the count");
        }

        crate::handlers::clear_signal_pending(FAKE_TASK, 10);
        if crate::handlers::__test_pending_signal_task_count() != 2 {
            return Err("partially clearing a pending bitmap decremented the task count");
        }
        crate::handlers::clear_signal_pending(FAKE_TASK, 12);
        if crate::handlers::__test_pending_signal_task_count() != 1 {
            return Err("clearing the final bit did not decrement the task count");
        }
        crate::handlers::clear_signal_pending(OTHER_TASK, 10);
        if crate::handlers::__test_pending_signal_task_count() != 0 {
            return Err("pending-task count did not return to zero");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_pending_task_count_tracks_transitions
);

/// The per-task raise generation (SIGNAL_RAISE_GEN) advances on EVERY signal
/// raise — including a second signal arriving while a first is still pending
/// (NOT the empty->non-empty transition that SIGNAL_READABLE_GEN tracks). This
/// is the invariant the signalfd poll/epoll park guard relies on: it snapshots
/// this generation before its scan and re-checks it after registering the
/// signal waker, so a raise in the scan->register window forces a re-execution
/// instead of a park on the ~10 ms backstop. `is_signal_pending`'s block-filter
/// cannot cover that window for a BLOCKED signal (the canonical signalfd case),
/// so the block-agnostic raise generation is what closes it. A bump ONLY on
/// was_empty would strand a poller whose signalfd watches the SECOND signal.
fn smoke_abi_signal_raise_generation_bumps_every_raise() -> TestResult {
    with_setup(|| {
        // FAKE_TASK starts clean (see smoke_abi_signal_kill_null_signal), so the
        // reset also zeroed SIGNAL_RAISE_GEN.
        let g0 = crate::handlers::signal_raise_generation(FAKE_TASK);
        // First raise: SIGUSR1 (10). was_empty == true.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, 10)) != Some(0) {
            return Err("kill(self, SIGUSR1) failed");
        }
        let g1 = crate::handlers::signal_raise_generation(FAKE_TASK);
        if g1 == g0 {
            return Err("raise generation did not advance on the first raise");
        }
        // Second raise while SIGUSR1 is still pending: SIGUSR2 (12). was_empty ==
        // false — this is the case a was_empty-only counter would miss.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, 12)) != Some(0) {
            return Err("kill(self, SIGUSR2) failed");
        }
        let g2 = crate::handlers::signal_raise_generation(FAKE_TASK);
        if g2 == g1 {
            return Err(
                "raise generation did not advance on a second (non-was_empty) raise — a \
                 signalfd watching the second signal would strand on the backstop",
            );
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_raise_generation_bumps_every_raise
);

fn smoke_abi_signal_kill_neg() -> TestResult {
    with_setup(|| {
        // signum >= 32 → -EINVAL (Linux parity; was a non-Ok InvalidOp
        // shape before the signal-parity pass).
        let r = call(Syscall::Kill.raw(), a1(FAKE_TASK, 65));
        if r != Some(-22) {
            return Err("kill(self, 65) should return -EINVAL");
        }
        // A nonexistent target → -ESRCH (was ok(0) before parity).
        let r = call(Syscall::Kill.raw(), a1(0xDEAD_BEEF, 10));
        if r != Some(-3) {
            return Err("kill(nonexistent, SIGUSR1) should return -ESRCH");
        }

        // A reaped PID can numerically collide with a live, unrelated
        // scheduler TaskId. Linux resolves positive kill targets only in PID
        // space; falling back to raw TaskId space here sent stress-ng's
        // repeated receiver cleanup SIGKILL to its parent shell.
        const REAPED_PID_COLLISION: u64 = 0xC5_10A1;
        crate::task::release_task(REAPED_PID_COLLISION);
        let _ = crate::task::Task::new_registered(REAPED_PID_COLLISION, REAPED_PID_COLLISION);
        if call(Syscall::Kill.raw(), a1(REAPED_PID_COLLISION, 0)) != Some(ESRCH) {
            crate::task::release_task(REAPED_PID_COLLISION);
            return Err("kill(reaped-pid collision, 0) should return -ESRCH");
        }
        if call(Syscall::Kill.raw(), a1(REAPED_PID_COLLISION, 9)) != Some(ESRCH) {
            crate::task::release_task(REAPED_PID_COLLISION);
            return Err("kill(reaped-pid collision, SIGKILL) should return -ESRCH");
        }
        if crate::handlers::signal_pending_of(REAPED_PID_COLLISION) != 0 {
            crate::task::release_task(REAPED_PID_COLLISION);
            return Err("kill(reaped-pid collision) was misrouted to a raw TaskId");
        }
        crate::task::release_task(REAPED_PID_COLLISION);
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_kill_neg);

// ── Pause ───────────────────────────────────────────────────────────
// sys_pause: the harness now REACHES the blocking path. `setup()` registers
// FAKE_TASK in the refcounted task registry, so `current_user_task()` resolves
// (it looks the ctx up by id), and the booted kernel-test kernel has a global
// yield-hook installed — so `sys_pause` takes the block branch, which bakes in
// -EINTR before parking. In the harness there is no own-stack context to park
// into, so the park returns immediately, leaving the -EINTR the handler set.
// (Before the refcounted-task-registry change `current_user_task()` was None,
// so pause hit the immediate fallback and returned -1 — that assumption is now
// stale.) -EINTR is the correct Linux pause(2) result for an interrupted wait.

fn smoke_abi_signal_pause_neg() -> TestResult {
    with_setup(|| {
        // Which return shape we see depends on PROCESS-GLOBAL state this
        // test does not control: the blocking branch needs a yield hook +
        // user-task ctx, and in the shared-boot suite the global yield
        // hook is only installed if an executor test happened to run
        // earlier in the (hash-ordered) sequence. Hook present → the
        // block branch bakes -EINTR (-4); hook absent → the documented
        // no-executor fallback returns -1. Both are the harness-correct
        // answers (asserting only -4 made this test flip on unrelated
        // test insertions — it is order luck, not behavior). Real Linux
        // pause(2) -EINTR semantics are covered by the signal_smoke
        // integration path.
        let r = call(Syscall::Pause.raw(), a0(0));
        if r != Some(-4) && r != Some(-1) {
            return Err("pause should return -EINTR (-4, blocking) or -1 (no-executor fallback)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_pause_neg);

// ── RtSigaction ─────────────────────────────────────────────────────
// sys_rt_sigaction(sig, act, oact, sigsetsize): sig>=NSIG(64) OR
// sigsetsize!=8 → ok(-1). Otherwise ok(0). act=0 just leaves the slot.

fn smoke_abi_signal_rt_sigaction_pos() -> TestResult {
    with_setup(|| {
        // act=0 (query-only), valid signum + sigsetsize=8 → ok(0).
        let r = call(Syscall::RtSigaction.raw(), a3(10, 0, 0, 8));
        if r != Some(0) {
            return Err("rt_sigaction(SIGUSR1, NULL, NULL, 8) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigaction_pos);

fn smoke_abi_signal_rt_sigaction_neg() -> TestResult {
    with_setup(|| {
        // sigsetsize != 8 → -EINVAL (Linux parity; was ok(-1) before).
        let r = call(Syscall::RtSigaction.raw(), a3(10, 0, 0, 16));
        if r != Some(-22) {
            return Err("rt_sigaction with sigsetsize!=8 should return -EINVAL");
        }
        // SIGKILL(9)/SIGSTOP(19) can't have their action changed with a
        // non-NULL act → -EINVAL (Linux; previously silently accepted).
        // Pass a bogus non-zero act ptr; the signum check fires first.
        let r = call(Syscall::RtSigaction.raw(), a3(9, 0x1000, 0, 8));
        if r != Some(-22) {
            return Err("rt_sigaction(SIGKILL, act, ...) should return -EINVAL");
        }
        let r = call(Syscall::RtSigaction.raw(), a3(19, 0x1000, 0, 8));
        if r != Some(-22) {
            return Err("rt_sigaction(SIGSTOP, act, ...) should return -EINVAL");
        }
        // signal 0 is invalid (Linux `do_sigaction` `sig < 1`) → -EINVAL.
        if call(Syscall::RtSigaction.raw(), a3(0, 0, 0, 8)) != Some(EINVAL) {
            return Err("rt_sigaction(0, ...) should return -EINVAL");
        }
        // A faulting `act` → -EFAULT (the new action is read before the old is
        // written, so this wins even with a valid oact).
        if call(Syscall::RtSigaction.raw(), a3(10, u64::MAX, 0, 8)) != Some(EFAULT) {
            return Err("rt_sigaction with a faulting act should return -EFAULT");
        }
        // A faulting `oact` (act absent) → -EFAULT (written last).
        if call(Syscall::RtSigaction.raw(), a3(10, 0, u64::MAX, 8)) != Some(EFAULT) {
            return Err("rt_sigaction with a faulting oact should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigaction_neg);

/// `signal_delivered`: a handler runs with its `sa_mask` blocked, and with its
/// own signal unless SA_NODEFER is set. `oldact` reports the mask, without
/// SIGKILL and SIGSTOP (`do_sigaction`), and what a one-shot handler or a
/// SIG_DFL has besides its handler.
fn smoke_abi_signal_handler_mask() -> TestResult {
    struct Frame(SyscallArgs);
    impl TrapContext for Frame {
        fn args(&self) -> &SyscallArgs {
            &self.0
        }
        fn set_return(&mut self, _: SyscallReturn) {}
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _: u64) {}
        fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
            false
        }
        fn returning_to_user(&self) -> bool {
            true
        }
        fn deliver_signal(&mut self, _: &crate::SigDeliveryParams) -> bool {
            true
        }
    }
    const SIGUSR1: u32 = 10;
    const HANDLER: u64 = 0x40_0000;
    // handler, flags, restorer, mask
    type Action = [u64; 4];
    let bit = crate::handlers::sig_bit;
    let install = |action: Action| {
        let args = a3(u64::from(SIGUSR1), action.as_ptr() as u64, 0, 8);
        call(Syscall::RtSigaction.raw(), args) == Some(0)
    };
    let installed = || {
        let mut old: Action = [u64::MAX; 4];
        let args = a3(u64::from(SIGUSR1), 0, old.as_mut_ptr() as u64, 8);
        (call(Syscall::RtSigaction.raw(), args) == Some(0)).then_some(old)
    };
    let mask_in_handler = || {
        crate::handlers::set_signal_mask_for_task(FAKE_TASK, bit(15));
        let source = crate::handlers::shared_pending_key(FAKE_TASK);
        crate::handlers::__test_queue_signal(source, SIGUSR1, 0, 0, 1)?;
        crate::default_signal_delivery(
            &mut Frame(SyscallArgs::default()),
            crate::handlers::SYSCALL_NUM_NONE,
        )
        .then(|| crate::signal_mask_of(FAKE_TASK))
    };
    with_setup(|| {
        let wanted = bit(12) | bit(64);
        if !install([HANDLER, 0, 0, wanted | bit(9) | bit(19)]) {
            return Err("rt_sigaction with a mask failed");
        }
        if installed() != Some([HANDLER, 0, 0, wanted]) {
            return Err("oldact does not report the mask without SIGKILL and SIGSTOP");
        }
        // SA_UNSUPPORTED, which no kernel ever has.
        if !install([HANDLER, 0x400, 0, wanted]) || installed() != Some([HANDLER, 0, 0, wanted]) {
            return Err("oldact claims a flag that the kernel does not know");
        }
        if mask_in_handler() != Some(bit(15) | wanted | bit(SIGUSR1)) {
            return Err("the handler does not run with sa_mask and its signal blocked");
        }
        let nodefer = u64::from(crate::SA_NODEFER);
        if !install([HANDLER, nodefer, 0, wanted]) || mask_in_handler() != Some(bit(15) | wanted) {
            return Err("SA_NODEFER did not leave sa_mask alone blocked");
        }
        let oneshot = u64::from(crate::SA_RESETHAND);
        if !install([HANDLER, oneshot, 0, wanted]) || mask_in_handler().is_none() {
            return Err("a one-shot handler was not delivered");
        }
        if installed() != Some([0, oneshot, 0, wanted]) {
            return Err("a one-shot handler that ran left more or less than SIG_DFL");
        }
        if crate::handlers::sigaction_lookup(FAKE_TASK, SIGUSR1 as usize).is_some() {
            return Err("a one-shot handler stayed installed");
        }
        crate::handlers::sigaction_exec_reset(FAKE_TASK);
        if installed() != Some([0; 4]) {
            return Err("an exec kept the flags or the mask");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_handler_mask);

// ── Sigaction ───────────────────────────────────────────────────────
// sys_sigaction(sig, handler, oldout, flags): sig==0 || sig>=NSIG → -EINVAL;
// SIGKILL(9)/SIGSTOP(19) → -EINVAL (uncatchable); else stores handler +
// returns ok(0). NARF-native flattened shape mirroring Linux `do_sigaction`.

fn smoke_abi_signal_sigaction_pos() -> TestResult {
    with_setup(|| {
        // handler=0 (clear), oldout=0, valid signum → ok(0).
        if call(Syscall::Sigaction.raw(), a3(10, 0, 0, 0)) != Some(0) {
            return Err("sigaction(SIGUSR1, 0, ..) should return 0");
        }
        // Installing a real handler vaddr for a CATCHABLE signal still succeeds —
        // the sig_kernel_only guard must not over-reject ordinary signals.
        if call(Syscall::Sigaction.raw(), a3(10, 0x1000, 0, 0)) != Some(0) {
            return Err("sigaction(SIGUSR1, handler, ..) should return 0");
        }
        // Highest valid signal (SIGRTMAX == 64) is accepted; 65 is out of range.
        if call(Syscall::Sigaction.raw(), a3(64, 0, 0, 0)) != Some(0) {
            return Err("sigaction(64=SIGRTMAX, ..) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigaction_pos);

fn smoke_abi_signal_sigaction_neg() -> TestResult {
    with_setup(|| {
        // signum >= NSIG(64) → -EINVAL. Signal 40 became a VALID rt signal when
        // the mask/pending bitmaps widened to u64; 70 is the out-of-range probe
        // now. Linux `do_sigaction`: `!valid_signal(sig)` → -EINVAL. The
        // flattened form used to fold this to a NARF InvalidOp status (the old
        // LINUX-GAP); it now returns the exact errno.
        if call(Syscall::Sigaction.raw(), a3(70, 0, 0, 0)) != Some(EINVAL) {
            return Err("sigaction(70,..) should return -EINVAL");
        }
        // Linux `do_sigaction`: `sig < 1` → -EINVAL (the null signal).
        if call(Syscall::Sigaction.raw(), a3(0, 0, 0, 0)) != Some(EINVAL) {
            return Err("sigaction(0,..) should return -EINVAL");
        }
        // Linux `do_sigaction`: `act && sig_kernel_only(sig)` → -EINVAL.
        // SIGKILL(9)/SIGSTOP(19) can never have their action changed; a handler
        // vaddr in arg1 must be refused so the signal stays uncatchable.
        if call(Syscall::Sigaction.raw(), a3(9, 0x1000, 0, 0)) != Some(EINVAL) {
            return Err("sigaction(SIGKILL, handler, ..) should return -EINVAL");
        }
        if call(Syscall::Sigaction.raw(), a3(19, 0x1000, 0, 0)) != Some(EINVAL) {
            return Err("sigaction(SIGSTOP, handler, ..) should return -EINVAL");
        }
        // Even clearing (handler=0) SIGKILL/SIGSTOP is refused: the flattened
        // form always installs an action, so `act` is always present.
        if call(Syscall::Sigaction.raw(), a3(9, 0, 0, 0)) != Some(EINVAL) {
            return Err("sigaction(SIGKILL, 0, ..) should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigaction_neg);

// ── RtSigpending ────────────────────────────────────────────────────
// sys_rt_sigpending(set_out, sigsetsize): sigsetsize!=8 OR set_out==0
// → ok(-1). Otherwise writes (pending & mask) and returns ok(0).
// The success path writes through `set_out` with an unchecked
// write_unaligned, so the positive case needs a real writable address.

fn smoke_abi_signal_rt_sigpending_pos() -> TestResult {
    with_setup(|| {
        // Provide a real, writable 8-byte buffer for the set_out write.
        let mut buf: u64 = 0;
        let p = &mut buf as *mut u64 as u64;
        let r = call(Syscall::RtSigpending.raw(), a1(p, 8));
        if r != Some(0) {
            return Err("rt_sigpending(&buf, 8) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigpending_pos);

fn smoke_abi_signal_rt_sigpending_neg() -> TestResult {
    with_setup(|| {
        // sigsetsize > sizeof(sigset_t) → -EINVAL (SYSCALL_DEFINE2 checks the
        // size before it touches the user pointer, so this wins over the
        // faulting NULL below).
        if call(Syscall::RtSigpending.raw(), a1(0, 16)) != Some(EINVAL) {
            return Err("rt_sigpending(_, 16) should return -EINVAL");
        }
        // Valid size but a NULL (faulting) set_out → copy_to_user faults →
        // -EFAULT.
        if call(Syscall::RtSigpending.raw(), a1(0, 8)) != Some(EFAULT) {
            return Err("rt_sigpending(NULL, 8) should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigpending_neg);

// ── RtSigqueueinfo ──────────────────────────────────────────────────
fn smoke_abi_signal_rt_sigqueueinfo_pos() -> TestResult {
    with_setup(|| {
        // Unlike pidfd_send_signal, Linux's rt wrapper overwrites imported
        // si_signo with the syscall argument rather than rejecting a mismatch.
        let si = sigqueue_siginfo(11, -1, FAKE_TASK as u32, 7);
        let r = call(
            Syscall::RtSigqueueinfo.raw(),
            a2(FAKE_TASK, 10, si.as_ptr() as u64),
        );
        if r != Some(0) {
            return Err("rt_sigqueueinfo(self, SIGUSR1, &info) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigqueueinfo_pos);

fn smoke_abi_signal_rt_sigqueueinfo_neg() -> TestResult {
    with_setup(|| {
        let si = sigqueue_siginfo(65, -1, FAKE_TASK as u32, 0);
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2(FAKE_TASK, 65, si.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_sigqueueinfo(self, 65, &info) should return -EINVAL");
        }
        if call(Syscall::RtSigqueueinfo.raw(), a2(FAKE_TASK, 10, 0)) != Some(EFAULT) {
            return Err("rt_sigqueueinfo with NULL info should return -EFAULT");
        }
        // Linux imports uinfo first: EFAULT wins over both an invalid signal
        // and a nonexistent target, and the failed import delivers nothing.
        let before = crate::handlers::signal_pending_of(FAKE_TASK);
        if call(Syscall::RtSigqueueinfo.raw(), a2(0xDEAD_BEEF, 65, u64::MAX)) != Some(EFAULT) {
            return Err("rt_sigqueueinfo must return -EFAULT before EINVAL/ESRCH");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) != before {
            return Err("failed rt_sigqueueinfo copy delivered a signal");
        }
        if crate::handlers::take_sigqueue_info(FAKE_TASK, 10).is_some() {
            return Err("failed rt_sigqueueinfo copy left a queued payload");
        }
        let missing = sigqueue_siginfo(10, -1, FAKE_TASK as u32, 0);
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2(0xDEAD_BEEF, 10, missing.as_ptr() as u64),
        ) != Some(ESRCH)
        {
            return Err("rt_sigqueueinfo of a missing target should return -ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigqueueinfo_neg);

// ── RtTgsigqueueinfo ────────────────────────────────────────────────
fn smoke_abi_signal_rt_tgsigqueueinfo_pos() -> TestResult {
    with_setup(|| {
        let si = sigqueue_siginfo(10, -1, FAKE_TASK as u32, 7);
        let r = call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(FAKE_TASK, FAKE_TASK, 10, si.as_ptr() as u64),
        );
        if r != Some(0) {
            return Err("rt_tgsigqueueinfo(self, self, SIGUSR1, &info) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_tgsigqueueinfo_pos);

fn smoke_abi_signal_rt_tgsigqueueinfo_neg() -> TestResult {
    with_setup(|| {
        // The mandatory copy precedes tgid/tid validation.
        if call(Syscall::RtTgsigqueueinfo.raw(), a3(0, 0, 99, u64::MAX)) != Some(EFAULT) {
            return Err("rt_tgsigqueueinfo must return -EFAULT before argument errors");
        }
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(FAKE_TASK, FAKE_TASK, 10, 0),
        ) != Some(EFAULT)
        {
            return Err("rt_tgsigqueueinfo with NULL info should return -EFAULT");
        }
        let si = sigqueue_siginfo(99, -1, FAKE_TASK as u32, 0);
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(0, FAKE_TASK, 99, si.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_tgsigqueueinfo with tgid 0 should return -EINVAL");
        }
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(FAKE_TASK, FAKE_TASK, 99, si.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_tgsigqueueinfo with signal 99 should return -EINVAL");
        }
        let missing = sigqueue_siginfo(10, -1, FAKE_TASK as u32, 0);
        // Keep the absent PID within signed pid_t range; 0xDEAD_BEEF is
        // negative after Linux's u64-to-pid_t syscall argument conversion
        // and must therefore fail earlier with EINVAL.
        const MISSING_POSITIVE_PID: u64 = 0x3EAD_BEEF;
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(
                MISSING_POSITIVE_PID,
                MISSING_POSITIVE_PID,
                10,
                missing.as_ptr() as u64,
            ),
        ) != Some(ESRCH)
        {
            return Err("rt_tgsigqueueinfo of a missing target should return -ESRCH");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) != 0 {
            return Err("failed rt_tgsigqueueinfo validation delivered a signal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_tgsigqueueinfo_neg);

// ── RtSigsuspend ────────────────────────────────────────────────────
// sys_rt_sigsuspend(set, sigsetsize): sigsetsize!=8 OR set==0 → ok(-1).
// The success path installs the mask then calls sys_pause (which in the
// harness returns ok(-1) too). Only the immediate input-validation
// error path is deterministic / non-blocking, so only the neg test is
// written here.

fn smoke_abi_signal_rt_sigsuspend_neg() -> TestResult {
    with_setup(|| {
        // `if (copy_from_user(&newset, unewset, sizeof(newset)))
        //          return -EFAULT;` — a NULL set fails the copy. This used
        // to assert the -1 sentinel, which reaches libc as EPERM.
        //
        // The suspend SUCCESS path is -EINTR-after-block, which this
        // harness still cannot reach (no executor to park on).
        let r = call(Syscall::RtSigsuspend.raw(), a1(0, 8));
        if r != Some(-14) {
            return Err("rt_sigsuspend(NULL, 8) should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigsuspend_neg);

// ── RtSigtimedwait ──────────────────────────────────────────────────
// sys_rt_sigtimedwait(set, info, timeout, sigsetsize): sigsetsize!=8 OR
// set==0 → ok(-1); nothing-pending-in-set → ok(-1); else clears the bit
// and returns the signum. The positive path needs a pending signal AND
// a readable `set` pointer; queue one first.

fn smoke_abi_signal_rt_sigtimedwait_pos() -> TestResult {
    with_setup(|| {
        // Queue SIGUSR1 (10) to ourselves so it is pending.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, 10)) != Some(0) {
            return Err("smoke_abi_signal_rt_sigtimedwait_pos: unexpected syscall return");
        }
        // Userspace sigset puts signal N at bit N-1, so SIGUSR1 (10) is
        // bit 9. Provide a real readable set word covering it.
        let set: u64 = 1u64 << 9;
        let p = &set as *const u64 as u64;
        // info=0, timeout=0, sigsetsize=8.
        let r = call(Syscall::RtSigtimedwait.raw(), a3(p, 0, 0, 8));
        if r != Some(10) {
            return Err("smoke_abi_signal_rt_sigtimedwait_pos: unexpected syscall return");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigtimedwait_pos);

fn smoke_abi_signal_rt_sigtimedwait_neg() -> TestResult {
    with_setup(|| {
        // sigsetsize != 8 → -EINVAL before any pointer deref (the size check
        // precedes copy_from_user in SYSCALL_DEFINE4).
        if call(Syscall::RtSigtimedwait.raw(), a3(0, 0, 0, 16)) != Some(EINVAL) {
            return Err("rt_sigtimedwait with sigsetsize!=8 should return -EINVAL");
        }
        // Valid size but a NULL (faulting) set → copy_from_user faults →
        // -EFAULT.
        if call(Syscall::RtSigtimedwait.raw(), a3(0, 0, 0, 8)) != Some(EFAULT) {
            return Err("rt_sigtimedwait(NULL set, 8) should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigtimedwait_neg);

// ── Sigaltstack ─────────────────────────────────────────────────────
// sys_sigaltstack(ss_in, ss_out): both NULL → ok(0) (no-op). A bad
// flags value in *ss_in → ok(-1). The positive (both NULL) path is
// reachable; the negative needs a readable ss_in with an invalid flag.

fn smoke_abi_signal_sigaltstack_pos() -> TestResult {
    with_setup(|| {
        // ss_in=0, ss_out=0 → no-op → ok(0).
        let r = call(Syscall::Sigaltstack.raw(), a1(0, 0));
        if r != Some(0) {
            return Err("sigaltstack(NULL, NULL) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigaltstack_pos);

fn smoke_abi_signal_sigaltstack_neg() -> TestResult {
    with_setup(|| {
        // (a) An invalid flag bit (0x4, outside {SS_ONSTACK=1, SS_DISABLE=2})
        // → -EINVAL (do_sigaltstack `ss_mode != ...`).
        let mut ss = [0u8; 24];
        ss[8..12].copy_from_slice(&0x4u32.to_ne_bytes()); // bad flags
        ss[16..24].copy_from_slice(&(MIN_SIGSTKSZ_TEST).to_ne_bytes()); // ample size
        if call(Syscall::Sigaltstack.raw(), a1(ss.as_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("sigaltstack with invalid flags should return -EINVAL");
        }

        // (b) A non-SS_DISABLE stack with ss_size < MINSIGSTKSZ → -ENOMEM
        // (do_sigaltstack size check). flags = SS_ONSTACK, size = 0.
        let mut small = [0u8; 24];
        small[8..12].copy_from_slice(&1u32.to_ne_bytes()); // SS_ONSTACK
        small[16..24].copy_from_slice(&0u64.to_ne_bytes()); // size 0 < 2048
        if call(Syscall::Sigaltstack.raw(), a1(small.as_ptr() as u64, 0)) != Some(ENOMEM) {
            return Err("sigaltstack with undersized stack should return -ENOMEM");
        }

        // (c) A faulting (non-user) ss_in → -EFAULT (copy_from_user reads the
        // input first, before any out-param write). ss_in==0 means query-only,
        // so use u64::MAX — the file's established faulting-pointer sentinel.
        if call(Syscall::Sigaltstack.raw(), a1(u64::MAX, 0)) != Some(EFAULT) {
            return Err("sigaltstack with a faulting ss_in should return -EFAULT");
        }
        Ok(())
    })
}
// MINSIGSTKSZ on x86_64 (see MIN_SIGSTKSZ in the handler). Used as an "ample"
// altstack size so the flag-validation path is reached before the size check.
const MIN_SIGSTKSZ_TEST: u64 = 8192;
kernel_test_in!("syscall_abi", smoke_abi_signal_sigaltstack_neg);

// SS_ONSTACK is output-only: Linux accepts it as an install ss_mode but
// computes it on query from the current sp, so installing with
// SS_ONSTACK and immediately querying reports flags 0 (not executing on
// the altstack). Storing it verbatim made the query claim SS_ONSTACK
// forever. SS_AUTODISARM, by contrast, round-trips.
fn smoke_abi_signal_sigaltstack_onstack_not_stored() -> TestResult {
    with_setup(|| {
        const SS_ONSTACK: u32 = 1;
        const SS_DISABLE: u32 = 2;
        const SS_AUTODISARM: u32 = 1 << 31;
        let mut stack = alloc::vec![0u8; MIN_SIGSTKSZ_TEST as usize];
        let mut ss = [0u8; 24];
        ss[0..8].copy_from_slice(&(stack.as_mut_ptr() as u64).to_ne_bytes());
        ss[8..12].copy_from_slice(&(SS_ONSTACK | SS_AUTODISARM).to_ne_bytes());
        ss[16..24].copy_from_slice(&MIN_SIGSTKSZ_TEST.to_ne_bytes());
        if call(Syscall::Sigaltstack.raw(), a1(ss.as_ptr() as u64, 0)) != Some(0) {
            return Err("sigaltstack install with SS_ONSTACK must succeed");
        }
        let mut old = [0u8; 24];
        if call(Syscall::Sigaltstack.raw(), a1(0, old.as_mut_ptr() as u64)) != Some(0) {
            return Err("sigaltstack query must succeed");
        }
        let flags = u32::from_ne_bytes(old[8..12].try_into().unwrap());
        // Restore the disabled state for later tests.
        let mut disable = [0u8; 24];
        disable[8..12].copy_from_slice(&SS_DISABLE.to_ne_bytes());
        let _ = call(Syscall::Sigaltstack.raw(), a1(disable.as_ptr() as u64, 0));
        if flags != SS_AUTODISARM {
            return Err("sigaltstack query must not report stored SS_ONSTACK");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_sigaltstack_onstack_not_stored
);

// ── Signalfd ────────────────────────────────────────────────────────
fn smoke_abi_signal_signalfd_pos() -> TestResult {
    with_setup(|| {
        let mask = u64::MAX;
        let nr = Syscall::Signalfd.raw();
        let fd = call(nr, a3(u64::MAX, &mask as *const u64 as u64, 8, 0))
            .filter(|fd| *fd >= 0)
            .ok_or("signalfd4 with a full mask failed")? as u64;
        let file = crate::handlers::signalfd_arc_from_fd(FAKE_TASK, fd as u32)
            .ok_or("missing signalfd")?;
        let unblockable = (1 << (9 - 1)) | (1 << (19 - 1));
        if file.mask() != mask & !unblockable {
            return Err("signalfd accepted SIGKILL or SIGSTOP");
        }
        let empty = 0u64;
        if call(nr, a3(fd, &empty as *const u64 as u64, 8, 0)) != Some(fd as i64)
            || file.mask() != 0
        {
            return Err("signalfd4 did not replace the mask in place");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/signalfd", smoke_abi_signal_signalfd_pos);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_signal_signalfd_three_arguments() -> TestResult {
    with_setup(|| {
        let mask = 0u64;
        let args = a3(u64::MAX, &mask as *const u64 as u64, 8, 0x8888);
        if !matches!(call(282, args), Some(fd) if fd >= 0) || call(289, args) != Some(EINVAL) {
            return Err("only signalfd4 may read the flags register");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/signalfd",
    smoke_abi_signal_signalfd_three_arguments
);

// A signal sent by kill(2) must carry the SENDER's pid in the receiver's
// namespace — Linux fills si_pid = task_tgid_nr_ns(current, receiver_ns) at
// kernel/signal.c:1097. NARF's plain kill/tkill/tgkill path set only the
// pending bit and queued no siginfo, so the receiver's signalfd read
// ssi_pid == 0 — indistinguishable from a kernel-originated signal. systemd
// PID 1 and udevd read $signalfd and key on ssi_pid; a sender of 0 is
// dropped or misattributed.
fn smoke_abi_signal_kill_signalfd_reports_sender_pid() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;
        const SENDER_TASK: u64 = 0x7710;
        const SENDER_PID: u64 = 0x7700;

        // Receiver (FAKE_TASK) installs a signalfd watching SIGUSR1.
        let mask = (1u64 << (SIGUSR1 - 1)).to_le_bytes();
        let sfd = match call(
            Syscall::Signalfd.raw(),
            a3((-1i64) as u64, mask.as_ptr() as u64, 8, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("signalfd(-1, &mask, 8, 0) did not return a fd"),
        };

        // A distinct sender task kills the receiver.
        crate::handlers::register_task_to_pid(SENDER_TASK, SENDER_PID);
        crate::handlers::register_pid_task_mapping(SENDER_PID, SENDER_TASK);
        if crate::task::task_get(SENDER_TASK).is_none() {
            let _ = crate::task::Task::new_registered(SENDER_TASK, SENDER_PID);
        }
        set_task(SENDER_TASK);
        let sent = call(Syscall::Kill.raw(), a1(FAKE_TASK, SIGUSR1 as u64));
        set_task(FAKE_TASK);
        if sent != Some(0) {
            crate::task::release_task(SENDER_TASK);
            return Err("kill(receiver, SIGUSR1) did not succeed");
        }

        // The receiver's signalfd record must name the sender.
        let mut rec = [0u8; 128];
        let n = call(
            Syscall::Read.raw(),
            a2(sfd, rec.as_mut_ptr() as u64, rec.len() as u64),
        );
        crate::task::release_task(SENDER_TASK);
        if n != Some(128) {
            return Err("signalfd read did not return one record");
        }
        if u32::from_le_bytes(rec[0..4].try_into().unwrap()) != SIGUSR1 {
            return Err("signalfd record named the wrong signal");
        }
        // ssi_pid @ offset 12.
        match u32::from_le_bytes(rec[12..16].try_into().unwrap()) as u64 {
            SENDER_PID => Ok(()),
            0 => Err("kill delivered ssi_pid == 0 — the sender pid was not recorded"),
            _ => Err("kill recorded the wrong sender pid"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_kill_signalfd_reports_sender_pid
);

// SIGCHLD must name the exiting child in the PARENT's namespace. Linux
// do_notify_parent fills si_pid = task_pid_nr_ns(child, parent_ns) and
// si_code = CLD_EXITED/KILLED/DUMPED; NARF set only the pending bit, so the
// parent's signalfd read ssi_pid == 0 and could not tell which child died.
// systemd PID 1's manager_dispatch_signal_fd keys on ssi_pid.
fn smoke_abi_signal_sigchld_signalfd_names_child() -> TestResult {
    with_setup(|| {
        const SIGCHLD: u32 = 17;
        const CLD_EXITED: i32 = 1;
        const CHILD_PID: u64 = 0x7799;

        // Parent (FAKE_TASK) blocks SIGCHLD and watches it through a
        // signalfd, as systemd does. Unblocked SIG_DFL SIGCHLD would be
        // discarded at generation (Linux `sig_ignored`).
        let mask = (1u64 << (SIGCHLD - 1)).to_le_bytes();
        if call(
            Syscall::Sigprocmask.raw(),
            a3(0, mask.as_ptr() as u64, 0, 8),
        ) != Some(0)
        {
            return Err("rt_sigprocmask(SIG_BLOCK, SIGCHLD) failed");
        }
        let sfd = match call(
            Syscall::Signalfd.raw(),
            a3((-1i64) as u64, mask.as_ptr() as u64, 8, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("signalfd(SIGCHLD) did not return a fd"),
        };

        // A child of FAKE_TASK exits with code 3.
        crate::handlers::__test_inject_parent_of(CHILD_PID, FAKE_TASK);
        crate::handlers::stage_pending_termination(CHILD_PID, 3 << 8);
        crate::user_task::notify_task_exited(CHILD_PID, CHILD_PID);

        let mut rec = [0u8; 128];
        if call(
            Syscall::Read.raw(),
            a2(sfd, rec.as_mut_ptr() as u64, rec.len() as u64),
        ) != Some(128)
        {
            return Err("signalfd read did not return one SIGCHLD record");
        }
        if u32::from_le_bytes(rec[0..4].try_into().unwrap()) != SIGCHLD {
            return Err("signalfd record was not SIGCHLD");
        }
        if i32::from_le_bytes(rec[8..12].try_into().unwrap()) != CLD_EXITED {
            return Err("SIGCHLD ssi_code was not CLD_EXITED");
        }
        match u32::from_le_bytes(rec[12..16].try_into().unwrap()) as u64 {
            CHILD_PID => {}
            0 => return Err("SIGCHLD delivered ssi_pid == 0 — the child was not named"),
            _ => return Err("SIGCHLD named the wrong child pid"),
        }
        // ssi_status @40: the exit code for CLD_EXITED (Linux
        // do_notify_parent: si_status = exit_code >> 8; signalfd_copyinfo
        // copies it for the SIL_CHLD layout).
        if i32::from_le_bytes(rec[40..44].try_into().unwrap()) != 3 {
            return Err("SIGCHLD ssi_status was not the child's exit code");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigchld_signalfd_names_child);

// A signalfd read of a sigqueue'd STANDARD signal (SIGUSR1, coalescing single
// slot) must surface its SI_QUEUE payload (ssi_code=-1, ssi_int=value), never
// degrade to a payload-less SI_USER, and must leave no stranded pending bit —
// the signalfd consumer pops the payload and clears/re-arms the bit together
// under the sigqueue bucket lock (sigwait_take_locked), the same invariant
// the sigwait and handler-delivery consumers hold. Back to back, so a
// per-cycle strand would surface as a wrong ssi_code/ssi_int on the next read.
fn smoke_abi_signal_signalfd_sigqueue_payload() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;
        let mask = (1u64 << (SIGUSR1 - 1)).to_le_bytes();
        let sfd = match call(
            Syscall::Signalfd.raw(),
            a3((-1i64) as u64, mask.as_ptr() as u64, 8, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("signalfd(-1, &mask, 8, 0) did not return a fd"),
        };
        for value in [0xBEEFu64, 0x0102u64] {
            let si = sigqueue_siginfo(SIGUSR1, -1, FAKE_TASK as u32, value);
            if call(
                Syscall::RtSigqueueinfo.raw(),
                a2(FAKE_TASK, SIGUSR1 as u64, si.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("rt_sigqueueinfo(self, SIGUSR1, payload) should return 0");
            }
            let mut rec = [0u8; 128];
            if call(
                Syscall::Read.raw(),
                a2(sfd, rec.as_mut_ptr() as u64, rec.len() as u64),
            ) != Some(128)
            {
                return Err("signalfd read did not return one record");
            }
            if u32::from_le_bytes(rec[0..4].try_into().unwrap()) != SIGUSR1 {
                return Err("signalfd record named the wrong signal");
            }
            // ssi_code @8 must be SI_QUEUE(-1), not SI_USER(0).
            if i32::from_le_bytes(rec[8..12].try_into().unwrap()) != -1 {
                return Err("signalfd ssi_code was not SI_QUEUE(-1) — payload lost");
            }
            // ssi_int @44 carries sival_int.
            if u32::from_le_bytes(rec[44..48].try_into().unwrap()) as u64 != value {
                return Err("signalfd ssi_int did not carry the queued sival");
            }
            if crate::handlers::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(SIGUSR1)
                != 0
            {
                return Err("signalfd read left the SIGUSR1 pending bit set");
            }
            if crate::handlers::take_sigqueue_info(FAKE_TASK, SIGUSR1).is_some() {
                return Err("signalfd read left a stranded queued payload");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_signalfd_sigqueue_payload);

fn smoke_abi_signal_signalfd_neg() -> TestResult {
    with_setup(|| {
        // fd 0 is open (stdio) but is not a signalfd, so `do_signalfd4`'s
        // `if (fd_file(f)->f_op != &signalfd_fops) return -EINVAL;` applies.
        // A CLOSED descriptor takes the -EBADF arm above it instead.
        let mask = 0u64;
        let r = call(
            Syscall::Signalfd.raw(),
            a3(0, &mask as *const u64 as u64, 8, 0),
        );
        if r != Some(EINVAL) {
            return Err("signalfd on a non-signalfd fd should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/signalfd", smoke_abi_signal_signalfd_neg);

fn smoke_abi_signal_signalfd_flags_and_sizemask_einval() -> TestResult {
    with_setup(|| {
        // 1. Invalid sizemask (!= 8) -> -EINVAL (-22).
        let r1 = call(Syscall::Signalfd.raw(), a3((-1i64) as u64, 0, 4, 0));
        if r1 != Some(EINVAL) {
            return Err("signalfd with invalid sizemask should return -EINVAL");
        }

        let nr = Syscall::Signalfd.raw();
        if call(nr, a3(u64::MAX, 0, 8, 0x8888)) != Some(EFAULT) {
            return Err("copying the mask must precede checking flags");
        }
        let mask = 0u64;
        let ptr = &mask as *const u64 as u64;
        if call(nr, a3(u64::MAX, ptr, 8, 0x8888)) != Some(EINVAL) {
            return Err("signalfd4 with invalid flags should return -EINVAL");
        }
        if call(nr, a3(-2i64 as u64, ptr, 8, 0)) != Some(EBADF) {
            return Err("only fd -1 may allocate a signalfd");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/signalfd",
    smoke_abi_signal_signalfd_flags_and_sizemask_einval
);

// ── pidfd_send_signal(2) siginfo payload ────────────────────────────
//
// With a non-NULL `info`, `pidfd_send_signal` is `rt_sigqueueinfo(2)`
// addressed by pidfd: the caller's `siginfo_t` travels with the signal and
// has to survive all the way to the target's `signalfd` read. systemd's
// `pidref_sigqueue()` is precisely this call (SI_QUEUE + `si_pid =
// getpid()`), and a udev worker's `on_sigusr1` drops any SIGUSR1 whose
// `ssi_pid` is not its manager — so discarding the payload strands every
// worker in `udev_watch_end()` and leaves `/run/udev/data` empty.

/// x86_64 `siginfo_t` prefix in the layout userspace fills for sigqueue:
/// si_signo@0, si_errno@4, si_code@8, si_pid@16, si_uid@20, si_value@24.
fn sigqueue_siginfo(signum: u32, si_code: i32, si_pid: u32, si_value: u64) -> [u8; 48] {
    let mut si = [0u8; 48];
    si[0..4].copy_from_slice(&signum.to_le_bytes());
    si[8..12].copy_from_slice(&si_code.to_le_bytes());
    si[16..20].copy_from_slice(&si_pid.to_le_bytes());
    si[20..24].copy_from_slice(&1000u32.to_le_bytes()); // si_uid
    si[24..32].copy_from_slice(&si_value.to_le_bytes());
    si
}

/// A signalfd watching exactly `signum` (sigset_t puts signal N at bit N-1).
fn signalfd_watching(signum: u32) -> Result<u64, &'static str> {
    let mask = (1u64 << (signum - 1)).to_le_bytes();
    match call(
        Syscall::Signalfd.raw(),
        a3((-1i64) as u64, mask.as_ptr() as u64, 8, 0),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("signalfd(-1, &mask, 8, 0) did not return a fd"),
    }
}

/// A pidfd for the harness task, whose `pidfd_send_signal` target is the
/// same task the signalfd above belongs to.
fn pidfd_for_self() -> Result<u64, &'static str> {
    match call(Syscall::PidfdOpen.raw(), a1(FAKE_TASK, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("pidfd_open(self) setup failed"),
    }
}

fn smoke_abi_signal_pidfd_send_signal_delivers_siginfo() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;
        const SI_QUEUE: i32 = -1;
        const SENDER_PID: u32 = 4242;
        const SIVAL: u64 = 7;

        let sfd = signalfd_watching(SIGUSR1)?;
        let pidfd = pidfd_for_self()?;
        let si = sigqueue_siginfo(SIGUSR1, SI_QUEUE, SENDER_PID, SIVAL);
        if call(
            Syscall::PidfdSendSignal.raw(),
            a3(pidfd, SIGUSR1 as u64, si.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("pidfd_send_signal(SIGUSR1, &info) did not return 0");
        }

        let mut rec = [0u8; 128];
        if call(
            Syscall::Read.raw(),
            a2(sfd, rec.as_mut_ptr() as u64, rec.len() as u64),
        ) != Some(128)
        {
            return Err("signalfd read did not return one signalfd_siginfo record");
        }
        if u32::from_le_bytes(rec[0..4].try_into().unwrap()) != SIGUSR1 {
            return Err("signalfd record named the wrong signal");
        }
        // ssi_code@8 and ssi_pid@12 are the two fields systemd reads via
        // si_code_from_process() + its manager-pid comparison.
        if i32::from_le_bytes(rec[8..12].try_into().unwrap()) != SI_QUEUE {
            return Err("pidfd_send_signal dropped si_code (ssi_code != SI_QUEUE)");
        }
        if u32::from_le_bytes(rec[12..16].try_into().unwrap()) != SENDER_PID {
            return Err("pidfd_send_signal dropped si_pid (ssi_pid != sender)");
        }
        if rec[16..20] != si[20..24] {
            return Err("pidfd_send_signal dropped si_uid (ssi_uid != sender's)");
        }
        // ssi_int@44 / ssi_ptr@48 carry sigqueue's sival payload.
        if u64::from_le_bytes(rec[48..56].try_into().unwrap()) != SIVAL {
            return Err("pidfd_send_signal dropped si_value (ssi_ptr)");
        }
        if u32::from_le_bytes(rec[44..48].try_into().unwrap()) != SIVAL as u32 {
            return Err("pidfd_send_signal dropped si_value (ssi_int)");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_pidfd_send_signal_delivers_siginfo
);

fn smoke_abi_signal_pidfd_send_signal_null_info_has_no_payload() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;

        let sfd = signalfd_watching(SIGUSR1)?;
        let pidfd = pidfd_for_self()?;
        if call(
            Syscall::PidfdSendSignal.raw(),
            a3(pidfd, SIGUSR1 as u64, 0, 0),
        ) != Some(0)
        {
            return Err("pidfd_send_signal(SIGUSR1, NULL) did not return 0");
        }

        let mut rec = [0u8; 128];
        if call(
            Syscall::Read.raw(),
            a2(sfd, rec.as_mut_ptr() as u64, rec.len() as u64),
        ) != Some(128)
        {
            return Err("signalfd read did not return one signalfd_siginfo record");
        }
        if u32::from_le_bytes(rec[0..4].try_into().unwrap()) != SIGUSR1 {
            return Err("signalfd record named the wrong signal");
        }
        // A payload-less send is `kill(2)` shape: Linux's prepare_kill_siginfo
        // synthesizes si_code = SI_USER (0) with si_pid naming the SENDER in
        // the receiver's namespace. This test targets self, so ssi_pid is the
        // caller's own pid. The whole class (kill/tkill/tgkill and this
        // NULL-info arm) reports the sender together now — it used to read 0.
        const SI_USER: i32 = 0;
        if i32::from_le_bytes(rec[8..12].try_into().unwrap()) != SI_USER {
            return Err("payload-less pidfd_send_signal should report ssi_code SI_USER");
        }
        let my_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        if u32::from_le_bytes(rec[12..16].try_into().unwrap()) != my_pid {
            return Err("payload-less pidfd_send_signal did not report the sender pid");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_pidfd_send_signal_null_info_has_no_payload
);

/// Read one signalfd record for `signum` sent by `send`, returning
/// `(ssi_code, ssi_pid)`.
fn signalfd_sender_of(
    signum: u32,
    send: impl FnOnce() -> Option<i64>,
) -> Result<(i32, u32), &'static str> {
    let sfd = signalfd_watching(signum)?;
    if send() != Some(0) {
        return Err("the send syscall did not return 0");
    }
    let mut rec = [0u8; 128];
    if call(
        Syscall::Read.raw(),
        a2(sfd, rec.as_mut_ptr() as u64, rec.len() as u64),
    ) != Some(128)
    {
        return Err("signalfd read did not return one signalfd_siginfo record");
    }
    if u32::from_le_bytes(rec[0..4].try_into().unwrap()) != signum {
        return Err("signalfd record named the wrong signal");
    }
    Ok((
        i32::from_le_bytes(rec[8..12].try_into().unwrap()),
        u32::from_le_bytes(rec[12..16].try_into().unwrap()),
    ))
}

// tkill/tgkill report SI_TKILL; kill reports SI_USER. Linux `do_tkill` builds
// its siginfo with `prepare_kill_siginfo(sig, &info, PIDTYPE_PID)` and
// `kill_something_info` with PIDTYPE_TGID, and `prepare_kill_siginfo` picks
// `si_code = (type == PIDTYPE_PID) ? SI_TKILL : SI_USER`, `si_pid` = the
// sender's tgid. glibc's SIGSETXID/SIGCANCEL handlers drop anything that is
// not SI_TKILL from their own pid, so an SI_USER here hung every set*id() in a
// multithreaded glibc process (CachyOS Xwayland -> kwin -> blank Plasma).
fn smoke_abi_signal_tkill_tgkill_report_si_tkill() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;
        const SI_TKILL: i32 = -6;
        let pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u64;
        let tid = call(Syscall::Gettid.raw(), a0(0)).ok_or("gettid")? as u64;

        let (code, sender) = signalfd_sender_of(SIGUSR1, || {
            call(Syscall::Tgkill.raw(), a2(pid, tid, SIGUSR1 as u64))
        })?;
        if code != SI_TKILL {
            return Err("tgkill signal should report ssi_code SI_TKILL (-6)");
        }
        if u64::from(sender) != pid {
            return Err("tgkill signal should report the sender's pid");
        }

        let (code, sender) = signalfd_sender_of(SIGUSR1, || {
            call(Syscall::Tkill.raw(), a1(tid, SIGUSR1 as u64))
        })?;
        if code != SI_TKILL {
            return Err("tkill signal should report ssi_code SI_TKILL (-6)");
        }
        if u64::from(sender) != pid {
            return Err("tkill signal should report the sender's pid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_tkill_tgkill_report_si_tkill);

fn smoke_abi_signal_kill_reports_si_user() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;
        const SI_USER: i32 = 0;
        let pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u64;
        let (code, sender) = signalfd_sender_of(SIGUSR1, || {
            call(Syscall::Kill.raw(), a1(pid, SIGUSR1 as u64))
        })?;
        if code != SI_USER {
            return Err("kill signal should report ssi_code SI_USER (0)");
        }
        if u64::from(sender) != pid {
            return Err("kill signal should report the sender's pid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_kill_reports_si_user);

fn smoke_abi_signal_pidfd_send_signal_validation_order() -> TestResult {
    with_setup(|| {
        const SIGUSR1: u32 = 10;
        const SI_QUEUE: i32 = -1;
        let pidfd = pidfd_for_self()?;
        let before = crate::handlers::signal_pending_of(FAKE_TASK);

        // With a resolved pidfd, copy/mismatch checks precede signal delivery,
        // including for the null signal probe.
        if call(Syscall::PidfdSendSignal.raw(), a3(pidfd, 0, u64::MAX, 0)) != Some(EFAULT) {
            return Err("pidfd_send_signal(sig 0, bad info) should return -EFAULT");
        }
        let mismatch = sigqueue_siginfo(SIGUSR1 + 1, SI_QUEUE, FAKE_TASK as u32, 0);
        if call(
            Syscall::PidfdSendSignal.raw(),
            a3(pidfd, SIGUSR1 as u64, mismatch.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("pidfd_send_signal with mismatched si_signo should return -EINVAL");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) != before {
            return Err("failed pidfd_send_signal import/validation delivered a signal");
        }
        if crate::handlers::take_sigqueue_info(FAKE_TASK, SIGUSR1).is_some() {
            return Err("failed pidfd_send_signal import/validation left a queued payload");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_pidfd_send_signal_validation_order
);

// ── Sigprocmask ─────────────────────────────────────────────────────
// sys_sigprocmask(how, set, oldset, sigsetsize): sigsetsize!=8 → ok(-1);
// unknown how → ok(-1); else updates the per-task mask → ok(0).

fn smoke_abi_signal_sigprocmask_pos() -> TestResult {
    with_setup(|| {
        // SIG_SETMASK(2) with set=0, oldset=0, sigsetsize=8 → ok(0).
        let r = call(Syscall::Sigprocmask.raw(), a3(2, 0, 0, 8));
        if r != Some(0) {
            return Err("sigprocmask(SIG_SETMASK, NULL, NULL, 8) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigprocmask_pos);

fn smoke_abi_signal_sigprocmask_neg() -> TestResult {
    with_setup(|| {
        // sigsetsize != 8 → -EINVAL (checked before any pointer deref).
        if call(Syscall::Sigprocmask.raw(), a3(2, 0, 0, 16)) != Some(EINVAL) {
            return Err("sigprocmask with sigsetsize!=8 should return -EINVAL");
        }
        // A faulting `nset` → -EFAULT (read before the mask op).
        if call(Syscall::Sigprocmask.raw(), a3(2, u64::MAX, 0, 8)) != Some(EFAULT) {
            return Err("sigprocmask with a faulting nset should return -EFAULT");
        }
        // An unknown `how` with a real `nset` → -EINVAL (Linux `sigprocmask`
        // default arm). Provide a readable set word.
        let set: u64 = 0;
        if call(
            Syscall::Sigprocmask.raw(),
            a3(99, &set as *const u64 as u64, 0, 8),
        ) != Some(EINVAL)
        {
            return Err("sigprocmask with unknown how should return -EINVAL");
        }
        // A faulting `oset` (valid/absent nset) → -EFAULT (written last).
        if call(Syscall::Sigprocmask.raw(), a3(2, 0, u64::MAX, 8)) != Some(EFAULT) {
            return Err("sigprocmask with a faulting oset should return -EFAULT");
        }
        // An unknown `how` is IGNORED when `nset` is NULL — a pure query
        // returns 0 (Linux only inspects `how` when nset != NULL). Give a
        // real writable oset so the copy-out succeeds.
        let mut oset: u64 = 0;
        if call(
            Syscall::Sigprocmask.raw(),
            a3(99, 0, &mut oset as *mut u64 as u64, 8),
        ) != Some(0)
        {
            return Err("sigprocmask(garbage_how, NULL, oset, 8) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigprocmask_neg);

// ── Sigreturn ───────────────────────────────────────────────────────
// sys_sigreturn(sc_vaddr): resolves a recorded sigframe and restores it.
// A frame that will not restore is `badframe:` in
// `arch/x86/kernel/signal_64.c::SYSCALL_DEFINE0(rt_sigreturn)`, which ends
// in `signal_fault()` -> `force_sig(SIGSEGV)`. In the harness no frame was
// delivered, so the restore can only fail — which makes this the one place
// the kill can be observed. The success path (restore live user regs) is
// unreachable without a real delivery.

/// An unrestorable sigreturn frame must raise SIGSEGV, not return.
///
/// This used to assert `invalid_op()` — value 0, i.e. success on the Linux
/// ABI — and carried a LINUX-GAP marker saying a real sigreturn never
/// returns to its caller. The gap had teeth: the task CONTINUED, running on
/// whatever register state the failed restore left behind. sigreturn is the
/// one syscall that rewrites the entire user register file, so "it didn't
/// work, carry on" resumes a thread whose state nothing vouches for.
///
/// The case installs its own sync-fault hook and restores it afterwards.
/// That is not only to keep the harness task alive — the production hook
/// would terminate it — but because routing through `sync_signal_hook()` is
/// the behaviour under test: the handler records the vector it was asked
/// for, and vector 13 is what `vector_to_signum` maps to SIGSEGV.
fn smoke_abi_signal_sigreturn_neg() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    static VECTOR: AtomicU64 = AtomicU64::new(u64::MAX);
    static ADDR: AtomicU64 = AtomicU64::new(u64::MAX);
    fn recording(_ctx: &mut dyn TrapContext, vector: u64, info: crate::SyncFaultInfo) -> bool {
        VECTOR.store(vector, Ordering::Relaxed);
        ADDR.store(info.addr, Ordering::Relaxed);
        true
    }
    with_setup(|| {
        // `with_setup` runs `install_core_syscalls`, which reinstalls the
        // production hook, so the swap has to happen inside the closure.
        let old = crate::sync_signal_hook();
        VECTOR.store(u64::MAX, Ordering::Relaxed);
        ADDR.store(u64::MAX, Ordering::Relaxed);
        crate::install_sync_signal_hook(recording);
        let r = call_raw(Syscall::Sigreturn.raw(), a0(0));
        if let Some(prev) = old {
            crate::install_sync_signal_hook(prev);
        }
        let vector = VECTOR.load(Ordering::Relaxed);
        if vector == u64::MAX {
            // The old behaviour: returned to the caller with nothing raised.
            let _ = r;
            return Err("sigreturn with an unrestorable frame did not raise a signal");
        }
        if vector != 13 {
            return Err("sigreturn's bad-frame kill used a vector that is not SIGSEGV");
        }
        // `force_sig(SIGSEGV)` leaves si_addr NULL; the frame address belongs
        // in a log line, not in the siginfo the handler reads.
        if ADDR.load(Ordering::Relaxed) != 0 {
            return Err("sigreturn's bad-frame kill passed a non-NULL si_addr");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigreturn_neg);

// ── Tgkill ──────────────────────────────────────────────────────────
// sys_tgkill(tgid, tid, sig): sig>=32 → invalid_op(); else ORs the
// pending bit for `tid` and returns ok(0).

fn smoke_abi_signal_tgkill_pos() -> TestResult {
    with_setup(|| {
        // Valid sig to (tgid=FAKE_TASK, tid=FAKE_TASK) → ok(0).
        let r = call(Syscall::Tgkill.raw(), a2(FAKE_TASK, FAKE_TASK, 10));
        if r != Some(0) {
            return Err("smoke_abi_signal_tgkill_pos: unexpected syscall return");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_tgkill_pos);

fn smoke_abi_signal_tgkill_neg() -> TestResult {
    with_setup(|| {
        // sig (arg2) >= 32 → -EINVAL (Linux parity; was InvalidOp before).
        let r = call(Syscall::Tgkill.raw(), a2(FAKE_TASK, FAKE_TASK, 65));
        if r != Some(-22) {
            return Err("tgkill(.., 65) should return -EINVAL");
        }
        // Dead tid → -ESRCH (was silently ok before parity).
        let r = call(Syscall::Tgkill.raw(), a2(FAKE_TASK, 0xDEAD, 10));
        if r != Some(-3) {
            return Err("tgkill(.., dead_tid, ..) should return -ESRCH");
        }
        // (tgid, tid) mismatch → -ESRCH (tid exists, tgid wrong).
        let r = call(Syscall::Tgkill.raw(), a2(0xBAD2, FAKE_TASK, 10));
        if r != Some(-3) {
            return Err("tgkill(wrong_tgid, self, ..) should return -ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_tgkill_neg);

// ── Tkill ───────────────────────────────────────────────────────────
// sys_tkill(tid, sig): sig>=32 → invalid_op(); else ORs the pending
// bit for `tid` and returns ok(0).

fn smoke_abi_signal_tkill_pos() -> TestResult {
    with_setup(|| {
        // Valid sig to tid=FAKE_TASK → ok(0).
        let r = call(Syscall::Tkill.raw(), a1(FAKE_TASK, 10));
        if r != Some(0) {
            return Err("smoke_abi_signal_tkill_pos: unexpected syscall return");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_tkill_pos);

// gettid(2) reports a thread-group leader's PID, but the signal-pending
// table is TaskId-keyed.  tkill/tgkill must translate that Linux-visible TID
// back to the leader task before checking liveness or queuing the signal.
// This is the exact self-signal shape used by musl's signal smoke.
fn smoke_abi_signal_tkill_accepts_leader_gettid() -> TestResult {
    with_setup(|| {
        const PID: u64 = 0xCAFE;
        const OTHER_PID: u64 = 0xBEEF;
        const OTHER_LEADER: u64 = 0xD00D;
        crate::handlers::register_task_to_pid(FAKE_TASK, PID);
        crate::handlers::register_pid_task_mapping(PID, FAKE_TASK);

        // Reproduce the KDE thread-churn collision: this leader's Linux PID
        // is also the raw TaskId of an unrelated group's non-leader thread.
        // Raw-task-first resolution used to send tkill to PID and make
        // tgkill(PID, PID, ..) fail its tgid consistency check with ESRCH.
        crate::handlers::register_pid_task_mapping(OTHER_PID, OTHER_LEADER);
        crate::handlers::register_task_to_pid(PID, OTHER_PID);

        let tid = call(Syscall::Gettid.raw(), a0(0));
        if tid != Some(PID as i64) {
            return Err("gettid did not return the leader's PID");
        }
        if call(Syscall::Tkill.raw(), a1(PID, 10)) != Some(0) {
            return Err("tkill(gettid(), SIGUSR1) should target the leader");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) & (1 << (10 - 1)) == 0 {
            return Err("tkill(gettid()) did not queue SIGUSR1 on the leader task");
        }
        if crate::handlers::signal_pending_of(PID) & (1 << (10 - 1)) != 0 {
            return Err("tkill(gettid()) was misrouted to a colliding raw TaskId");
        }
        crate::handlers::clear_signal_pending(FAKE_TASK, 10);

        if call(Syscall::Tgkill.raw(), a2(PID, PID, 10)) != Some(0) {
            return Err("tgkill(getpid(), gettid(), SIGUSR1) should target the leader");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) & (1 << (10 - 1)) == 0 {
            return Err("tgkill(getpid(), gettid()) did not queue SIGUSR1 on the leader task");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_tkill_accepts_leader_gettid);

fn smoke_abi_signal_tkill_neg() -> TestResult {
    with_setup(|| {
        // sig >= 32 → -EINVAL (Linux parity; was InvalidOp before).
        let r = call(Syscall::Tkill.raw(), a1(FAKE_TASK, 65));
        if r != Some(-22) {
            return Err("tkill(self, 65) should return -EINVAL");
        }
        // Dead tid → -ESRCH.
        let r = call(Syscall::Tkill.raw(), a1(0xDEAD, 10));
        if r != Some(-3) {
            return Err("tkill(dead_tid, ..) should return -ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_tkill_neg);

// ── SIGKILL/SIGSTOP cannot be blocked ────────────────────────────────
// sigprocmask must silently strip SIGKILL(9)/SIGSTOP(19) from any
// installed block set (Linux parity — a task must never be able to
// block its own fatal kill). Regression for the pre-parity gap where a
// blocked SIGKILL made a task uninterruptible.
fn smoke_abi_signal_sigkill_unblockable() -> TestResult {
    with_setup(|| {
        // Build a user sigset with SIGKILL + SIGSTOP set. Userspace
        // sigset_t puts signal N at bit N-1.
        let set: u64 = (1u64 << (9 - 1)) | (1u64 << (19 - 1));
        let buf = set.to_ne_bytes();
        let set_ptr = buf.as_ptr() as u64;
        // SIG_BLOCK = 0. Install, then read the mask back.
        if call(Syscall::Sigprocmask.raw(), a3(0, set_ptr, 0, 8)) != Some(0) {
            return Err("sigprocmask(SIG_BLOCK, {SIGKILL,SIGSTOP}) should return 0");
        }
        // The stored mask (NARF keys signal N at bit N-1) must have
        // neither SIGKILL nor SIGSTOP set.
        let stored = crate::handlers::signal_mask_of(FAKE_TASK);
        if stored & (crate::handlers::sig_bit(9) | crate::handlers::sig_bit(19)) != 0 {
            return Err("SIGKILL/SIGSTOP must be stripped from the installed block mask");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigkill_unblockable);

/// SIGKILL (signal 9) is pending at bit 8 — the N-1 `sig_bit` convention, the
/// same one `UNBLOCKABLE_MASK` uses (`1 << 8`). The job-control-stop
/// breakthrough in `park_should_block` (user_task.rs, 3 sites) used a bare
/// `1 << 9`, which is bit 9 = SIGUSR1(10): a SIGKILL'd STOPPED task therefore
/// never woke to die until SIGCONT. Pin the bit so the off-by-one cannot return.
fn smoke_abi_signal_sigkill_pending_at_sig_bit_9() -> TestResult {
    const SIGKILL: u32 = 9;
    crate::handlers::clear_signal_pending(FAKE_TASK, SIGKILL);
    crate::handlers::raise_signal_pending(FAKE_TASK, SIGKILL);
    let pending = crate::handlers::signal_pending_bits(FAKE_TASK);
    // Correct: SIGKILL is detected at sig_bit(9) (== 1<<8).
    let at_sig_bit = pending & crate::handlers::sig_bit(SIGKILL) != 0;
    // The old buggy check `1 << 9` is SIGUSR1's bit, which SIGKILL must NOT set.
    let at_stale_bit9 = pending & (1u64 << 9) != 0;
    crate::handlers::clear_signal_pending(FAKE_TASK, SIGKILL);
    if !at_sig_bit {
        return TestResult::Fail("SIGKILL must be pending at sig_bit(9) (bit 8)");
    }
    if at_stale_bit9 {
        return TestResult::Fail("SIGKILL must NOT set bit 9 (SIGUSR1) — the old breakthrough bug");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigkill_pending_at_sig_bit_9);

// ── Real-time signals (33..=63) ──────────────────────────────────────
// The mask/pending bitmaps were u32 (NSIG=32), so RT signals could
// neither be sent nor blocked — musl reserves SIGCANCEL(33) for
// pthread_cancel and SIGSYNCCALL(34) for multithreaded setuid, and
// hands applications SIGRTMIN=35.., so the cap broke real threading
// paths. Everything is u64 now (bit N-1 = signal N, full 1..=64);
// smokes pin the widened range end-to-end: send, block, sigpending
// round-trip, timedwait drain, and the 64/SIGRTMAX rejection edge.

// kill() with an RT signal must queue it like any classic signal.
fn smoke_abi_signal_rt_kill_pending() -> TestResult {
    with_setup(|| {
        // musl SIGRTMIN = 35.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, 35)) != Some(0) {
            return Err("kill(self, SIGRTMIN=35) should return 0");
        }
        // 64 = SIGRTMAX is the highest valid signal (bit 63, the top
        // u64 slot) — stress-ng --sigrt installs a handler for it.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, 64)) != Some(0) {
            return Err("kill(self, 64=SIGRTMAX) should return 0");
        }
        let pending = crate::handlers::signal_pending_of(FAKE_TASK);
        if pending & crate::handlers::sig_bit(35) == 0
            || pending & crate::handlers::sig_bit(64) == 0
        {
            return Err("RT signals 35/64 must land in SIGNAL_PENDING");
        }
        // 65 is past _NSIG → rejected like any out-of-range signal.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, 65)) != Some(-22) {
            return Err("kill(self, 65) should return -EINVAL (past _NSIG)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_kill_pending);

// Linux drops an unblocked, default-ignored SIGCHLD at generation time. A real
// handler makes the same signal actionable, while SIG_IGN also discards it.
fn smoke_abi_signal_default_ignored_does_not_interrupt_wait() -> TestResult {
    with_setup(|| {
        const SIGCHLD: u32 = 17;
        crate::handlers::raise_signal_pending(FAKE_TASK, SIGCHLD);
        if crate::handlers::is_signal_pending(FAKE_TASK) {
            return Err("default-ignored unblocked SIGCHLD should be discarded");
        }
        if crate::handlers::has_interrupting_signal(FAKE_TASK) {
            return Err("default-ignored SIGCHLD must not interrupt wait4");
        }

        crate::handlers::__test_set_sigaction(FAKE_TASK, SIGCHLD as usize, 0x4000);
        crate::handlers::raise_signal_pending(FAKE_TASK, SIGCHLD);
        if !crate::handlers::has_interrupting_signal(FAKE_TASK) {
            return Err("caught SIGCHLD must wake an interruptible wait");
        }
        crate::handlers::clear_signal_pending(FAKE_TASK, SIGCHLD);

        crate::handlers::__test_set_sigaction(FAKE_TASK, SIGCHLD as usize, 1);
        crate::handlers::raise_signal_pending(FAKE_TASK, SIGCHLD);
        if crate::handlers::is_signal_pending(FAKE_TASK) {
            return Err("SIG_IGN SIGCHLD should be discarded");
        }
        if crate::handlers::has_interrupting_signal(FAKE_TASK) {
            return Err("SIG_IGN SIGCHLD must not interrupt wait4");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_default_ignored_does_not_interrupt_wait
);

// sigprocmask must be able to block an RT signal: user sigset bit 32
// == signal 33 (musl SIGCANCEL). Pre-widening the `as u32` truncation
// dropped every bit above signal 31, so pthread_cancel's block of
// SIGCANCEL silently did nothing.
fn smoke_abi_signal_rt_sigprocmask_blocks() -> TestResult {
    with_setup(|| {
        let set: u64 = 1u64 << (33 - 1); // userspace convention: bit N-1
        let buf = set.to_ne_bytes();
        // SIG_SETMASK = 2.
        if call(Syscall::Sigprocmask.raw(), a3(2, buf.as_ptr() as u64, 0, 8)) != Some(0) {
            return Err("sigprocmask(SIG_SETMASK, {33}) should return 0");
        }
        if crate::handlers::signal_mask_of(FAKE_TASK) & crate::handlers::sig_bit(33) == 0 {
            return Err("signal 33 must be blockable (mask bit 32 set)");
        }
        // A pending-but-blocked 33 must not be deliverable...
        crate::handlers::raise_signal_pending(FAKE_TASK, 33);
        if crate::handlers::is_signal_pending(FAKE_TASK) {
            return Err("blocked RT signal 33 must not be deliverable");
        }
        // ...and rt_sigpending must report it back in the user convention.
        let mut out = 0u64;
        let r = call(
            Syscall::RtSigpending.raw(),
            a1(&mut out as *mut u64 as u64, 8),
        );
        if r != Some(0) || out & (1u64 << (33 - 1)) == 0 {
            return Err("rt_sigpending must surface blocked-pending signal 33 at user bit 32");
        }
        // Unblocking makes it deliverable again.
        let empty = 0u64.to_ne_bytes();
        if call(
            Syscall::Sigprocmask.raw(),
            a3(2, empty.as_ptr() as u64, 0, 8),
        ) != Some(0)
        {
            return Err("sigprocmask(SIG_SETMASK, {}) should return 0");
        }
        if !crate::handlers::is_signal_pending(FAKE_TASK) {
            return Err("unblocked RT signal 33 must become deliverable");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigprocmask_blocks);

// rt_sigaction on an RT signal: the per-task handler array is NSIG=64
// slots now — installing and querying signum 35 must round-trip
// instead of falling off the old 32-slot table.
fn smoke_abi_signal_rt_sigaction_installs() -> TestResult {
    with_setup(|| {
        // act=0 query on an RT signum → ok(0) (in range).
        if call(Syscall::RtSigaction.raw(), a3(35, 0, 0, 8)) != Some(0) {
            return Err("rt_sigaction(35, NULL, NULL, 8) should return 0");
        }
        // 64 = SIGRTMAX is VALID now (the stress-ng --sigrt case that
        // motivated the bit-N-1 convention); 65 is the out-of-range edge.
        if call(Syscall::RtSigaction.raw(), a3(64, 0, 0, 8)) != Some(0) {
            return Err("rt_sigaction(64=SIGRTMAX, NULL, NULL, 8) should return 0");
        }
        if call(Syscall::RtSigaction.raw(), a3(65, 0, 0, 8)) != Some(-22) {
            return Err("rt_sigaction(65, ...) should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigaction_installs);

// rt_sigtimedwait must see and drain an RT signal: set bit 39 (user
// convention) == signal 40.
fn smoke_abi_signal_rt_sigtimedwait_rt() -> TestResult {
    with_setup(|| {
        crate::handlers::raise_signal_pending(FAKE_TASK, 40);
        let set: u64 = 1u64 << (40 - 1);
        let buf = set.to_ne_bytes();
        let r = call(
            Syscall::RtSigtimedwait.raw(),
            a3(buf.as_ptr() as u64, 0, 0, 8),
        );
        if r != Some(40) {
            return Err("rt_sigtimedwait must return the pending RT signum 40");
        }
        if crate::handlers::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(40) != 0 {
            return Err("rt_sigtimedwait must clear the drained RT pending bit");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigtimedwait_rt);

// A STANDARD signal (SIGUSR1, coalescing single-slot payload) queued via
// sigqueue must reach rt_sigtimedwait with its SI_QUEUE payload intact —
// never degrade to a spurious SI_USER sival=0. That degradation is what
// stress-ng --sigq's child reads as its termination sentinel; it arose
// from rt_sigtimedwait clearing the pending bit BEFORE dequeuing the
// payload, so a racing coalescing sender on another CPU could strand the
// bit over an emptied queue. Consume must dequeue the payload first, then
// clear the bit. This drives the stress-ng loop shape single-threaded:
// each sigqueue/consume cycle must carry its own sival, back to back.
fn smoke_abi_signal_rt_sigtimedwait_std_payload() -> TestResult {
    with_setup(|| {
        let set: u64 = 1u64 << (10 - 1); // SIGUSR1 at bit 9
        let sp = &set as *const u64 as u64;
        for value in [0xABCDu64, 0x1234u64] {
            // sigqueue(self, SIGUSR1, {sival = value}) with SI_QUEUE(-1).
            let si = sigqueue_siginfo(10, -1, FAKE_TASK as u32, value);
            if call(
                Syscall::RtSigqueueinfo.raw(),
                a2(FAKE_TASK, 10, si.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("rt_sigqueueinfo(self, SIGUSR1, payload) should return 0");
            }
            // Consume it, capturing the delivered siginfo_t.
            let mut info = [0u8; 128];
            let r = call(
                Syscall::RtSigtimedwait.raw(),
                a3(sp, info.as_mut_ptr() as u64, 0, 8),
            );
            if r != Some(10) {
                return Err("rt_sigtimedwait must return the pending SIGUSR1 (10)");
            }
            let si_code = i32::from_ne_bytes(info[8..12].try_into().unwrap());
            let sival = u64::from_ne_bytes(info[24..32].try_into().unwrap());
            if si_code != -1 {
                return Err("delivered si_code must stay SI_QUEUE(-1), not SI_USER(0)");
            }
            if sival != value {
                return Err("delivered si_value must carry the queued payload, not 0");
            }
            // The consume must clear the bit AND leave no stranded payload:
            // bit set ⟺ payload queued is the invariant the fix preserves.
            if crate::handlers::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(10) != 0 {
                return Err("rt_sigtimedwait must clear the drained SIGUSR1 bit");
            }
            if crate::handlers::take_sigqueue_info(FAKE_TASK, 10).is_some() {
                return Err("rt_sigtimedwait left a stranded queued payload");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigtimedwait_std_payload);

fn smoke_abi_signal_sigaltstack_exact_errnos() -> TestResult {
    with_setup(|| {
        const BAD_PTR: u64 = 0x0001_0000_0000_0000;
        const SS_ONSTACK: u32 = 1;
        const SS_DISABLE: u32 = 2;

        // 1. Both SS_DISABLE and SS_ONSTACK specified simultaneously:
        // Linux kernel/signal.c:
        //     ss_mode = ss_flags & ~SS_FLAG_BITS;
        //     if (unlikely(ss_mode != SS_DISABLE && ss_mode != SS_ONSTACK && ss_mode != 0))
        //         return -EINVAL;
        let mut ss = [0u8; 24];
        ss[8..12].copy_from_slice(&(SS_DISABLE | SS_ONSTACK).to_ne_bytes());
        ss[16..24].copy_from_slice(&(8192u64).to_ne_bytes());
        if call(Syscall::Sigaltstack.raw(), a1(ss.as_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("sigaltstack with both SS_DISABLE and SS_ONSTACK must return -EINVAL");
        }

        // 2. Out-parameter is checked after validation: an invalid flag with BAD_PTR out
        // must return -EINVAL, not -EFAULT.
        if call(Syscall::Sigaltstack.raw(), a1(ss.as_ptr() as u64, BAD_PTR)) != Some(EINVAL) {
            return Err("sigaltstack with invalid flag and BAD_PTR out must return -EINVAL");
        }

        // 3. Query-only (ss_in = 0) with BAD_PTR out must return -EFAULT.
        if call(Syscall::Sigaltstack.raw(), a1(0, BAD_PTR)) != Some(EFAULT) {
            return Err("sigaltstack(0, BAD_PTR) must return -EFAULT");
        }

        // 4. Valid install with BAD_PTR out must return -EFAULT.
        let mut valid = [0u8; 24];
        valid[0..8].copy_from_slice(&(0x1234_0000u64).to_ne_bytes());
        valid[8..12].copy_from_slice(&0u32.to_ne_bytes());
        valid[16..24].copy_from_slice(&(8192u64).to_ne_bytes());
        if call(
            Syscall::Sigaltstack.raw(),
            a1(valid.as_ptr() as u64, BAD_PTR),
        ) != Some(EFAULT)
        {
            return Err("sigaltstack(&valid, BAD_PTR) must return -EFAULT");
        }

        // 5. Installing SS_DISABLE with size=0 and sp=0xABCD must succeed, and
        // Linux do_sigaltstack explicitly clears ss_sp=NULL and ss_size=0:
        //     if (ss_mode == SS_DISABLE) { ss_size = 0; ss_sp = NULL; }
        let mut dis = [0u8; 24];
        dis[0..8].copy_from_slice(&(0xABCD_0000u64).to_ne_bytes());
        dis[8..12].copy_from_slice(&SS_DISABLE.to_ne_bytes());
        dis[16..24].copy_from_slice(&0u64.to_ne_bytes());
        if call(Syscall::Sigaltstack.raw(), a1(dis.as_ptr() as u64, 0)) != Some(0) {
            return Err("sigaltstack(SS_DISABLE, 0) must return 0");
        }

        // 6. Query back old stack: sp and size must both be 0, and flags SS_DISABLE.
        let mut out = [0u8; 24];
        if call(Syscall::Sigaltstack.raw(), a1(0, out.as_mut_ptr() as u64)) != Some(0) {
            return Err("sigaltstack(0, &out) must return 0");
        }
        let out_sp = u64::from_ne_bytes(out[0..8].try_into().unwrap());
        let out_flags = u32::from_ne_bytes(out[8..12].try_into().unwrap());
        let out_size = u64::from_ne_bytes(out[16..24].try_into().unwrap());
        if out_flags != SS_DISABLE || out_sp != 0 || out_size != 0 {
            return Err(
                "sigaltstack after SS_DISABLE did not report sp=0, size=0, flags=SS_DISABLE",
            );
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_sigaltstack_exact_errnos);

fn smoke_abi_signal_rt_sigqueueinfo_exact_errnos() -> TestResult {
    with_setup(|| {
        let si_user = sigqueue_siginfo(10, 0, FAKE_TASK as u32, 0); // si_code = 0 (SI_USER)
        let si_queue = sigqueue_siginfo(10, -1, FAKE_TASK as u32, 42); // si_code = -1 (SI_QUEUE)
        const MISSING_PID: u64 = 0x3EAD_BEEF;

        // 1. pid == 0: Linux do_rt_sigqueueinfo calls kill_proc_info(sig, info, 0) -> find_vpid(0) is NULL -> -ESRCH.
        // It must NOT return -EINVAL (tkill returns -EINVAL for pid <= 0, but rt_sigqueueinfo returns -ESRCH).
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2(0, 10, si_queue.as_ptr() as u64),
        ) != Some(ESRCH)
        {
            return Err("rt_sigqueueinfo(0, ...) must return -ESRCH");
        }

        // 2. pid < 0 (negative pid_t): find_vpid returns NULL -> -ESRCH.
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2((-1i32) as u64, 10, si_queue.as_ptr() as u64),
        ) != Some(ESRCH)
        {
            return Err("rt_sigqueueinfo(-1, ...) must return -ESRCH");
        }

        // 3. User sends si_code >= 0 (SI_USER) to another task:
        // Linux do_rt_sigqueueinfo:
        //     if ((info->si_code >= 0 || info->si_code == SI_TKILL) &&
        //         (task_pid_vnr(current) != pid))
        //         return -EPERM;
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2(MISSING_PID, 10, si_user.as_ptr() as u64),
        ) != Some(EPERM)
        {
            return Err("rt_sigqueueinfo with si_code >= 0 to foreign task must return -EPERM");
        }

        // 4. sig == 0 (null signal existence probe) to self must succeed with 0.
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2(FAKE_TASK, 0, si_queue.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("rt_sigqueueinfo(self, sig=0) must return 0");
        }

        // 5. sig == 0 to nonexistent target must return -ESRCH.
        if call(
            Syscall::RtSigqueueinfo.raw(),
            a2(MISSING_PID, 0, si_queue.as_ptr() as u64),
        ) != Some(ESRCH)
        {
            return Err("rt_sigqueueinfo(missing, sig=0) must return -ESRCH");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_signal_rt_sigqueueinfo_exact_errnos);

fn smoke_abi_signal_rt_tgsigqueueinfo_exact_errnos() -> TestResult {
    with_setup(|| {
        let si_user = sigqueue_siginfo(10, 0, FAKE_TASK as u32, 0); // si_code = 0 (SI_USER)
        let si_queue = sigqueue_siginfo(10, -1, FAKE_TASK as u32, 42); // si_code = -1 (SI_QUEUE)
        const MISSING_PID: u64 = 0x3EAD_BEEF;

        // 1. tgid <= 0 or tid <= 0: Linux do_rt_tgsigqueueinfo returns -EINVAL.
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(0, FAKE_TASK, 10, si_queue.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_tgsigqueueinfo(tgid=0) must return -EINVAL");
        }
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(FAKE_TASK, 0, 10, si_queue.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_tgsigqueueinfo(tid=0) must return -EINVAL");
        }
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3((-1i32) as u64, FAKE_TASK, 10, si_queue.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_tgsigqueueinfo(tgid=-1) must return -EINVAL");
        }
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(FAKE_TASK, (-1i32) as u64, 10, si_queue.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("rt_tgsigqueueinfo(tid=-1) must return -EINVAL");
        }

        // 2. si_code >= 0 targeting another task returns -EPERM.
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(MISSING_PID, MISSING_PID, 10, si_user.as_ptr() as u64),
        ) != Some(EPERM)
        {
            return Err("rt_tgsigqueueinfo with si_code >= 0 to foreign task must return -EPERM");
        }

        // 3. sig == 0 to self returns 0.
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(FAKE_TASK, FAKE_TASK, 0, si_queue.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("rt_tgsigqueueinfo(self, self, sig=0) must return 0");
        }

        // 4. sig == 0 to nonexistent target returns -ESRCH.
        if call(
            Syscall::RtTgsigqueueinfo.raw(),
            a3(MISSING_PID, MISSING_PID, 0, si_queue.as_ptr() as u64),
        ) != Some(ESRCH)
        {
            return Err("rt_tgsigqueueinfo(missing, missing, sig=0) must return -ESRCH");
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_rt_tgsigqueueinfo_exact_errnos
);

/// A user page fault's SIGSEGV `si_code` says whether a VMA covered the
/// address: `SEGV_MAPERR` (1) for none, `SEGV_ACCERR` (2) for a VMA whose
/// permissions refused the access (Linux `do_user_addr_fault`:
/// `bad_area_nosemaphore`/`bad_area` vs `bad_area_access_error`). Fault
/// handlers branch on it — NARF answered ACCERR for every #PF, so a NULL
/// deref read as a protection hit.
fn smoke_abi_signal_page_fault_si_code_maperr_vs_accerr() -> TestResult {
    const PROT_READ: u64 = 0x1;
    const MAP_PRIVATE: u64 = 0x02;
    const MAP_ANONYMOUS: u64 = 0x20;
    const SEGV_MAPERR: i32 = 1;
    const SEGV_ACCERR: i32 = 2;
    with_setup(|| {
        install_test_address_space()?;
        let len = 2 * 4096;
        let base = match call(
            Syscall::Mmap.raw(),
            SyscallArgs {
                arg0: 0,
                arg1: len,
                arg2: PROT_READ,
                arg3: MAP_PRIVATE | MAP_ANONYMOUS,
                arg4: u64::MAX,
                arg5: 0,
            },
        ) {
            Some(v) if v > 0 => v as u64,
            _ => return Err("mmap(PROT_READ, anonymous) failed"),
        };
        // A write into a PROT_READ VMA: the region exists, the access is
        // refused.
        if crate::handlers::page_fault_si_code(base + 8) != SEGV_ACCERR {
            return Err("fault inside a mapped PROT_READ VMA was not SEGV_ACCERR");
        }
        if crate::handlers::page_fault_si_code(base + len - 1) != SEGV_ACCERR {
            return Err("fault on the VMA's last byte was not SEGV_ACCERR");
        }
        // Unmap the tail page: the hole is no VMA at all.
        if call(Syscall::Munmap.raw(), a1(base + 4096, 4096)) != Some(0) {
            return Err("munmap of the tail page failed");
        }
        if crate::handlers::page_fault_si_code(base + 4096) != SEGV_MAPERR {
            return Err("fault in an unmapped hole was not SEGV_MAPERR");
        }
        if crate::handlers::page_fault_si_code(0) != SEGV_MAPERR {
            return Err("NULL deref was not SEGV_MAPERR");
        }
        if crate::handlers::page_fault_si_code(base) != SEGV_ACCERR {
            return Err("surviving head page stopped reporting SEGV_ACCERR");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_page_fault_si_code_maperr_vs_accerr
);

/// RLIMIT_SIGPENDING is for all that waits for one real user, in any process,
/// and for POSIX timers. Past it a realtime signal is refused, unless it is from
/// kill(2), and a standard one loses its siginfo (`__send_signal_locked`).
fn smoke_abi_signal_rlimit_sigpending_is_per_user() -> TestResult {
    use crate::abi_timer_signal_tests::{int, long, take};
    use crate::handlers::{
        __test_queue_signal, __test_set_fsids, __test_set_rlimit, __test_signal_reset,
        take_sigqueue_info,
    };
    use crate::ucounts::{Counted, Ucounts};

    const USER: u32 = 4330;
    const OTHER: u64 = 0x7100_0021;
    const RLIMIT_SIGPENDING: usize = 11;
    const SIGUSR1: u32 = 10;
    const RT: u32 = 40;
    const SI_QUEUE: i32 = -1;

    let queue = |signum: u32, value: u32| {
        let info = sigqueue_siginfo(signum, SI_QUEUE, FAKE_TASK as u32, u64::from(value));
        let args = a2(FAKE_TASK, u64::from(signum), info.as_ptr() as u64);
        call(Syscall::RtSigqueueinfo.raw(), args)
    };
    let timer = || {
        let mut id = [0i32; 1];
        let created = call(Syscall::TimerCreate.raw(), a2(1, 0, id.as_mut_ptr() as u64));
        (created, id[0] as u64)
    };
    with_setup(|| {
        __test_set_fsids(FAKE_TASK, USER, USER);
        __test_set_fsids(OTHER, USER, USER);
        let user = Ucounts::of(0, USER, None);
        let queued = || user.get(Counted::Signals);
        if queued() != 0 || !__test_set_rlimit(FAKE_TASK, RLIMIT_SIGPENDING, 3, 3) {
            return Err("the user does not start with nothing queued");
        }
        // One for another process, one timer, and one here make three.
        if __test_queue_signal(OTHER, RT, SI_QUEUE, 1, 1).is_none() {
            return Err("could not queue a signal for the other process");
        }
        let (created, id) = timer();
        if created != Some(0) || queue(RT, 7) != Some(0) || queued() != 3 {
            return Err("three things were not counted for the user");
        }
        if queue(RT, 8) != Some(EAGAIN) || timer().0 != Some(EAGAIN) || queued() != 3 {
            return Err("a fourth was not refused with EAGAIN");
        }
        // kill(2) does not fail, and neither does a standard signal.
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, u64::from(RT + 1))) != Some(0)
            || queue(SIGUSR1, 9) != Some(0)
        {
            return Err("a signal that may lose its siginfo was refused");
        }
        let first = take(RT).ok_or("the queued signal was lost")?;
        if (int(&first, 8), long(&first, 24)) != (SI_QUEUE, 7) {
            return Err("the queued signal has another siginfo");
        }
        let killed = take(RT + 1).ok_or("the signal from kill was lost")?;
        let standard = take(SIGUSR1).ok_or("the standard signal was lost")?;
        if [int(&killed, 8), int(&standard, 8)] != [0; 2] || long(&standard, 24) != 0 {
            return Err("a signal without room kept its siginfo");
        }
        // What was taken makes room. A standard signal from kill needs none.
        if queued() != 2 || queue(RT, 10) != Some(0) || queued() != 3 {
            return Err("a signal that was taken still counts");
        }
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, u64::from(SIGUSR1))) != Some(0) || queued() != 4
        {
            return Err("a standard signal from kill was not queued past the limit");
        }
        if call(Syscall::TimerDelete.raw(), a0(id)) != Some(0) || queued() != 3 {
            return Err("a deleted timer still counts");
        }
        let _ = take_sigqueue_info(OTHER, RT);
        __test_signal_reset();
        if queued() != 0 {
            return Err("something stayed in the user's count");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_rlimit_sigpending_is_per_user
);

/// A signal that an interval timer raises in its interrupt counts for the user
/// while it is pending, as Linux's `sigqueue_alloc` of a `SEND_SIG_PRIV` signal
/// does, beyond RLIMIT_SIGPENDING too (`SigQ`).
fn smoke_abi_signal_itimer_signal_counts_for_the_user() -> TestResult {
    use crate::abi_timer_signal_tests::{int, take};
    use crate::handlers::{
        __test_set_fsids, __test_set_rlimit, __test_signal_reset, ensure_signal_pending_slot,
        flush_group_pending_signal, raise_group_signal_irq, release_shared_pending,
    };
    use crate::ucounts::{Counted, Ucounts};
    const USER: u32 = 4331;
    const RLIMIT_SIGPENDING: usize = 11;
    const SIGVTALRM: u32 = 26;
    const SIGPROF: u32 = 27;
    const SI_KERNEL: i32 = 0x80;
    with_setup(|| {
        __test_set_fsids(FAKE_TASK, USER, USER);
        let user = Ucounts::of(0, USER, None);
        let queued = || user.get(Counted::Signals);
        if !__test_set_rlimit(FAKE_TASK, RLIMIT_SIGPENDING, 0, 0) {
            return Err("could not set RLIMIT_SIGPENDING");
        }
        ensure_signal_pending_slot(FAKE_TASK);
        if !raise_group_signal_irq(FAKE_TASK, SIGPROF) || queued() != 1 {
            return Err("a pending SIGPROF of a timer does not count");
        }
        // Pending already, it is not sent again.
        if !raise_group_signal_irq(FAKE_TASK, SIGPROF) || queued() != 1 {
            return Err("a signal that was pending already counted twice");
        }
        let taken = take(SIGPROF).ok_or("SIGPROF was lost")?;
        if int(&taken, 8) != SI_KERNEL || queued() != 0 {
            return Err("a signal that was taken still counts");
        }
        if !raise_group_signal_irq(FAKE_TASK, SIGVTALRM) || queued() != 1 {
            return Err("a pending SIGVTALRM of a timer does not count");
        }
        flush_group_pending_signal(FAKE_TASK, SIGVTALRM);
        if queued() != 0 {
            return Err("a signal that was discarded still counts");
        }
        if !raise_group_signal_irq(FAKE_TASK, SIGPROF) || queued() != 1 {
            return Err("SIGPROF does not count again");
        }
        release_shared_pending(FAKE_TASK);
        if queued() != 0 {
            return Err("the signals of a process that is gone still count");
        }
        __test_signal_reset();
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_itimer_signal_counts_for_the_user
);

/// A standard signal that is pending already is not sent again: the first
/// siginfo stays (`legacy_queue`).
fn smoke_abi_signal_pending_standard_signal_keeps_its_siginfo() -> TestResult {
    use crate::abi_timer_signal_tests::{long, take};
    with_setup(|| {
        for value in [1u64, 2] {
            let info = sigqueue_siginfo(12, -1, FAKE_TASK as u32, value);
            let tid = FAKE_TASK;
            let args = a3(tid, tid, 12, info.as_ptr() as u64);
            if call(Syscall::RtTgsigqueueinfo.raw(), args) != Some(0) {
                return Err("could not queue the signal");
            }
        }
        if take(12).map(|info| long(&info, 24)) != Some(1) {
            return Err("the signal does not have the siginfo it was first sent with");
        }
        if take(12).is_some() {
            return Err("a standard signal was queued twice");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_pending_standard_signal_keeps_its_siginfo
);

/// `si_uid` is the sender's real user id: of `kill`'s caller, what `sigqueue`'s
/// caller put there, and a child's in SIGCHLD and `waitid`.
fn smoke_abi_signal_siginfo_names_the_senders_user() -> TestResult {
    use crate::abi_timer_signal_tests::{int, take};
    use crate::handlers::{
        encode_waitid_siginfo, sigchld_exit_info, QueuedSiginfo, WaitStatus, __test_set_fsids,
    };
    const USER: u32 = 4331;
    const CHILD_USER: u32 = 4332;
    const CHILD: u64 = 0x7100_0022;
    const SIGUSR1: u32 = 10;
    const SIGCHLD: u32 = 17;
    with_setup(|| {
        __test_set_fsids(FAKE_TASK, USER, USER);
        __test_set_fsids(CHILD, CHILD_USER, CHILD_USER);
        let uid = |info: &[u8]| int(info, 20) as u32;
        if call(Syscall::Kill.raw(), a1(FAKE_TASK, u64::from(SIGUSR1))) != Some(0) {
            return Err("kill failed");
        }
        if take(SIGUSR1).map(|info| uid(&info)) != Some(USER) {
            return Err("a signal from kill does not name the caller's user");
        }
        let info = sigqueue_siginfo(SIGUSR1, -1, FAKE_TASK as u32, 0);
        let args = a2(FAKE_TASK, u64::from(SIGUSR1), info.as_ptr() as u64);
        if call(Syscall::RtSigqueueinfo.raw(), args) != Some(0) {
            return Err("rt_sigqueueinfo failed");
        }
        if take(SIGUSR1).map(|info| uid(&info)) != Some(uid(&info)) {
            return Err("sigqueue's si_uid was lost");
        }
        let exit = sigchld_exit_info(FAKE_TASK, CHILD, 0);
        let exit = QueuedSiginfo::delivery(SIGCHLD, Some(exit));
        if uid(&exit.siginfo_bytes()) != CHILD_USER
            || int(&exit.signalfd_siginfo_bytes(), 16) as u32 != CHILD_USER
        {
            return Err("SIGCHLD does not name the child's user");
        }
        if uid(&encode_waitid_siginfo(
            FAKE_TASK,
            CHILD,
            WaitStatus::exited(0),
        )) != CHILD_USER
        {
            return Err("waitid does not name the child's user");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_signal_siginfo_names_the_senders_user
);
