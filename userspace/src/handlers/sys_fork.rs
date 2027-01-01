// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

// Start on the first AP in the common contiguous topology. The BSP remains in
// the rotation, but a single fork does not immediately collide with its kernel
// housekeeping / RX-forwarder work.
static NEXT_FORK_CPU: AtomicU64 = AtomicU64::new(1);

fn round_robin_cpu(
    candidates: narf_lib::cpumask::CpuMask,
    sequence: u64,
) -> Option<narf_scheduler::CpuId> {
    let count = candidates.count() as u64;
    if count == 0 {
        return None;
    }
    candidates
        .nth((sequence % count) as usize)
        .map(|cpu| narf_scheduler::CpuId(cpu as u32))
}

fn parent_rotated_cpu(
    candidates: narf_lib::cpumask::CpuMask,
    parent_cpu: narf_scheduler::CpuId,
    sequence: u64,
) -> Option<narf_scheduler::CpuId> {
    let parent = parent_cpu.0 as usize;
    if !candidates.contains(parent) {
        return round_robin_cpu(candidates, sequence);
    }
    let before_parent = candidates.below(parent).count() as u64;
    round_robin_cpu(
        candidates,
        before_parent.wrapping_add(1).wrapping_add(sequence),
    )
}

/// Place a parent's first child on the next online allowed CPU, then rotate
/// that parent's later children over the remaining CPUs. This avoids initially
/// queueing a runnable child behind its still-running parent, while a
/// per-parent cursor prevents helper forks made by one child from consuming
/// another parent's placement sequence. `fork(2)` and every
/// `clone(2)`/`clone3(2)` share it, `CLONE_THREAD` included (Linux
/// `wake_up_new_task`: WF_FORK whatever the flags).
///
/// The rotation only breaks ties. Placement itself goes through
/// `select_fork_cpu`, which balances over the nodes, caches and cores as Linux
/// does and stays on the parent's CPU when no other place is better. A child
/// that shares the parent's memory (`CLONE_VM`) also prefers the node on which
/// NUMA balancing found most of it (`init_numa_balancing`).
pub(super) fn fork_cpu(
    allowed: narf_scheduler::CpuSet,
    share_vm: bool,
    share_thread: bool,
) -> Option<narf_scheduler::CpuId> {
    let candidates = allowed
        .intersection(narf_scheduler::online_cpu_set())
        .mask();
    let current_cpu = narf_lib::percpu::current_cpu() as u32;
    let rotated = match crate::task::current_next_fork_sequence(current_cpu) {
        Some((base_cpu, sequence)) => {
            parent_rotated_cpu(candidates, narf_scheduler::CpuId(base_cpu), sequence)
        }
        None => round_robin_cpu(candidates, NEXT_FORK_CPU.fetch_add(1, Ordering::Relaxed)),
    };
    let preferred = rotated.unwrap_or(narf_scheduler::CpuId(current_cpu));
    let node = if share_vm {
        numa_preferred_node()
    } else {
        None
    };
    // What a new thread works with is taken to be what its process has in
    // memory. That is an upper bound, so its weight is small. A new process
    // gets no such guess, whether it has a copy of the memory or shares it
    // until it executes a program (vfork, posix_spawn).
    let footprint = (share_thread && narf_scheduler::last_level_caches_differ())
        .then(narf_scheduler::current_address_space)
        .flatten()
        .map(|space| space.memory_stats().resident_pages.saturating_mul(4096));
    // `uclamp_fork`: such a child does not start with the clamps of its parent.
    let reset = read_sched_state(current_task_id()).reset_on_fork;
    narf_scheduler::select_fork_cpu_near(allowed, preferred, node, footprint, reset).or(rotated)
}

/// Boot trace (level 7, debug): the first few forks record the child's allowed CPUs and
/// whether they came from the parent's explicit affinity, so a hardware
/// boot shows whether userspace spreads beyond the boot CPU. Recorded in
/// the klog store for dmesg; not printed to the console at default loglevel.
pub(super) fn trace_fork_affinity(parent: u64, allowed: narf_scheduler::CpuSet, inherited: bool) {
    static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if LOGGED.fetch_add(1, Ordering::Relaxed) < 8 {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::PriorityWriter::<7>,
            "  fork-affinity: parent={parent} allowed={} inherited={inherited} online={}",
            allowed.mask().list(),
            narf_scheduler::online_cpu_set().mask().list(),
        );
    }
}

/// The parent's user FP/SIMD image from its trap frame, where the frame
/// holds one (AArch64), for the fork/clone child to start with.
pub(crate) fn parent_user_fp(ctx: &dyn TrapContext) -> Option<crate::syscall::UserFpBytes> {
    let mut fp: crate::syscall::UserFpBytes = [0; 528];
    ctx.user_fp_state(&mut fp).then_some(fp)
}

pub(crate) fn sys_fork(ctx: &mut dyn TrapContext) {
    do_fork(ctx, false);
}

/// `vfork(2)`. This legacy entry point presently gives the child a private
/// copy-on-write address space, but retains vfork's parent wait and ptrace
/// event ordering: the parent does not return until the child execs or exits.
/// A traced parent therefore observes PTRACE_EVENT_VFORK followed by
/// PTRACE_EVENT_VFORK_DONE. `kernel_clone` classifies vfork as
/// `CLONE_VFORK | CLONE_VM | SIGCHLD` for those ptrace events.
pub(crate) fn sys_vfork(ctx: &mut dyn TrapContext) {
    do_fork(ctx, true);
}

fn do_fork(ctx: &mut dyn TrapContext, vfork: bool) {
    let fork_signals = ForkSignals::begin(process_state_key(current_task_id()));
    if signals_go_before_fork(ctx) {
        return;
    }
    // `dup_task_struct`: the memory cgroup of the caller pays for the kernel stack.
    let Some(kernel_stack) = narf_scheduler::stackful::UserStack::new() else {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    };
    // Per-uid RLIMIT_NPROC. kernel.threads-max below bounds the whole
    // MACHINE; this bounds ONE user, so a single unprivileged account cannot
    // consume every task that bound allows.
    //
    // Ahead of the address-space work on purpose: `copy_process` runs
    // `copy_creds` — and this check — long before `copy_mm`, so a process
    // over its limit gets -EAGAIN rather than the -ENOMEM an AS failure
    // would report. The two errnos mean very different things to a caller
    // deciding whether to retry.
    if nproc_fork_would_exceed(current_task_id()) {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }
    // `copy_process`: `if (data_race(nr_threads >= max_threads)) return
    // -EAGAIN;` — kernel.threads-max, binding every uid (root included),
    // right after the RLIMIT_NPROC check and, like it, before any
    // address-space work.
    if !narf_scheduler::user_nproc_available() {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }
    // `cgroup_can_fork` → `pids_can_fork`: the child would take a level of
    // the parent's cgroup past pids.max. The child joins that cgroup below. It
    // is counted from here on, and no more if this call fails.
    #[cfg(feature = "cgroup")]
    let mut cgroup_fork = {
        let task = current_task_id();
        let tgid = task_to_pid_raw(task).unwrap_or(task);
        let tid = task_to_linux_tid_raw(task).unwrap_or(tgid);
        let Some(fork) = narf_filesystem::cgroupfs::can_fork(tgid, tid) else {
            ctx.set_return(errno_ret(EAGAIN));
            return;
        };
        fork
    };
    // `sched_fork`: `if (dl_prio(p->prio)) return -EAGAIN;` — a
    // SCHED_DEADLINE reservation cannot be duplicated into a child.
    if sched_fork_denied(current_task_id()) {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }

    let parent_as = match current_address_space() {
        Some(a) => a,
        None => {
            // No live address space (internal) → ENOMEM.
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };

    // `dup_mm`: the memory cgroup has no room for the copy → ENOMEM.
    if !narf_memory::kmem::charge_first(parent_as.fork_bytes()) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }

    // SAFETY: clone_for_fork's contract — paging is live; the
    // frame allocator was initialised at boot.
    // SAFETY: Valid memory or trusted environment
    let child_as = match unsafe { parent_as.clone_for_fork() } {
        Ok(a) => a,
        Err(_) => {
            // COW dup allocation failed → ENOMEM.
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };
    // Its page tables may have taken the cgroup past its `memory.max`.
    if !narf_memory::kmem::make_up_for_tables() {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // dup_mmap leaves VM_DONTCOPY VMAs out of the child (a dup failure there
    // is ENOMEM too); the child is not yet runnable.
    if crate::mapped_file::finish_fork_address_space(&child_as).is_err() {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // LAZY child materialize (Linux-style demand fork): do NOT eagerly install a
    // leaf PTE for every inherited base page. Each base page the child actually
    // touches demand-faults through `claim_demand_page`'s already-backed path,
    // which installs a READ-ONLY COW leaf from the resident `region.phys[i]`
    // (`user_page_writable` returns false while the frame is COW-shared) — the
    // same PTE eager materialize would have written, but only for pages the child
    // uses. A fork→exit child (the common case) installs a handful of pages
    // instead of the whole address space, eliminating the ~8.7ms materialize
    // pass measured in the fork profile.
    //
    // Correctness:
    // - Huge regions have no demand-fault path, but `clone_for_fork` already maps
    //   them eagerly (`map_huge_region`), so they are unaffected.
    // - An un-faulted child still holds a COW reference (`inc_ref` in
    //   `clone_for_fork`), so its `region.phys[i]` frame cannot be freed by
    //   compaction/migration (free happens only at refcount 0); it stays valid to
    //   fault in later even if the parent's copy is relocated.
    // - A page of shared memory comes from its file, which the child's owner rows
    //   and attachments name since `clone_for_fork`.
    // `clone_for_fork` has already write-protected the present parent leaves
    // whose backing became newly shared. Repeated forks therefore do not
    // re-walk pages that were already COW read-only.
    let child_as = alloc::sync::Arc::new(child_as);
    narf_memory::AddressSpace::join_fork_family(&parent_as, &child_as);
    narf_memory::ksm::fork(&parent_as, &child_as);
    narf_memory::as_origin::note_arc(&child_as);
    // `timens_on_fork`: the child goes into the time namespace its parent has
    // for its children, and its copy of the memory gets that one's clock page.
    // A vfork child would share the memory, so it stays where its parent is.
    #[cfg(feature = "container")]
    let child_time_ns = {
        const CLONE_VM: u64 = 0x0000_0100;
        let flags = if vfork { CLONE_VM } else { 0 };
        let parent = current_task_id();
        match crate::time_ns::prepare_child(parent, flags, None, 0, &child_as) {
            Ok(slots) => slots,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    };

    // Snapshot the parent's trap frame BEFORE we set the parent's
    // own return value below. The snapshot captures the syscall-
    // return register (rax on x86_64, x0+x1 on aarch64) holding
    // whatever the user code passed at trap entry; we mutate the
    // child's copy to 0 so the child reads "0" from its resumed
    // syscall — POSIX semantics.
    //
    // On x86_64 the `int 0x80` trap path's save_user_state writes
    // a fully-populated UserState; the child's first poll calls
    // `enter_user_mode_resume` and lands at the parent's
    // post-syscall RIP. On aarch64 save_user_state populates the
    // analogous UserState (PC = ELR_EL1, SP = SP_EL0, x[0..=30] +
    // SPSR); `UserTaskFuture::resume_with` restores it through the
    // aarch64 EL0 polling path. Test contexts whose synthetic
    // TrapContext can't save user state (the trait default returns
    // false) fall back to `UserTaskFuture::new` against the parent's
    // load-time (entry, stack_top).
    let child_state: Option<crate::user_task::UserState> = {
        use core::mem::MaybeUninit;
        let mut s = MaybeUninit::<crate::user_task::UserState>::zeroed();
        // SAFETY: the destination is `size_of::<UserState>()` bytes
        // of zeroed stack — the trait's contract.
        // SAFETY: Valid memory or trusted environment
        let ok = unsafe { ctx.save_user_state(s.as_mut_ptr() as *mut u8) };
        if ok {
            // SAFETY: save_user_state returned true → it wrote a
            // valid UserState into `s`.
            // SAFETY: Valid memory or trusted environment
            let mut snap = unsafe { s.assume_init() };
            // Rewrite the syscall-return register(s) for the
            // child. Per-arch since UserState's field names
            // differ.
            #[cfg(target_arch = "x86_64")]
            {
                snap.rax = 0;
            }
            #[cfg(target_arch = "aarch64")]
            {
                // aarch64 set_return writes value→x0, status→x1.
                // Child sees SyscallReturn::ok(0) ⇒ x0=0, x1=0.
                snap.x[0] = 0;
                snap.x[1] = 0;
            }
            Some(snap)
        } else {
            None
        }
    };

    let parent_pid = current_task_id();
    #[cfg(feature = "container")]
    let pid_plan = match crate::pid_ns::prepare_clone(parent_pid, &[], false, None) {
        Ok(plan) => plan,
        Err(errno) => {
            ctx.set_return(errno_ret(errno as i64));
            return;
        }
    };
    #[cfg(feature = "container")]
    let child_pid = crate::ProcessId(pid_plan.outer());
    #[cfg(feature = "container")]
    let child_ns_pid = pid_plan.parent_visible();

    #[cfg(not(feature = "container"))]
    let child_pid = {
        let pid = crate::alloc_pid();
        if pid.raw() == 0 {
            ctx.set_return(errno_ret(EAGAIN));
            return;
        }
        pid
    };
    // Parent-of bookkeeping MUST be published BEFORE the child is spawned:
    // `spawn_user_process*` makes the child immediately runnable, and under SMP
    // it can begin executing on ANOTHER CPU before this handler finishes. A
    // child that runs `ptrace(PTRACE_TRACEME)` in that window reads this same
    // PARENT_OF map (`parent_of_get` in the TRACEME handler) — if the row is not
    // yet present it returns EINVAL and registers no tracer, so the child's
    // `raise(SIGSTOP)` degrades to a plain job-control stop that a PLAIN (non-
    // WUNTRACED) waitpid never reaps → the tracer's wait hangs (the SMP
    // strace_smoke flake). Publishing it here, before the spawn, closes the
    // race (was previously set only after all the inheritance work below, well
    // past the point the spawned child could already be running). Keyed by the
    // child's ProcessId so `on_child_exit(child_pid)` can resolve the parent —
    // `notify_task_exited` passes `this.process.pid.raw()` (ProcessId), so the
    // key here must be ProcessId, not TaskId.
    parent_of_set(child_pid.raw(), parent_pid);
    let proc = crate::UserProcess {
        pid: child_pid,
        address_space: child_as.clone(),
        // Zero sentinel for the same reason as `entry` / `stack_top`
        // below: the child resumes from the saved trap state.
        program_bias: 0,
        // entry / stack_top are NOT consulted when we resume the
        // child via UserTaskFuture::resume_with — the saved state
        // carries the real (rip, rsp). They're left at zero
        // sentinels so a subsequent `Initial`-path poll (e.g. on
        // an arch without save_user_state) is obviously broken.
        entry: crate::EntryPoint(narf_memory::VirtAddr::new(0)),
        stack_top: narf_memory::VirtAddr::new(0),
        fs_base: {
            #[cfg(target_arch = "x86_64")]
            {
                // Linux's `current_save_fsgs()` uses RDFSBASE when the CPU
                // enabled CR4.FSGSBASE and falls back to RDMSR otherwise.
                // Reuse NARF's identically-gated helper: besides avoiding a
                // serialising MSR read on every fork, it snapshots direct
                // userspace WRFSBASE updates from the live register.
                // SAFETY: the syscall handler executes at CPL0 on the current
                // CPU; the helper owns the per-CPU feature gate and fences.
                let value = unsafe { narf_arch::x86_64::user_mode::user_fs_base() };
                if value == 0 {
                    None
                } else {
                    Some(value)
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let value: u64;
                // Linux arm64 copy_thread reads the live TPIDR_EL0 because it
                // may differ from any saved creation-time value. Zero remains
                // an explicit inherited TLS value.
                // SAFETY: TPIDR_EL0 is readable at EL1 without side effects.
                unsafe {
                    core::arch::asm!(
                        "mrs {value}, tpidr_el0",
                        value = out(reg) value,
                        options(nomem, nostack, preserves_flags),
                    );
                }
                Some(value)
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            None
        },
        // Linux `copy_thread` copies the parent's GS base into the child (fork
        // and threads alike); CLONE_SETTLS only replaces FS.
        #[cfg(target_arch = "x86_64")]
        // SAFETY: CPL0 syscall context, kernel GS live.
        gs_base: unsafe { narf_arch::x86_64::user_mode::user_gs_base() },
        #[cfg(not(target_arch = "x86_64"))]
        gs_base: 0,
        entry_arg: None,
        loaded_mappings: alloc::vec::Vec::new(),
        // Linux `copy_thread`: the child returns to user mode in the
        // parent's mode — its saved CS, so a compatibility-mode parent's
        // child resumes with `__USER32_CS` — and with the parent's TLS
        // descriptors and data selectors.
        ia32: ctx.in_compat_mode(),
        segs: child_user_segments(),
    };

    // Register the child under its TaskId but defer scheduler publication
    // until all fork inheritance below is complete.  The child may otherwise
    // run on another CPU before `fd::fork` installs its table.
    let mut child_spec = narf_scheduler::TaskSpec::user_task();
    let inherited = narf_scheduler::inheritable_task_affinity(narf_scheduler::TaskId(parent_pid));
    if let Some(allowed) = inherited {
        child_spec.affinity.allowed = allowed;
    }
    trace_fork_affinity(parent_pid, child_spec.affinity.allowed, inherited.is_some());
    // The CPUs of the parent's cpuset, which the child will be in as well.
    let place = narf_scheduler::task_affinity(narf_scheduler::TaskId(parent_pid))
        .unwrap_or(child_spec.affinity.allowed);
    if let Some(cpu) = fork_cpu(place, vfork, false) {
        child_spec.affinity.preferred = Some(cpu);
    }
    let mut pending_child = match child_state {
        Some(state) => crate::user_task::prepare_user_process_resume(
            proc,
            state,
            parent_user_fp(ctx),
            child_spec,
        ),
        // Fallback if save_user_state didn't fire (test contexts
        // with synthetic TrapContexts whose stub returns false).
        None => crate::user_task::prepare_user_process_initial(proc, child_spec),
    };
    pending_child.set_kernel_stack(kernel_stack);
    let child_tid = pending_child.task_id();
    // Inherit policy before publishing the PID/TID. A remote setter must
    // not have an accepted update overwritten by late fork inheritance.
    sched_fork(parent_pid, child_tid.raw());
    // Initialize inherited limits before any PID lookup can expose the child
    // to a remote prlimit update. The child is not runnable yet.
    rlimit_fork(parent_pid, child_tid.raw());
    #[cfg(feature = "container")]
    pid_plan.install(child_tid.raw());
    // Record the explicit ProcessId ↔ TaskId binding.  Must happen
    // before any code that crosses the ID-space boundary.
    fork_signals.child_is(child_tid.raw());
    register_pid_task_mapping(child_pid.raw(), child_tid.raw());
    crate::keyring::settle(parent_pid);
    cred_fork(parent_pid, child_tid.raw());
    crate::keyring::fork(child_tid.raw(), false);
    // comm, exe, image mappings, argv, environ and auxv: the same identity
    // the clone path inherits. A fork(2) child (musl issues SYS_fork) used to
    // read an empty /proc/self/{comm,exe,cmdline,environ,auxv}.
    crate::handlers::proc_identity_fork(parent_pid, child_tid.raw());
    // fork(2) copies (never shares) a pre-existing io_context.
    ioprio_fork(parent_pid, child_tid.raw(), false);
    // POSIX inheritance — fd / cwd / brk / sigaction handlers are
    // copied; pending signals reset (handled by sigaction_fork
    // not touching the pending bitmap).
    crate::fd::fork(parent_pid, child_tid.raw());
    // fork(2) is clone without CLONE_FS: a private copy of root + cwd.
    fs_fork(parent_pid, child_tid.raw(), false);
    personality_fork(parent_pid, child_tid.raw());
    prctl_fork(parent_pid, child_tid.raw());
    crate::seccomp::fork(parent_pid, child_tid.raw());
    // `copy_process` duplicates the task mempolicy for every child, and
    // carries the interleave cursor and the NUMA-balancing pacing with it.
    // One fused call: a single mempolicy gate check, then one pass over the
    // three NUMA tables instead of three separate gate checks + table ops.
    crate::handlers::numa_fork(parent_pid, child_tid.raw());
    // brk is inherited by `clone_for_fork` (it's address-space state), not copied
    // per-task. Signal state follows in one fused step: handler-table
    // deep-copy + mask seed (see `signal_fork`).
    signal_fork(parent_pid, child_tid.raw());
    // POSIX: inherit the parent's process group, session, and controlling
    // terminal. pgid inheritance keeps a forked foreground job in the
    // terminal's foreground pgrp (no spurious SIGTTIN on its first read).
    // One fused call: one pass over the three job-control tables, with the
    // session and ctty rows read and written under a single lock each
    // instead of two acquisitions apiece.
    fork_join_signals(fork_signals, parent_pid, child_tid.raw());
    // Mount namespaces are implemented by the Linux-compat layer itself, not
    // by the optional container feature. A child always shares its parent's
    // current mount namespace until it explicitly unshares a new one.
    crate::handlers::mount_ns_inherit(parent_pid, child_tid.raw());
    // `clone_for_fork` gave the child the parent's System V attachments
    // (`fork_address_space_shm`). A vfork child's memory is a copy here too.
    shm_fork_process(&parent_as, &child_as, child_pid.raw());

    #[cfg(feature = "container")]
    {
        let parent_task = current_task_id();
        // UTS / NET / IPC namespaces share the parent's Arc.
        crate::namespaces::inherit_into_child(parent_task, child_tid.raw());
        if let Some(slots) = child_time_ns {
            crate::time_ns::install(child_tid.raw(), slots);
        }
    }
    // A forked child joins its parent's cgroup. cgroup membership is keyed by
    // ProcessId (per-process in v2), so the parent must be looked up by its
    // ProcessId — passing the raw TaskId missed every parent's cgroup and
    // dumped forked children into the ROOT cgroup, so systemd never saw a
    // service's subprocesses in its unit cgroup (project_pidns_flow_model).
    //
    // Linux copies the forking THREAD's css_set, so a fork from a thread
    // placed in a threaded cgroup starts the child there.
    #[cfg(feature = "cgroup")]
    {
        let parent_tgid = task_to_pid_raw(parent_pid).unwrap_or(parent_pid);
        cgroup_fork.join_process(
            task_to_linux_tid_raw(parent_pid).unwrap_or(parent_tgid),
            parent_tgid,
            child_pid.raw(),
        );
    }
    // Inherit the parent's cgroup namespace, kept by ProcessId as well.
    #[cfg(all(feature = "cgroup", feature = "container"))]
    narf_filesystem::cgroupfs::fork_inherit_ns(
        task_to_pid_raw(parent_pid).unwrap_or(parent_pid),
        child_pid.raw(),
    );
    crate::perf_event::on_fork(
        task_to_pid_raw(parent_pid).unwrap_or(parent_pid),
        child_pid.raw(),
        parent_pid,
        child_tid.raw(),
    );
    // Parent-of bookkeeping was published above, BEFORE the spawn, to close
    // the SMP TRACEME race (see the comment at the `parent_of_set` call site).
    // Return the child's pid in the PARENT's namespace (POSIX fork(2) contract).
    // The parent's waitpid() passes this same value back as `want_pid`, which
    // sys_wait4 translates back to the outer ProcessId before matching
    // PENDING_EXITS. `fork_return_to_parent` yields the outer pid for a root-ns
    // parent (including one that just did `unshare(CLONE_NEWPID)`) and the
    // child's in-namespace pid for an ordinary container fork.
    // A traced parent with PTRACE_O_TRACEFORK/TRACEVFORK: the child is
    // auto-attached and born in its SIGSTOP stop, so this must precede the
    // spawn. fork(2) is clone(SIGCHLD); vfork(2) adds CLONE_VM | CLONE_VFORK.
    const CLONE_VM: u64 = 0x100;
    const CLONE_VFORK: u64 = 0x4000;
    let clone_flags = if vfork { CLONE_VM | CLONE_VFORK } else { 0 };
    let ptrace_trace = crate::ptrace::attach_new_child(
        parent_pid,
        child_tid.raw(),
        clone_flags,
        17, /* SIGCHLD */
    );
    crate::task_events::forked(parent_pid, child_tid.raw(), clone_flags);
    // Publish the wait before making the child runnable. It closes the
    // child-exec/exit-before-parent-parks race exactly as the clone3 vfork
    // path does. The release side receives the outer ProcessId from both the
    // exec and exit paths, so use `child_pid`, not the namespace-translated
    // return value.
    if vfork {
        crate::handlers::vfork_wait_register(child_pid.raw(), parent_pid);
    }
    #[cfg(feature = "container")]
    if pid_plan.is_closed() {
        raise_group_signal(child_tid.raw(), 9, GroupSigInfo::Kernel);
    }
    // A child forked into a frozen cgroup starts frozen, and one of a cgroup
    // that was killed meanwhile is killed.
    #[cfg(feature = "cgroup")]
    cgroup_post_fork(
        child_tid.raw(),
        child_pid.raw(),
        Some(cgroup_fork),
    );
    // `copy_process` calls `sched_core_fork` under tasklist_lock, once the child
    // can be found in all its groups.
    narf_scheduler::core_sched_fork(narf_scheduler::TaskId(parent_pid), child_tid);
    end_fork_of_killed(parent_pid, child_tid.raw(), false);
    // All child-visible state is now installed, so it is safe for the child
    // to execute on another CPU.
    pending_child.spawn();
    #[cfg(feature = "container")]
    let ret = crate::pid_ns::fork_return_to_parent(parent_pid, child_pid.raw(), child_ns_pid);
    #[cfg(not(feature = "container"))]
    let ret = child_pid.raw();
    ctx.set_return(SyscallReturn::ok(ret));
    const FORK: u32 = Syscall::Fork.raw();
    const VFORK: u32 = Syscall::Vfork.raw();
    let nr = u64::from(if vfork { VFORK } else { FORK });
    crate::ptrace::report_clone_event(ctx, ptrace_trace, child_tid.raw(), ret, nr);
    if vfork {
        crate::handlers::vfork_parent_wait(ctx, child_pid.raw(), parent_pid);
        // The child has committed exec or begun exit, which is the point at
        // which Linux wakes the vfork parent and reports VFORK_DONE.
        crate::ptrace::report_vfork_done(ctx, child_tid.raw(), ret, nr);
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_fork_cpu_rotation_is_parent_local_and_sparse_safe() -> TestResult {
        let candidates =
            narf_lib::cpumask::CpuMask::from_u64((1u64 << 1) | (1u64 << 3) | (1u64 << 7));
        let observed = [0, 1, 2, 3].map(|sequence| {
            parent_rotated_cpu(candidates, narf_scheduler::CpuId(3), sequence)
                .map(|cpu| cpu.0)
                .unwrap_or(u32::MAX)
        });
        if observed != [7, 1, 3, 7] {
            return TestResult::Fail("per-parent fork rotation lost locality or sparse coverage");
        }
        let empty = narf_lib::cpumask::CpuMask::EMPTY;
        if parent_rotated_cpu(empty, narf_scheduler::CpuId(3), 0).is_some() {
            return TestResult::Fail("empty fork CPU candidate set selected a CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/process",
        smoke_fork_cpu_rotation_is_parent_local_and_sparse_safe
    );
}
