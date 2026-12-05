// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// The priority-inheritance ops (`kernel/futex/pi.c`). The requeue-PI pair
/// is still unimplemented and only named for the two checks that run
/// BEFORE the dispatch switch — which ops carry a `struct timespec *`
/// (`futex_cmd_has_timeout`) and which may carry `FUTEX_CLOCK_REALTIME`.
/// Getting those sets wrong changes the errno an unimplemented op
/// reports, which is what a libc feature probe reads.
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const FUTEX_WAIT_REQUEUE_PI: u64 = 11;
const FUTEX_LOCK_PI2: u64 = 13;

/// The PI futex word (`include/uapi/linux/futex.h`): the owner's TID in the
/// low 30 bits, plus "a task is blocked in the kernel on this lock" and
/// "the previous owner died holding it".
const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// `kernel/futex/syscalls.c::SYSCALL_DEFINE6(futex)` → `do_futex()`.
///
/// The errno a futex op returns is not advisory — glibc's and musl's
/// mutex/condvar fast paths branch on it. `EAGAIN` means "the word moved
/// under me, re-read it and retry", `ETIMEDOUT` means "the deadline won",
/// `EINVAL` means "this call is malformed, stop", and `ENOSYS` means
/// "fall back to the older op". Reporting the bare `-1` sentinel makes
/// every one of them arrive as `EPERM`, which no locking fast path knows
/// how to interpret — it does not slow locking down, it breaks it.
///
/// Order of the pre-dispatch checks, exactly as Linux stages them:
///   1. `SYSCALL_DEFINE6(futex)` decodes `utime` for the ops that take a
///      timeout, so `-EFAULT`/`-EINVAL` from a bad timespec beats
///      everything `do_futex` would say about the op itself.
///   2. `do_futex`: `if (flags & FLAGS_CLOCKRT) { if (cmd != ...) return
///      -ENOSYS; }` — `FUTEX_CLOCK_REALTIME` is only defined for the ops
///      that take an ABSOLUTE deadline.
///   3. the dispatch switch; anything unrecognised falls out the bottom
///      as `return -ENOSYS`.
pub(crate) fn sys_futex(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let uaddr = args.arg0;
    // Linux declares the op as `int`, so only the low 32 bits ever reach
    // `do_futex`. Masking the full 64-bit register instead would turn a
    // caller that left junk in the upper half (a sign-extended `int` in a
    // hand-written stub is the usual source) into an unrecognised op.
    let raw_op = args.arg1 as u32 as u64;
    let private = (raw_op & FUTEX_PRIVATE) != 0;
    let cmd = raw_op & FUTEX_OP_MASK;
    let val = args.arg2 as u32;
    // No per-op park-state clear here: every futex op used to pay a
    // `current_user_task()` lookup plus two atomic stores clearing
    // `futex_uaddr`/`futex_namespace`, but only the paths that actually
    // park can leave park state behind, and each of those clears it
    // itself — `futex_block` at its loop top, the park-loop exit paths,
    // and `futex_lock_pi` at its entry (a woken PI locker re-executes and
    // can take the lock while its park state is still set). A non-parking
    // op (notably `FUTEX_WAKE`) therefore skips the lookup and stores
    // entirely. `futex2` wait/wake never had this clear and are unchanged.
    // Step 1: the timespec is decoded in the syscall wrapper, before
    // `do_futex` sees the op. `futex_init_timeout` treats FUTEX_WAIT's
    // timespec as a RELATIVE duration and every other timeout-carrying
    // op's as an ABSOLUTE deadline; `timespec64_valid` rejects a negative
    // `tv_sec` or an out-of-range `tv_nsec` with -EINVAL, and a faulting
    // `utime` is -EFAULT.
    let realtime = (raw_op & FUTEX_CLOCK_REALTIME) != 0;
    let has_timeout = matches!(
        cmd,
        FUTEX_WAIT | FUTEX_WAIT_BITSET | FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_WAIT_REQUEUE_PI
    );
    // The restart of a timed FUTEX_WAIT / FUTEX_WAIT_BITSET a signal
    // interrupted without running a handler: Linux re-enters through
    // `restart_syscall` → `futex_wait_restart`, which reuses the ABSOLUTE
    // expiry stored in the restart_block and never re-reads `utime`. The
    // re-executed syscall consumes that stored deadline the same way, so a
    // stop/continue does not stretch a relative timeout.
    let restart_deadline = if matches!(cmd, FUTEX_WAIT | FUTEX_WAIT_BITSET) {
        crate::user_task::current_user_task().and_then(|u| {
            // SAFETY: uctx is live for this trap; atomic fields.
            unsafe {
                if (*u).futex_restart_uaddr.load(Ordering::Acquire) == uaddr {
                    (*u).futex_restart_uaddr.store(0, Ordering::Release);
                    Some((*u).futex_restart_deadline_ns.load(Ordering::Acquire))
                } else {
                    None
                }
            }
        })
    } else {
        None
    };
    let deadline = if restart_deadline.is_some() {
        restart_deadline
    } else if has_timeout && args.arg3 != 0 {
        // FUTEX_LOCK_PI's deadline is always CLOCK_REALTIME (`do_futex`
        // sets FLAGS_CLOCKRT for it); FUTEX_LOCK_PI2 follows the flag.
        match futex_timeout_deadline(
            args.arg3,
            cmd != FUTEX_WAIT,
            realtime || cmd == FUTEX_LOCK_PI,
            ctx.ia32_abi().time32,
        ) {
            Ok(d) => d,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok((-errno) as u64));
                return;
            }
        }
    } else {
        None
    };
    // Step 2: `FUTEX_CLOCK_REALTIME` on an op that has no absolute
    // deadline to reinterpret is -ENOSYS, NOT a silently ignored bit.
    // glibc probes exactly this: `futex_abstimed_wait` issues
    // FUTEX_WAIT_BITSET|FUTEX_CLOCK_REALTIME and treats ENOSYS as "this
    // kernel is too old, convert to a relative FUTEX_WAIT instead". A
    // kernel that accepts the bit everywhere hides the probe; one that
    // answers EPERM makes the probe look like a permission failure.
    if realtime
        && !matches!(
            cmd,
            FUTEX_WAIT_BITSET | FUTEX_LOCK_PI2 | FUTEX_WAIT_REQUEUE_PI
        )
    {
        ctx.set_return(SyscallReturn::ok((-ENOSYS) as u64));
        return;
    }
    // `futex_wake()` and `__futex_wait()` both open with
    // `if (!bitset) return -EINVAL;` — BEFORE `get_futex_key`, so an empty
    // bitset outranks a misaligned address and a stale value alike. Only
    // the _BITSET ops read `val3`: `do_futex` overwrites it with
    // FUTEX_BITSET_MATCH_ANY for plain FUTEX_WAIT/FUTEX_WAKE, which is why
    // those must not be checked (their arg5 is whatever the caller left in
    // r9 for a 4-argument syscall stub).
    if matches!(cmd, FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET) && args.arg5 as u32 == 0 {
        ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
        return;
    }
    // futex_requeue validates both signed counts before resolving either key.
    if matches!(cmd, FUTEX_REQUEUE | FUTEX_CMP_REQUEUE)
        && ((val as i32) < 0 || (args.arg3 as i32) < 0)
    {
        ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
        return;
    }
    // `get_futex_key()`: "The futex address must be naturally aligned" —
    // `if (unlikely((address % size) != 0)) return -EINVAL;`, and only
    // then `if (!access_ok(...)) return -EFAULT;`. So a misaligned word is
    // EINVAL, never EFAULT: a caller that mis-lays out its lock struct
    // must be able to tell "your pointer is skewed" (a bug it has to fix)
    // apart from "that page went away" (which a retry can resolve).
    //
    // Resolved ONCE, here, for every op — not per-arm. Each arm used to
    // validate the address itself, and that is how three separate "a null
    // address is fine" shortcuts grew in three different places. An arm now
    // receives a key it cannot have constructed from a bad address.
    // It follows the `!bitset` gate above because Linux checks that first.
    let key = match get_futex_key(private, uaddr) {
        Ok(k) => k,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok((-errno) as u64));
            return;
        }
    };
    // `do_futex`: FUTEX_WAIT/FUTEX_WAKE are the _BITSET ops with
    // `val3 = FUTEX_BITSET_MATCH_ANY`. The bitset is stored on the waiter
    // and `futex_wake` takes only waiters whose bitset intersects the wake's
    // (`kernel/futex/waitwake.c`). The timeouts stay distinct: WAIT_BITSET
    // takes an absolute deadline while WAIT takes a relative duration, as
    // decoded above.
    let (op, bitset) = if cmd == FUTEX_WAIT_BITSET {
        (FUTEX_WAIT, args.arg5 as u32)
    } else if cmd == FUTEX_WAKE_BITSET {
        (FUTEX_WAKE, args.arg5 as u32)
    } else {
        (cmd, FUTEX_BITSET_MATCH_ANY)
    };
    match op {
        FUTEX_WAKE_OP => {
            // `futex_wake_op` keys `uaddr2` itself (as Linux does) before
            // it touches either word, so a skewed or unmapped second
            // address is -EINVAL/-EFAULT before any of the RMW work.
            let r = futex_wake_op(
                private,
                key,
                val,
                args.arg3 as u32,
                args.arg4,
                args.arg5 as u32,
            );
            ctx.set_return(SyscallReturn::ok(r as u64));
        }
        FUTEX_WAIT => {
            // `futex_wait()` → `__futex_wait()`: a REAL blocking wait. The
            // setup reads `*uaddr` — a stale expected value is -EAGAIN
            // (`futex_wait_setup`: `if (uval != val) return -EWOULDBLOCK;`),
            // an unreadable word -EFAULT — and otherwise queues the caller on
            // the word and parks it until a FUTEX_WAKE dequeues it (0), the
            // deadline passes (-ETIMEDOUT, from the wait itself), or a signal
            // arrives. Never a bounded park that "times out" into 0.
            //
            // The address was validated once, above, by `get_futex_key` for
            // every op — a null word is -EFAULT, never a "POSIX-permitted
            // spurious wake" (which turned a caller's bad pointer into a
            // condvar loop that spins forever instead of reporting EFAULT).
            //
            // A signal: `futex_wait()` turns `__futex_wait`'s -ERESTARTSYS
            // into -ERESTART_RESTARTBLOCK when the wait has a timeout,
            // storing the absolute expiry for `futex_wait_restart`. So an
            // untimed wait restarts under SA_RESTART and is -EINTR to any
            // other handler, while a timed one is -EINTR to EVERY handler and
            // restarts — with the remaining time — only when none runs.
            if futex_wait_one(ctx, uaddr, key, val, deadline, bitset) {
                match deadline {
                    None => restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS),
                    Some(d) => {
                        if let Some(u) = crate::user_task::current_user_task() {
                            // SAFETY: uctx is live for this trap; atomics.
                            unsafe {
                                (*u).futex_restart_deadline_ns.store(d, Ordering::Release);
                                (*u).futex_restart_uaddr.store(uaddr, Ordering::Release);
                            }
                        }
                        restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_RESTARTBLOCK);
                    }
                }
            }
        }
        FUTEX_WAKE => {
            // Bump the per-uaddr generation FIRST (the poll routine's
            // lost-wakeup guard reads it), THEN fire up to `val` parked
            // waiters' wakers. Returns the number actually woken (Linux
            // contract). A waiter not yet registered when we fire is caught
            // by the gen guard on its next poll.
            futex_bump_counter_key(key);
            // Classic futex has no FLAGS_STRICT zero-count shortcut. Linux
            // tests ++ret >= (int)nr_wake after removing a matching waiter,
            // so zero and negative signed counts both wake at most one.
            let want = classic_futex_wake_count(val);
            let woken = futex_wake_waiters_key_bitset(key, want, bitset);
            ctx.set_return(SyscallReturn::ok(woken as u64));
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            // futex(uaddr, REQUEUE, nr_wake, nr_requeue, uaddr2[, val3]):
            // wake up to `val` waiters on uaddr, move up to `arg3` more
            // onto uaddr2. CMP_REQUEUE first requires `*uaddr == val3`
            // (-EAGAIN otherwise; Linux futex(2)). Both return woken + moved.
            let uaddr2 = args.arg4;
            // `uaddr` came through the funnel above; the SECOND word needs
            // the same treatment, and gets it from the same function rather
            // than a hand-written pair of checks.
            let key2 = match get_futex_key(private, uaddr2) {
                Ok(k) => k,
                Err(errno) => {
                    ctx.set_return(SyscallReturn::ok((-errno) as u64));
                    return;
                }
            };
            if op == FUTEX_CMP_REQUEUE {
                match futex_read_user_word(uaddr) {
                    Some(cur) if cur == args.arg5 as u32 => {}
                    Some(_) => {
                        ctx.set_return(SyscallReturn::ok((-EAGAIN) as u64));
                        return;
                    }
                    None => {
                        ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                        return;
                    }
                }
            }
            // Sample the destination word for the movers' park-loop word
            // re-validation: a requeued waiter now waits for *uaddr2 to
            // change (the mutex handoff), so its expected value must be
            // the destination word as of the requeue. The requeuing
            // caller shares the movers' address space (futexes requeue
            // within one process), so reading it here resolves correctly.
            // An unreadable destination keeps expected at the sampled 0 —
            // the movers' next backstop re-check then proceeds to
            // userspace and re-evaluates there (spurious, never lost).
            let new_val = futex_read_user_word(uaddr2).unwrap_or(0);
            let (woken, moved) =
                futex_requeue_waiters_keyed(key, key2, uaddr2, val, args.arg3 as u32, new_val);
            ctx.set_return(SyscallReturn::ok((woken + moved) as u64));
        }
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_TRYLOCK_PI => {
            futex_lock_pi(ctx, uaddr, key, deadline, op == FUTEX_TRYLOCK_PI)
        }
        FUTEX_UNLOCK_PI => futex_unlock_pi(ctx, uaddr, key),
        // `do_futex` falls off the end of its switch with `return -ENOSYS`
        // — that includes the requeue-PI ops NARF does not implement. ENOSYS is
        // the word libc probes look for when they decide to fall back to
        // an older op; the bare -1 sentinel reached them as EPERM, which
        // reads as "you are not allowed to lock", not "try another way".
        _ => ctx.set_return(SyscallReturn::ok((-ENOSYS) as u64)),
    }
}

/// `kernel/futex/pi.c::futex_lock_pi` (and FUTEX_LOCK_PI2, and with
/// `trylock` FUTEX_TRYLOCK_PI): take the PI lock at `uaddr`, whose word holds
/// its owner's TID.
///
/// glibc builds every `PTHREAD_PRIO_INHERIT` mutex on these ops, and it
/// treats any error it does not expect from LOCK_PI as "acquired" — so this
/// must return 0 only when the caller really owns the lock, and must never
/// return EINTR (Linux restarts it after a signal). Both fall out of the
/// RIP-rewind park: a blocked locker parks on the futex key with the
/// syscall rewound, and re-executes this function from the top when it is
/// woken — by `futex_unlock_pi`, by a timeout, or by a signal, whose
/// handler runs first.
///
/// Order, as `futex_lock_pi_atomic` + `futex_lock_pi`: EFAULT; EDEADLK when
/// the caller already owns it — unless the caller holds an ordered-handoff
/// grant for this word, in which case the unlock path transferred the lock
/// to it directly and 0 is the acquire; a free word is taken atomically
/// (keeping OWNER_DIED, and FUTEX_WAITERS while others are parked); ESRCH
/// when the owner does not exist; EWOULDBLOCK for trylock; otherwise
/// FUTEX_WAITERS is set and the caller parks until the deadline
/// (ETIMEDOUT — except a designated waiter re-parks while its handoff is
/// still in flight instead of timing out).
///
/// LINUX-GAP: no priority inheritance proper — a blocked waiter does not
/// boost the owner's scheduling priority (`rt_mutex_adjust_prio_chain`).
/// The lock protocol and its errnos are Linux's; only the boost is missing.
fn futex_lock_pi(
    ctx: &mut dyn TrapContext,
    uaddr: u64,
    key: FutexKey,
    deadline: Option<u64>,
    trylock: bool,
) {
    // Start from clean park state: the park path below publishes
    // `futex_uaddr` and parks, and a woken locker re-executes this function
    // and can take the lock (or report EDEADLK/ESRCH) on the next pass while
    // that park state is still set. `sys_futex` no longer clears it for
    // every op, so this entry clear is what keeps a taken PI lock from
    // leaving a stale park target for a later park loop to re-register on.
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: uctx is live for this trap; atomic fields.
        unsafe {
            (*uctx).futex_uaddr.store(0, Ordering::Release);
            (*uctx).futex_namespace.store(0, Ordering::Release);
            (*uctx).futex_park_pi.store(false, Ordering::Release);
        }
    }
    let task = current_task_id();
    let me = (linux_tid_for_task(task) as u32) & FUTEX_TID_MASK;
    // Each pass either decides, or lost a compare-and-swap to another
    // writer of the word; the next pass sees the newer value.
    loop {
        let Some((gen, uval)) = futex_wait_seqlock_read_key(key, || futex_read_user_word(uaddr))
        else {
            ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
            return;
        };
        let owner = uval & FUTEX_TID_MASK;
        if owner == me {
            // Ordered handoff: the unlock path may have transferred this
            // lock to us directly — the word names us AND a grant for this
            // word sits on our task ctx (see `futex_pi_designate_head`).
            // That grant is the only thing that tells the transfer apart
            // from a recursive lock attempt: the word alone cannot, both
            // present our own TID as owner. A grant is consumed exactly
            // once, here; without one this is a genuine recursive lock.
            if futex_pi_take_grant(uaddr) {
                ctx.set_return(SyscallReturn::ok(0));
            } else {
                ctx.set_return(SyscallReturn::ok((-EDEADLK) as u64));
            }
            return;
        }
        if owner == 0 {
            let mut newval = (uval & FUTEX_OWNER_DIED) | me;
            if futex_waiter_count_key(key) > 0 {
                newval |= FUTEX_WAITERS;
            }
            // SAFETY: `uaddr` passed `get_futex_key` (aligned, user range).
            match unsafe { cmpxchg_user_u32(uaddr, uval, newval) } {
                Ok(prev) if prev == uval => {
                    ctx.set_return(SyscallReturn::ok(0));
                    return;
                }
                Ok(_) => continue,
                Err(_) => {
                    ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                    return;
                }
            }
        }
        // `attach_to_pi_owner`: a TID that names no task is -ESRCH.
        if task_of_visible_tid(u64::from(owner)).is_none() {
            ctx.set_return(SyscallReturn::ok((-ESRCH) as u64));
            return;
        }
        if trylock {
            ctx.set_return(SyscallReturn::ok((-EAGAIN) as u64));
            return;
        }
        // Make the owner's unlock come to the kernel.
        let parked_on = uval | FUTEX_WAITERS;
        if uval & FUTEX_WAITERS == 0 {
            // SAFETY: as above.
            match unsafe { cmpxchg_user_u32(uaddr, uval, parked_on) } {
                Ok(prev) if prev == uval => {}
                Ok(_) => continue,
                Err(_) => {
                    ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                    return;
                }
            }
        }
        let deadline = deadline.unwrap_or(u64::MAX);
        if deadline <= narf_scheduler::narf_time::monotonic_ns() {
            // A designated waiter must not time out while the handoff is
            // still in flight: the unlock path sets the grant BEFORE
            // rewriting the word, and this pass may still see the word
            // naming the unlocker. Re-park instead of reporting
            // ETIMEDOUT — the unlock's wake (or, on its error path, the
            // generation bump in `futex_pi_release_designation`) wakes
            // us, and the word names us by then. If the unlock failed
            // it cleared our grant, so the next pass reports ETIMEDOUT
            // normally; the park below is bounded by the already-expired
            // deadline, so this costs one prompt re-execution, not a
            // sleep.
            if !futex_pi_has_grant(uaddr) {
                ctx.set_return(SyscallReturn::ok((-ETIMEDOUT) as u64));
                return;
            }
        }
        let (Some(uctx), Some(hook)) = (
            crate::user_task::current_user_task(),
            crate::user_task::yield_hook(),
        ) else {
            // No task to park (the in-kernel test harness): the lock is
            // held by someone else and cannot be waited for here.
            ctx.set_return(SyscallReturn::ok((-EAGAIN) as u64));
            return;
        };
        #[cfg(target_arch = "x86_64")]
        const SYSCALL_INSN_LEN: u64 = 2;
        #[cfg(target_arch = "aarch64")]
        const SYSCALL_INSN_LEN: u64 = 4;
        // Re-execute LOCK_PI when woken: the decision above is re-made
        // against the word as it is then.
        ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
        // SAFETY: uctx is live for the trap round-trip.
        unsafe {
            let uc = &*uctx;
            uc.futex_park_gen.store(gen, Ordering::Release);
            // The park loop re-validates the word against this, so an
            // unlock that rewrote it unparks even if its wake raced ahead.
            uc.futex_val.store(parked_on, Ordering::Release);
            // A PI locker parks as a PI waiter, so the unlock path may
            // designate it; a plain waiter on the same word is refused
            // -EINVAL instead (Refs #2574).
            futex_park_publish(uc, uaddr, key, FUTEX_BITSET_MATCH_ANY, true);
            uc.sleep_deadline_ns.store(deadline, Ordering::Release);
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                own_stack_block(ctx);
                // `futex_lock_pi` turns an interrupted lock into
                // -ERESTARTNOINTR: a handler runs and the lock attempt
                // resumes, SA_RESTART or not — never -EINTR.
                uc.syscall_restart_kind
                    .store(crate::user_task::SYSCALL_RESTART_NOINTR, Ordering::Release);
                return;
            }
            hook(uctx);
        }
    }
}

/// `kernel/futex/pi.c::futex_unlock_pi`: release the PI lock at `uaddr`.
/// EFAULT, then EPERM unless the caller owns it. A plain `FUTEX_WAIT`
/// waiter at the head is -EINVAL (Linux `__futex_unlock_pi`): the word
/// stays owned, nobody is woken, and no PI waiter behind it is reached.
/// With PI tasks parked on it, ownership transfers DIRECTLY to the head
/// waiter: the word is rewritten
/// with the head waiter's TID (keeping FUTEX_WAITERS while further waiters
/// remain), and the waiter is woken. The woken waiter re-executes
/// FUTEX_LOCK_PI, finds itself the owner with a handoff grant, and
/// acquires — no other locker can take the word in between, because the
/// word never sits free while a waiter is queued: the old
/// cmpxchg-to-FUTEX_WAITERS + wake-1 let the unlocker itself (or any new
/// locker) re-take the word via cmpxchg before the woken waiter was
/// scheduled. Only the head waiter may take a contended lock; the
/// transfer is FIFO-ordered (the queue is the FIFO in `futex_queue.rs`).
/// With no live head waiter the word falls back to the old shape —
/// FUTEX_WAITERS with no owner (or 0 when nobody is parked) — and one
/// waiter is woken; the free-word take is ungated, so that fallback can
/// never strand a waiter. PI priority boost is still unimplemented
/// (the LINUX-GAP in `futex_lock_pi`): this is FIFO-ordered acquisition
/// only.
fn futex_unlock_pi(ctx: &mut dyn TrapContext, uaddr: u64, key: FutexKey) {
    let task = current_task_id();
    let me = (linux_tid_for_task(task) as u32) & FUTEX_TID_MASK;
    let Some(mut uval) = futex_read_user_word(uaddr) else {
        ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
        return;
    };
    if uval & FUTEX_TID_MASK != me {
        ctx.set_return(SyscallReturn::ok((-EPERM) as u64));
        return;
    }
    // Designate BEFORE rewriting the word (see `futex_pi_designate_head`).
    // With no live head waiter this is None and the word below falls back
    // to the old unowned shape. A plain waiter at the head is Linux's
    // -EINVAL (`__futex_unlock_pi`: `top_waiter->pi_state == NULL`): the
    // word stays owned, nobody is woken, and no PI waiter behind it is
    // reached — the futex is inconsistent, and the caller is told so.
    let designated = match futex_pi_designate_head(key, uaddr) {
        FutexPiDesignationOutcome::Designated(designation) => Some(designation),
        FutexPiDesignationOutcome::NoWaiter => None,
        FutexPiDesignationOutcome::PlainHeadWaiter => {
            ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
            return;
        }
    };
    let newval = match &designated {
        Some(designation) => {
            (designation.linux_tid as u32 & FUTEX_TID_MASK)
                | if designation.more_waiters { FUTEX_WAITERS } else { 0 }
        }
        None => {
            if futex_waiter_count_key(key) > 0 {
                FUTEX_WAITERS
            } else {
                0
            }
        }
    };
    // Publish the transfer. Retries keep the SAME designation: only a
    // contender setting FUTEX_WAITERS can move the word under us, and
    // that converges — re-designating mid-retry could leave the first
    // designee behind a stale grant.
    loop {
        // SAFETY: `uaddr` passed `get_futex_key` (aligned, user range).
        match unsafe { cmpxchg_user_u32(uaddr, uval, newval) } {
            Ok(prev) if prev == uval => break,
            Ok(_) => {
                let Some(next) = futex_read_user_word(uaddr) else {
                    futex_pi_release_designation(&designated, key, uaddr);
                    ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                    return;
                };
                if next & FUTEX_TID_MASK != me {
                    futex_pi_release_designation(&designated, key, uaddr);
                    ctx.set_return(SyscallReturn::ok((-EPERM) as u64));
                    return;
                }
                uval = next;
            }
            Err(_) => {
                futex_pi_release_designation(&designated, key, uaddr);
                ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                return;
            }
        }
    }
    // A locker that set FUTEX_WAITERS but has not registered its waker
    // yet sees the generation move and does not sleep.
    if uval & FUTEX_WAITERS != 0
        || designated.is_some()
        || futex_waiter_count_key(key) > 0
    {
        futex_bump_counter_key(key);
        futex_wake_waiters_key_bitset(key, 1, FUTEX_BITSET_MATCH_ANY);
    }
    ctx.set_return(SyscallReturn::ok(0));
}
