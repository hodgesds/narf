// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// The priority-inheritance ops (`kernel/futex/pi.c`, and the last two of
/// `kernel/futex/requeue.c`).
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const FUTEX_WAIT_REQUEUE_PI: u64 = 11;
const FUTEX_CMP_REQUEUE_PI: u64 = 12;
const FUTEX_LOCK_PI2: u64 = 13;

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
    // itself — `futex_block` at its loop top, and the park-loop exit paths.
    // A non-parking op (notably `FUTEX_WAKE`) therefore skips the lookup and
    // stores entirely. `futex2` wait/wake never had this clear and are
    // unchanged.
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
    // expiry stored in the restart_block, on the clock of the first call, and
    // never re-reads `utime`. The re-executed syscall, whose op names the same
    // clock, consumes that stored expiry the same way, so a stop/continue does
    // not stretch a relative timeout.
    let restart_deadline = if matches!(cmd, FUTEX_WAIT | FUTEX_WAIT_BITSET) {
        crate::user_task::current_user_task().and_then(|u| {
            // SAFETY: uctx is live for this trap; atomic fields.
            unsafe {
                if (*u).futex_restart_uaddr.load(Ordering::Acquire) == uaddr {
                    (*u).futex_restart_uaddr.store(0, Ordering::Release);
                    let expires = (*u).futex_restart_expires_ns.load(Ordering::Acquire);
                    Some(SleepTarget::at(realtime, expires))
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
    // These two look at the address of their second futex, too, before they
    // resolve the first one.
    match cmd {
        FUTEX_WAIT_REQUEUE_PI => {
            return futex_wait_requeue_pi(ctx, private, uaddr, val, deadline, args.arg4);
        }
        FUTEX_CMP_REQUEUE_PI => {
            let (nr_wake, nr_requeue) = (val as i32, args.arg3 as i32);
            let (uaddr2, cmpval) = (args.arg4, args.arg5 as u32);
            let moved = futex_cmp_requeue_pi(private, uaddr, uaddr2, nr_wake, nr_requeue, cmpval);
            ctx.set_return(match moved {
                Ok(moved) => SyscallReturn::ok(moved as u64),
                Err(errno) => errno_ret(errno),
            });
            return;
        }
        _ => {}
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
                    Some(target) => {
                        if let Some(u) = crate::user_task::current_user_task() {
                            // SAFETY: uctx is live for this trap; atomics.
                            unsafe {
                                (*u).futex_restart_expires_ns
                                    .store(target.expires(), Ordering::Release);
                                (*u).futex_restart_uaddr.store(uaddr, Ordering::Release);
                            }
                        }
                        restart_interrupted_syscall(
                            ctx,
                            crate::user_task::SYSCALL_RESTART_RESTARTBLOCK,
                        );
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
            ctx.set_return(match futex_wake_checked(key, want, bitset) {
                Ok(woken) => SyscallReturn::ok(woken as u64),
                Err(errno) => errno_ret(errno),
            });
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
            let n_move = args.arg3 as u32;
            let done = futex_requeue_waiters_keyed(key, key2, uaddr2, val, n_move, new_val);
            ctx.set_return(match done {
                Ok((woken, moved)) => SyscallReturn::ok((woken + moved) as u64),
                Err(errno) => errno_ret(errno),
            });
        }
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_TRYLOCK_PI => {
            futex_lock_pi(ctx, uaddr, key, deadline, op == FUTEX_TRYLOCK_PI)
        }
        FUTEX_UNLOCK_PI => ctx.set_return(match crate::futex_pi::unlock(uaddr, key) {
            Ok(()) => SyscallReturn::ok(0),
            Err(errno) => errno_ret(errno),
        }),
        // `do_futex` falls off the end of its switch with `return -ENOSYS`.
        // ENOSYS is the word libc probes look for when they decide to fall back to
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
/// return EINTR: a signal restarts it, whatever the handler says.
fn futex_lock_pi(
    ctx: &mut dyn TrapContext,
    uaddr: u64,
    key: FutexKey,
    deadline: Option<SleepTarget>,
    trylock: bool,
) {
    let waiting = match crate::futex_pi::lock(uaddr, key, trylock) {
        Ok(Some(waiting)) => waiting,
        Ok(None) => return ctx.set_return(SyscallReturn::ok(0)),
        Err(errno) => return ctx.set_return(errno_ret(errno)),
    };
    let end = if waiting.deadlocks() {
        Err(EDEADLK)
    } else {
        let arm = |waker: &core::task::Waker| waiting.arm(waker);
        Ok(wait_event_interruptible(
            ctx,
            deadline,
            || waiting.granted(),
            arm,
        ))
    };
    // The lock may have been granted in the last moment.
    let errno = match (waiting.finish(), end) {
        (Ok(true), _) => 0,
        (Err(errno), _) | (Ok(false), Err(errno)) => errno,
        (Ok(false), Ok(WaitEnd::Interrupted)) => {
            restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_NOINTR);
            return;
        }
        (Ok(false), Ok(WaitEnd::TimedOut)) => ETIMEDOUT,
        (Ok(false), Ok(WaitEnd::Done | WaitEnd::NoStack)) => EAGAIN,
    };
    ctx.set_return(match errno {
        0 => SyscallReturn::ok(0),
        _ => errno_ret(errno),
    });
}

/// `kernel/futex/requeue.c::futex_wait_requeue_pi`: wait on `uaddr` until a
/// FUTEX_CMP_REQUEUE_PI to `uaddr2`, and then for the PI lock there. 0 means that
/// the caller owns it.
///
/// Nothing but that requeue wakes a waiter. A signal before it starts the call
/// again, whatever the handler says. After it that would only find another value
/// at `uaddr`, so the call fails with EWOULDBLOCK right away.
fn futex_wait_requeue_pi(
    ctx: &mut dyn TrapContext,
    private: bool,
    uaddr: u64,
    val: u32,
    deadline: Option<SleepTarget>,
    uaddr2: u64,
) {
    use crate::futex_pi::{wait_requeue, RequeueEnd};
    let start = || {
        if uaddr == uaddr2 {
            return Err(EINVAL);
        }
        let key2 = get_futex_key_write(private, uaddr2)?;
        let key = get_futex_key(private, uaddr)?;
        wait_requeue((uaddr, key), val, (uaddr2, key2))
    };
    let waiting = match start() {
        Ok(waiting) => waiting,
        Err(errno) => return ctx.set_return(errno_ret(errno)),
    };
    let arm = |waker: &core::task::Waker| waiting.arm(waker);
    let end = wait_event_interruptible(ctx, deadline, || waiting.granted(), arm);
    let result = match (waiting.finish(), end) {
        // Perhaps in the last moment.
        (Ok(RequeueEnd::Locked), _) => SyscallReturn::ok(0),
        (Err(errno), _) => errno_ret(errno),
        (Ok(_), WaitEnd::TimedOut) => errno_ret(ETIMEDOUT),
        (Ok(RequeueEnd::NotMoved), WaitEnd::Interrupted) => {
            restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_NOINTR);
            return;
        }
        (Ok(_), _) => errno_ret(EAGAIN),
    };
    ctx.set_return(result);
}

/// `kernel/futex/requeue.c::futex_requeue` with `requeue_pi`.
fn futex_cmp_requeue_pi(
    private: bool,
    uaddr: u64,
    uaddr2: u64,
    nr_wake: i32,
    nr_requeue: i32,
    cmpval: u32,
) -> Result<usize, i64> {
    // "Waking up a waiter makes only sense if the PI futex is uncontended", and
    // then the first one gets the lock.
    if nr_wake != 1 || nr_requeue < 0 || uaddr == uaddr2 {
        return Err(EINVAL);
    }
    let key = get_futex_key(private, uaddr)?;
    let key2 = get_futex_key_write(private, uaddr2)?;
    // "The check above which compares uaddrs is not sufficient for shared
    // futexes."
    if key == key2 {
        return Err(EINVAL);
    }
    crate::futex_pi::requeue((uaddr, key), cmpval, (uaddr2, key2), nr_requeue as usize)
}
