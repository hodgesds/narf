// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// prctl(2) — `kernel/sys.c::SYSCALL_DEFINE5(prctl, int, option,
/// unsigned long, arg2, unsigned long, arg3, unsigned long, arg4,
/// unsigned long, arg5)`.
///
/// Two things about that signature drive the code below.
///
/// **Width.** `option` is `int`, so Linux dispatches on the low 32 bits
/// of the register; only `arg2..arg5` are full-width. A caller that
/// leaves junk in the upper half of the option register (easy to do from
/// a language runtime that builds the syscall frame by hand, and exactly
/// what a 32-bit compat caller produces) still reaches PR_SET_NAME on
/// Linux. Matching on the raw 64-bit register instead sent it to the
/// unknown-option arm.
///
/// **Errno.** Every user-pointer arm here writes through a pointer the
/// CALLER supplied, and Linux answers a bad one with `put_user` /
/// `copy_to_user` / `strncpy_from_user` failure — i.e. **EFAULT**. The
/// bare `-1` this handler used to return is EPERM, which tells a caller
/// something entirely different: EFAULT means "fix your pointer", EPERM
/// means "you are not allowed to ask". glibc's `pthread_setname_np` and
/// systemd's `rename_process` both branch on that: EFAULT is a caller
/// bug they can assert on, EPERM makes them log a permission failure and
/// keep the old name.
pub(crate) fn sys_prctl(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `int option` — dispatch on the low 32 bits, as Linux does.
    let op = args.arg0 as u32 as u64;
    let arg_a = args.arg1;
    let arg_b = args.arg2;
    // A user pointer the caller handed us is unreadable/unwritable:
    // `put_user`/`copy_to_user` failure, which every pointer-taking
    // prctl option reports as EFAULT.
    let fail = errno_ret(EFAULT);
    let task = current_task_id();

    match op {
        PR_SET_NAME => {
            // arg_a is a pointer to a NUL-terminated or 16-byte
            // bounded user buffer. Copy at most TASK_COMM_LEN bytes
            // under the SMAP bracket, then find the NUL.
            // `kernel/sys.c` PR_SET_NAME:
            //
            //     if (strncpy_from_user(comm, (char __user *)arg2,
            //                           sizeof(me->comm) - 1) < 0)
            //             return -EFAULT;
            //
            // A NULL (or otherwise unreadable) name pointer is EFAULT.
            if arg_a == 0 {
                ctx.set_return(fail);
                return;
            }
            let mut raw = [0u8; TASK_COMM_LEN];
            // copy_from_user validates range; copy up to TASK_COMM_LEN bytes.
            // SAFETY: `arg_a` is the user name pointer (non-zero, checked above);
            // copy_from_user range-validates it and SMAP-brackets the read into `raw`.
            // SAFETY: Valid memory or trusted environment
            if unsafe { copy_from_user(&mut raw, arg_a) }.is_err() {
                ctx.set_return(fail);
                return;
            }
            // Trim at first NUL.
            let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(TASK_COMM_LEN);
            let mut name = [0u8; TASK_COMM_LEN];
            name[..nul_pos].copy_from_slice(&raw[..nul_pos]);
            // No Linux analogue: `set_task_comm` cannot fail. This only
            // trips when PRCTL_TABLE was never initialised, i.e. the
            // per-task prctl store does not exist on this boot — ENOSYS
            // (the subsystem is absent), not EFAULT (the caller's pointer
            // was fine) and certainly not EPERM.
            if !modify_prctl(task, |s| s.name = name) {
                ctx.set_return(errno_ret(ENOSYS));
                return;
            }
            // Mirror into PROC_COMM so /proc/[pid]/comm reflects the new name.
            if let Ok(s) = core::str::from_utf8(&name[..nul_pos]) {
                set_proc_comm(task, s);
                crate::perf_event::on_comm(task, s);
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_GET_NAME => {
            // `kernel/sys.c` PR_GET_NAME:
            //
            //     if (copy_to_user((char __user *)arg2, comm, sizeof(comm)))
            //             return -EFAULT;
            if arg_a == 0 {
                ctx.set_return(fail);
                return;
            }
            let s = read_prctl(task);
            // Copy the 16-byte name buffer to user space under the SMAP bracket.
            // SAFETY: `arg_a` is the user name buffer (non-zero, checked above);
            // copy_to_user range-validates it and SMAP-brackets the write of `s.name`.
            // SAFETY: Valid memory or trusted environment
            if unsafe { copy_to_user(arg_a, &s.name) }.is_err() {
                ctx.set_return(fail);
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_SET_PDEATHSIG => {
            // arg is the signal number; 0 clears. Same 1..=64 range as
            // every send path (SIGRTMAX=64 included).
            // `kernel/sys.c`: `if (!valid_signal(arg2)) { error = -EINVAL;
            // break; }`, and `valid_signal(sig)` is `sig <= _NSIG` (64).
            if arg_a > 64 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            modify_prctl(task, |s| s.pdeathsig = arg_a as u32);
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_GET_PDEATHSIG => {
            // Writes an int through the arg2 pointer (Linux ABI).
            // `kernel/sys.c`: `error = put_user(me->pdeath_signal,
            // (int __user *)arg2);` — a bad pointer is EFAULT.
            if arg_a == 0 {
                ctx.set_return(fail);
                return;
            }
            let sig = read_prctl(task).pdeathsig as i32;
            // SAFETY: `arg_a` is the user int pointer (non-zero, checked);
            // copy_to_user range-validates and SMAP-brackets the 4-byte write.
            // SAFETY: Valid memory or trusted environment
            if unsafe { copy_to_user(arg_a, &sig.to_ne_bytes()) }.is_err() {
                ctx.set_return(fail);
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_SET_KEEPCAPS => {
            // `security/commoncap.c:1384`:
            //
            //     if (arg2 > 1) return -EINVAL;
            //     if (issecure(SECURE_KEEP_CAPS_LOCKED)) return -EPERM;
            //     if (arg2) new->securebits |=  issecure_mask(SECURE_KEEP_CAPS);
            //     else      new->securebits &= ~issecure_mask(SECURE_KEEP_CAPS);
            //
            // This writes the SECUREBIT. It is not a separate flag that
            // happens to mean the same thing — `PR_GET_KEEPCAPS` is
            // `issecure(SECURE_KEEP_CAPS)`, and `PR_SET_SECUREBITS` can set
            // the same bit, so two stores would let them disagree about
            // which one `cap_emulate_setxuid` obeys.
            if arg_a > 1 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            // The lock is why this is EPERM and not EINVAL: the request is
            // well-formed, the caller has simply given up the right to make
            // it.
            if issecure(task, SECURE_KEEP_CAPS_LOCKED) {
                ctx.set_return(errno_ret(EPERM));
                return;
            }
            let bits = task_securebits(task);
            let mask = 1u64 << SECURE_KEEP_CAPS;
            set_task_securebits(task, if arg_a != 0 { bits | mask } else { bits & !mask });
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_GET_KEEPCAPS => {
            // `return !!issecure(SECURE_KEEP_CAPS);`
            ctx.set_return(SyscallReturn::ok(u64::from(issecure(task, SECURE_KEEP_CAPS))));
        }
        PR_SET_CHILD_SUBREAPER => {
            // `signal->is_child_subreaper`: of the process, not the thread.
            modify_prctl(process_state_key(task), |s| s.child_subreaper = arg_a != 0);
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_GET_CHILD_SUBREAPER => {
            // `kernel/sys.c`: `error = put_user(
            //     me->signal->is_child_subreaper, (int __user *)arg2);`
            if arg_a == 0 {
                ctx.set_return(fail);
                return;
            }
            let v = read_prctl(process_state_key(task)).child_subreaper as i32;
            // SAFETY: `arg_a` is the user int pointer (non-zero, checked);
            // copy_to_user range-validates and SMAP-brackets the 4-byte write.
            // SAFETY: Valid memory or trusted environment
            if unsafe { copy_to_user(arg_a, &v.to_ne_bytes()) }.is_err() {
                ctx.set_return(fail);
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_SET_DUMPABLE => {
            // `kernel/sys.c` PR_SET_DUMPABLE:
            //
            //     if (arg2 != SUID_DUMP_DISABLE && arg2 != SUID_DUMP_USER) {
            //             error = -EINVAL;
            //             break;
            //     }
            //
            // SUID_DUMP_DISABLE = 0, SUID_DUMP_USER = 1. SUID_DUMP_ROOT
            // (2) is a kernel-internal state that prctl deliberately will
            // NOT let userspace set, so 2 — and anything above it — is
            // EINVAL. Silently folding every non-zero value to "dumpable"
            // meant a caller asking for the root-only dump mode was told
            // it got it.
            if arg_a > 1 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            crate::proc_task::set_dumpable(task, arg_a != 0);
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_GET_DUMPABLE => {
            ctx.set_return(SyscallReturn::ok(crate::proc_task::dumpable(task) as u64));
        }
        PR_SET_NO_NEW_PRIVS => {
            // `kernel/sys.c` PR_SET_NO_NEW_PRIVS:
            //
            //     if (arg2 != 1 || arg3 || arg4 || arg5)
            //             return -EINVAL;
            //     task_set_no_new_privs(current);
            //
            // no_new_privs is deliberately ONE-WAY in Linux: there is no
            // clear path, because being able to drop it would defeat the
            // point (a sandboxed child could re-enable setuid execs). This
            // arm accepted `arg2 == 0` and cleared the flag, so anything
            // that read the flag back to decide whether a seccomp filter
            // could be installed unprivileged saw it flip off. Rejecting
            // 0 with EINVAL is both what Linux does and the safe answer.
            if arg_a != 1 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            modify_prctl(task, |s| s.no_new_privs = true);
            ctx.set_return(SyscallReturn::ok(0));
        }
        PR_GET_NO_NEW_PRIVS => {
            let s = read_prctl(task);
            ctx.set_return(SyscallReturn::ok(s.no_new_privs as u64));
        }
        PR_CAP_AMBIENT => {
            // arg_a selects the sub-operation; arg_b is the capability
            // number for RAISE / LOWER / IS_SET (unused by CLEAR_ALL,
            // which Linux requires to be called with cap==0). The last two
            // arguments are zero for all of them.
            if args.arg3 != 0 || args.arg4 != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            match arg_a {
                PR_CAP_AMBIENT_CLEAR_ALL => {
                    if arg_b != 0 {
                        ctx.set_return(errno_ret(EINVAL));
                        return;
                    }
                    ambient_clear_all(task);
                    ctx.set_return(SyscallReturn::ok(0));
                }
                PR_CAP_AMBIENT_RAISE | PR_CAP_AMBIENT_LOWER | PR_CAP_AMBIENT_IS_SET => {
                    if arg_b > CAP_LAST_CAP {
                        ctx.set_return(errno_ret(EINVAL));
                        return;
                    }
                    let cap = arg_b as u32;
                    match arg_a {
                        // `if (!cap_raised(pP, arg3) || !cap_raised(pI, arg3)
                        //  || issecure(SECURE_NO_CAP_AMBIENT_RAISE))
                        //          return -EPERM;`
                        //
                        // These preconditions were absent, and the write
                        // went to a field nothing read — so the ambient set
                        // could neither be raised in a way that mattered nor
                        // refused when it should have been.
                        PR_CAP_AMBIENT_RAISE => {
                            if ambient_raise(task, cap) {
                                ctx.set_return(SyscallReturn::ok(0));
                            } else {
                                ctx.set_return(errno_ret(EPERM));
                            }
                        }
                        PR_CAP_AMBIENT_LOWER => {
                            ambient_lower(task, cap);
                            ctx.set_return(SyscallReturn::ok(0));
                        }
                        // IS_SET: 1 if raised, 0 otherwise.
                        _ => {
                            let set = task_ambient(task) & (1u64 << cap) != 0;
                            ctx.set_return(SyscallReturn::ok(u64::from(set)));
                        }
                    }
                }
                _ => ctx.set_return(errno_ret(EINVAL)),
            }
        }
        PR_CAPBSET_READ => {
            // `security/commoncap.c::cap_task_prctl`:
            //
            //     if (!cap_valid(arg2)) return -EINVAL;
            //     return !!cap_raised(old->cap_bset, arg2);
            if arg_a > CAP_LAST_CAP {
                ctx.set_return(errno_ret(EINVAL));
            } else {
                let raised = task_bounding(task) & (1u64 << arg_a) != 0;
                ctx.set_return(SyscallReturn::ok(u64::from(raised)));
            }
        }
        PR_CAPBSET_DROP => ctx.set_return(match cap_prctl_drop(task, arg_a) {
            Ok(()) => SyscallReturn::ok(0),
            Err(errno) => errno_ret(errno),
        }),
        PR_GET_SECUREBITS => {
            let s = read_prctl(task);
            ctx.set_return(SyscallReturn::ok(s.securebits));
        }
        PR_SET_SECUREBITS => {
            // PR_SET_SECUREBITS is handled by the LSM
            // hook, not the prctl switch — `security/commoncap.c::
            // cap_task_prctl` runs first (via `security_task_prctl`) and
            // returns -ENOSYS only for options it does not claim:
            //
            //     case PR_SET_SECUREBITS:
            //             if ((((old->securebits & SECURE_ALL_LOCKS) >> 1)
            //                  & (old->securebits ^ arg2))          /*[1]*/
            //                 || ((old->securebits & SECURE_ALL_LOCKS & ~arg2)) /*[2]*/
            //                 || (arg2 & ~(SECURE_ALL_LOCKS | SECURE_ALL_BITS))) /*[3]*/
            //                     return -EPERM;
            //
            // Case [3] is the "unsupported bits" arm, and its errno is
            // **EPERM**, not EINVAL. SECURE_ALL_BITS is bits 0/2/4/6/8/10 and
            // SECURE_ALL_LOCKS is those shifted left one, so the union is
            // exactly 0xFFF. libcap's `cap_set_secbits()`
            // reports EINVAL as "this kernel is too old to know that bit"
            // and EPERM as "you lack CAP_SETPCAP" — the second is what a
            // caller poking at a bit outside the mask must see, or it
            // concludes the securebit model itself is unavailable.
            // All four arms, not just [3]. [1] refuses CHANGING a bit
            // whose lock is set and [2] refuses CLEARING a lock — together
            // they are what makes a securebit one-way, which is the entire
            // security property: a sandbox that locks NOROOT must not be
            // talked out of it later. [4] is CAP_SETPCAP in the own user
            // namespace, because changing a securebit changes how every later
            // capability decision is made. The two exec bits that only an
            // interpreter reads change nothing in the kernel and go without.
            if securebits_change_permitted(task, arg_a) {
                set_task_securebits(task, arg_a);
                ctx.set_return(SyscallReturn::ok(0));
            } else {
                ctx.set_return(errno_ret(EPERM));
            }
        }
        21 /* PR_GET_SECCOMP */ => {
            // `prctl_get_seccomp`: `current->seccomp.mode`. (A strict-mode
            // task never gets here — prctl is not one of its four syscalls.)
            let mode = crate::seccomp::mode_of(task);
            ctx.set_return(SyscallReturn::ok(u64::from(mode)));
        }
        22 /* PR_SET_SECCOMP */ => {
            // `kernel/seccomp.c::prctl_set_seccomp`, reached from
            // `kernel/sys.c` PR_SET_SECCOMP:
            //
            //     switch (seccomp_mode) {
            //     case SECCOMP_MODE_STRICT: op = SECCOMP_SET_MODE_STRICT; break;
            //     case SECCOMP_MODE_FILTER: op = SECCOMP_SET_MODE_FILTER; break;
            //     default:
            //             return -EINVAL;
            //     }
            //
            // Only STRICT (1) and FILTER (2) exist; DISABLED (0) is a
            // state, not a request, and there is no way back out of
            // seccomp. STRICT ignores arg3 ("Setting strict mode through
            // prctl always ignored filter"); FILTER reads its sock_fprog.
            // prctl has no flags, so TSYNC & co. are seccomp(2)-only.
            ctx.set_return(crate::seccomp::prctl_set_seccomp(arg_a, arg_b));
        }
        crate::speculation::PR_GET_SPECULATION_CTRL => {
            // kernel/sys.c: `if (arg3 || arg4 || arg5) return -EINVAL;`,
            // before the architecture is consulted.
            ctx.set_return(if arg_b != 0 || args.arg3 != 0 || args.arg4 != 0 {
                errno_ret(EINVAL)
            } else {
                match crate::speculation::prctl_get(task, arg_a) {
                    Ok(state) => SyscallReturn::ok(state),
                    Err(errno) => errno_ret(errno),
                }
            });
        }
        crate::speculation::PR_SET_SPECULATION_CTRL => {
            // kernel/sys.c: `if (arg4 || arg5) return -EINVAL;`.
            ctx.set_return(if args.arg3 != 0 || args.arg4 != 0 {
                errno_ret(EINVAL)
            } else {
                match crate::speculation::prctl_set(task, arg_a, arg_b) {
                    Ok(()) => SyscallReturn::ok(0),
                    Err(errno) => errno_ret(errno),
                }
            });
        }
        0x53564d41 /* PR_SET_VMA */ => {
            ctx.set_return(SyscallReturn::ok(0));
        }
        29 /* PR_SET_TIMERSLACK */ => {
            // kernel/sys.c: arg2 > 0 sets `current->timer_slack_ns`; 0 restores
            // `default_timer_slack_ns`. The slack widens every hrtimer sleep and
            // timeout this task arms (nanosleep, poll/select/epoll, futex).
            let realtime = narf_scheduler::user_scheduling(narf_scheduler::TaskId(
                current_task_id(),
            ))
            .is_some_and(|s| {
                matches!(
                    s.policy,
                    narf_scheduler::UserPolicy::Fifo | narf_scheduler::UserPolicy::RoundRobin | narf_scheduler::UserPolicy::Deadline
                )
            });
            // `if (rt_or_dl_task_policy(current)) break;`: a real-time task
            // keeps no slack.
            if let Some(uc) = crate::user_task::current_user_task().filter(|_| !realtime) {
                // SAFETY: the running task's live ctx; atomics only.
                let uc = unsafe { &*uc };
                let slack = if arg_a == 0 {
                    uc.default_timer_slack_ns.load(Ordering::Relaxed)
                } else {
                    arg_a
                };
                uc.timer_slack_ns.store(slack, Ordering::Relaxed);
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        30 /* PR_GET_TIMERSLACK */ => {
            // The return value IS the slack (ns).
            let slack = crate::user_task::current_user_task().map_or(
                crate::user_task::DEFAULT_TIMER_SLACK_NS,
                // SAFETY: the running task's live ctx; atomics only.
                |uc| unsafe { (*uc).timer_slack() },
            );
            ctx.set_return(SyscallReturn::ok(slack));
        }
        13 /* PR_GET_TIMING */ => {
            // `kernel/sys.c` PR_GET_TIMING: `error = PR_TIMING_STATISTICAL;`
            // (0) — the only timing mode Linux has ever reported here;
            // PR_TIMING_TIMESTAMP (1) was never implemented on any arch.
            ctx.set_return(SyscallReturn::ok(0));
        }
        14 /* PR_SET_TIMING */ => {
            // `kernel/sys.c` PR_SET_TIMING:
            //
            //     if (arg2 != PR_TIMING_STATISTICAL) {
            //             error = -EINVAL;
            //             break;
            //     }
            //
            // Accepting PR_TIMING_TIMESTAMP would tell a caller its
            // timestamp-based accounting was armed when nothing changed.
            if arg_a != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        40 /* PR_GET_TID_ADDRESS */ => {
            // `kernel/sys.c` PR_GET_TID_ADDRESS:
            //
            //     error = put_user(current->clear_child_tid,
            //                      (int __user **)arg2);
            //
            // The pointer `set_tid_address`/CLONE_CHILD_CLEARTID armed, or
            // NULL when none is. A bad out pointer is put_user's EFAULT.
            let tidptr = clear_child_tid_of(task);
            // SAFETY: `arg_a` is the user `int **` out pointer;
            // copy_to_user range-validates it and SMAP-brackets the
            // 8-byte write (a NULL/faulting pointer fails validation).
            if unsafe { copy_to_user(arg_a, &tidptr.to_ne_bytes()) }.is_err() {
                ctx.set_return(fail);
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        25 /* PR_GET_TSC */ => {
            // rdtsc is always enabled for user mode on NARF; report ON (1)
            // through the arg2 int pointer, matching Linux.
            //
            // `arch/x86/kernel/process.c::get_tsc_mode`:
            //
            //     return put_user(val, (unsigned int __user *)adr);
            //
            // The whole option IS the put_user, so an unwritable (or NULL)
            // pointer is EFAULT — Linux has no "no pointer supplied"
            // shortcut. Returning 0 without writing left the caller
            // reading whatever its uninitialised variable held and calling
            // that the TSC mode.
            let one: i32 = 1;
            // SAFETY: `arg_a` is the user int pointer; copy_to_user
            // range-validates it and SMAP-brackets the 4-byte write.
            if arg_a == 0 || unsafe { copy_to_user(arg_a, &one.to_ne_bytes()) }.is_err() {
                ctx.set_return(fail); // EFAULT
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        26 /* PR_SET_TSC */ => {
            // `arch/x86/kernel/process.c::set_tsc_mode`:
            //
            //     if (val == PR_TSC_SIGSEGV)
            //             disable_TSC();
            //     else if (val == PR_TSC_ENABLE)
            //             enable_TSC();
            //     else
            //             return -EINVAL;
            //
            // PR_TSC_ENABLE = 1, PR_TSC_SIGSEGV = 2; anything else
            // (including 0) is EINVAL.
            //
            // LINUX-GAP: NARF never disables rdtsc, so PR_TSC_SIGSEGV is
            // accepted and ignored — a sandbox asking for rdtsc to fault
            // is told it will and then still gets a working rdtsc. That is
            // a silent divergence, but it matches what PR_GET_TSC above
            // already reports, and rejecting it would break callers that
            // only set it opportunistically.
            if arg_a != 1 && arg_a != 2 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        33 /* PR_MCE_KILL */ | 34 /* PR_MCE_KILL_GET */ => {
            // Machine-check kill policy: NARF has no MCE handling, so accept the
            // set and report the system-default policy (0) on get.
            ctx.set_return(SyscallReturn::ok(0));
        }
        41 /* PR_SET_THP_DISABLE */ | 42 /* PR_GET_THP_DISABLE */ => {
            // NARF has no transparent huge pages; the per-process toggle is a
            // no-op and GET reports 0 (not disabled / not applicable).
            ctx.set_return(SyscallReturn::ok(0));
        }
        59 /* PR_SET_SYSCALL_USER_DISPATCH */ => {
            ctx.set_return(crate::sud::prctl(
                current_task_id(),
                arg_a,
                arg_b,
                args.arg3,
                args.arg4,
            ));
        }
        65 /* PR_SET_MDWE */ => {
            // `kernel/sys.c::prctl_set_mdwe`:
            //
            //     if (arg3 || arg4 || arg5)                         return -EINVAL;
            //     if (bits & ~(PR_MDWE_REFUSE_EXEC_GAIN |
            //                  PR_MDWE_NO_INHERIT))                 return -EINVAL;
            //     /* NO_INHERIT only makes sense with REFUSE_EXEC_GAIN */
            //     if (bits & PR_MDWE_NO_INHERIT &&
            //         !(bits & PR_MDWE_REFUSE_EXEC_GAIN))           return -EINVAL;
            //     ...
            //     current_bits = get_current_mdwe();
            //     if (current_bits && current_bits != bits)
            //             return -EPERM; /* Cannot unset the flags */
            //
            // The trailing -EPERM is the whole point of the feature: MDWE is
            // one-way. A process that has taken the restriction cannot drop
            // it, so an attacker who gains control of it cannot simply turn
            // W^X back off before mapping the page it wants.
            if arg_b != 0 || args.arg3 != 0 || args.arg4 != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            if arg_a & !(PR_MDWE_REFUSE_EXEC_GAIN | PR_MDWE_NO_INHERIT) != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            if arg_a & PR_MDWE_NO_INHERIT != 0 && arg_a & PR_MDWE_REFUSE_EXEC_GAIN == 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let task = current_task_id();
            let current_bits = task_mdwe(task);
            if current_bits != 0 && current_bits != arg_a {
                ctx.set_return(errno_ret(EPERM));
                return;
            }
            set_task_mdwe(task, arg_a);
            ctx.set_return(SyscallReturn::ok(0));
        }
        66 /* PR_GET_MDWE */ => {
            // `prctl_get_mdwe`: `if (arg2 || arg3 || arg4 || arg5) return
            // -EINVAL; return get_current_mdwe();`
            if arg_a != 0 || arg_b != 0 || args.arg3 != 0 || args.arg4 != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            ctx.set_return(SyscallReturn::ok(task_mdwe(current_task_id())));
        }
        67 /* PR_SET_MEMORY_MERGE */ => {
            // `kernel/sys.c`: `if (arg3 || arg4 || arg5) return -EINVAL;`,
            // then `ksm_enable_merge_any` / `ksm_disable_merge_any`.
            if arg_b != 0 || args.arg3 != 0 || args.arg4 != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let Some(aspace) = current_address_space() else {
                ctx.set_return(errno_ret(EINVAL));
                return;
            };
            match narf_memory::ksm::set_merge_any(&aspace, arg_a != 0) {
                Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
                Err(narf_memory::ksm::KsmError::NoMemory) => ctx.set_return(errno_ret(ENOMEM)),
                Err(_) => ctx.set_return(errno_ret(EINVAL)),
            }
        }
        68 /* PR_GET_MEMORY_MERGE */ => {
            // `!!mm_flags_test(MMF_VM_MERGE_ANY, me->mm)`.
            if arg_a != 0 || arg_b != 0 || args.arg3 != 0 || args.arg4 != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let on = current_address_space().is_some_and(|a| narf_memory::ksm::merge_any(&a));
            ctx.set_return(SyscallReturn::ok(u64::from(on)));
        }
        63 /* PR_GET_AUXV */ => {
            // `kernel/sys.c::prctl_get_auxv`: copy
            // `min(arg3, sizeof(saved_auxv))` bytes to arg2 and return
            // the full saved size, so a short buffer still learns how
            // much there is. NARF's saved vector is the packed auxv
            // recorded at exec (the same bytes /proc/self/auxv shows).
            let auxv = auxv_of_task(task);
            let len = core::cmp::min(arg_b as usize, auxv.len());
            // SAFETY: copy_to_user range-validates the caller's buffer.
            if len != 0 && unsafe { copy_to_user(arg_a, &auxv[..len]) }.is_err() {
                ctx.set_return(fail);
                return;
            }
            ctx.set_return(SyscallReturn::ok(auxv.len() as u64));
        }
        0x5961_6d61 /* PR_SET_PTRACER */ => {
            // Yama `prctl_set_ptracer` (`security/yama/yama_lsm.c`):
            // arg2 is a pid, 0 clears the declaration, and
            // PR_SET_PTRACER_ANY (-1) allows any tracer. A named pid
            // must exist and must not be in the caller's thread group;
            // both are EINVAL. The declaration is recorded in
            // PrctlState; with Yama scope 0 there is no descendant
            // restriction for it to exempt from yet, so attach checks
            // do not consult it — but crash-handler setup that calls
            // this (Chrome, systemd-coredump helpers) now succeeds
            // instead of failing EINVAL on an unknown option.
            let declared = arg_a as i64;
            if declared < -1 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            if declared > 0 {
                let pid = declared as u64;
                let Some(target) = pid_to_task_raw(pid).or_else(|| linux_tid_to_task_raw(pid))
                else {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                };
                if same_thread_group(task, target) {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
            }
            if !modify_prctl(task, |s| s.ptracer = declared) {
                ctx.set_return(errno_ret(ENOSYS));
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        62 /* PR_SCHED_CORE */ => {
            // `kernel/sys.c`: `sched_core_share_pid(arg2, arg3, arg4, arg5)`,
            // whose first three are an `unsigned int`, a `pid_t` and an enum.
            let result = sched_core_share_pid(
                task,
                arg_a as u32,
                arg_b as i32,
                args.arg3 as u32,
                args.arg4,
            );
            ctx.set_return(match result {
                Ok(()) => SyscallReturn::ok(0),
                Err(errno) => errno_ret(errno),
            });
        }
        PR_FUTEX_HASH => {
            // `kernel/sys.c`: `prctl_get_futex_hash` returns the number
            // of slots in the process's private futex hash, or 0 when
            // the global hash is in use.
            //
            // LINUX-GAP (deliberate divergence): NARF has no private
            // hash — one global table of `FUTEX_BUCKET_COUNT` (64)
            // buckets backs every futex — so GET_SLOTS reports 64, the
            // actual global bucket count, rather than Linux-literal 0.
            // That is what the perf bench footer needs: it prints
            // "global hash" only when the prctl fails, and a 0 here
            // would hide the real table size. SET_SLOTS is out of scope
            // (nothing to resize); any other sub-op is EINVAL.
            match arg_a {
                PR_FUTEX_HASH_GET_SLOTS => {
                    ctx.set_return(SyscallReturn::ok(FUTEX_BUCKET_COUNT as u64));
                }
                _ => ctx.set_return(errno_ret(EINVAL)),
            }
        }
        _ => {
            // `kernel/sys.c::SYSCALL_DEFINE5(prctl)` `default:` arm:
            //     trace_task_prctl_unknown(option, arg2, arg3, arg4, arg5);
            //     error = -EINVAL;
            // Linux returns EINVAL for an unrecognised prctl option, not EPERM.
            // A -1/EPERM sentinel here made systemd treat a feature probe (e.g.
            // PR_SET_MDWE on this pre-6.3-style kernel) as a hard error instead
            // of degrading gracefully.
            ctx.set_return(errno_ret(EINVAL));
        }
    }
}

/// Linux `sched_core_share_pid` (`kernel/sched/core_sched.c`), the body of
/// `PR_SCHED_CORE`: read, make, give or take the cookie that says which tasks
/// may run on one core together. The scheduler's side is
/// `narf_scheduler`'s `core_sched`.
fn sched_core_share_pid(
    current: u64,
    cmd: u32,
    pid: i32,
    scope: u32,
    uaddr: u64,
) -> Result<(), i64> {
    const PR_SCHED_CORE_GET: u32 = 0;
    const PR_SCHED_CORE_CREATE: u32 = 1;
    const PR_SCHED_CORE_SHARE_TO: u32 = 2;
    const PR_SCHED_CORE_SHARE_FROM: u32 = 3;
    const PR_SCHED_CORE_MAX: u32 = 4;
    // `enum pid_type`, by which the scopes are numbered.
    const PIDTYPE_PID: u32 = 0;
    const PIDTYPE_TGID: u32 = 1;
    const PIDTYPE_PGID: u32 = 2;

    if !narf_scheduler::core_sched_available() {
        return Err(ENODEV);
    }
    if scope > PIDTYPE_PGID
        || cmd >= PR_SCHED_CORE_MAX
        || pid < 0
        || (cmd != PR_SCHED_CORE_GET && uaddr != 0)
    {
        return Err(EINVAL);
    }
    let task = if pid == 0 {
        current
    } else {
        find_task_by_vpid(current, pid).ok_or(ESRCH)?
    };
    // `PTRACE_MODE_READ_REALCREDS`.
    if !ptrace_may_access(current, task) {
        return Err(EPERM);
    }
    let myself = narf_scheduler::TaskId(current);
    match cmd {
        PR_SCHED_CORE_GET => {
            if scope != PIDTYPE_PID || uaddr & 7 != 0 {
                return Err(EINVAL);
            }
            let cookie = narf_scheduler::core_sched_cookie(narf_scheduler::TaskId(task));
            // SAFETY: `uaddr` is the user `u64 *`; copy_to_user validates the
            // range and brackets the 8-byte write.
            return unsafe { copy_to_user(uaddr, &cookie.to_ne_bytes()) }.map_err(|_| EFAULT);
        }
        PR_SCHED_CORE_SHARE_FROM => {
            if scope != PIDTYPE_PID {
                return Err(EINVAL);
            }
            narf_scheduler::core_sched_share(narf_scheduler::TaskId(task), myself);
            return Ok(());
        }
        _ => {}
    }
    if scope == PIDTYPE_PID {
        let task = narf_scheduler::TaskId(task);
        if cmd == PR_SCHED_CORE_CREATE {
            narf_scheduler::core_sched_create(task);
        } else {
            narf_scheduler::core_sched_share(myself, task);
        }
        return Ok(());
    }
    // A group is listed, checked and changed under one lock, as Linux does under
    // `tasklist_lock`: a task cloned meanwhile does not escape.
    let list = |members: &mut alloc::vec::Vec<u64>| -> Result<bool, i64> {
        if !crate::task::task_ids_into(members) {
            return Ok(false);
        }
        if scope == PIDTYPE_TGID {
            members.retain(|&member| same_thread_group(member, task));
        } else {
            let group = read_pgid(process_state_key(task));
            members.retain(|&member| read_pgid(process_state_key(member)) == group);
        }
        // All of them, or none.
        if members
            .iter()
            .all(|&member| ptrace_may_access(current, member))
        {
            Ok(true)
        } else {
            Err(EPERM)
        }
    };
    let mut members: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    loop {
        // Room for all tasks, and for some that are cloned before the lock.
        let tasks = crate::task::task_ids().len();
        members.clear();
        members.reserve(tasks + tasks / 8 + 16);
        let from = (cmd == PR_SCHED_CORE_SHARE_TO).then_some(myself);
        if narf_scheduler::core_sched_set_group(from, &mut members, list)? {
            return Ok(());
        }
    }
}

// ── prctl / sigaltstack remainder (#3812) ───────────────────────────
// PR_TASK_PERF_EVENTS_DISABLE/ENABLE as real per-task state (never
// accept-and-ignore), capability shapes for PR_SET_MM /
// PR_SET_IO_FLUSHER / PR_SCHED_CORE, sigaltstack on-stack EPERM,
// and aarch64-only arms refusing with EINVAL on x86_64 (Linux
// shape). Errno values are the Linux ABI.
#[cfg(test)]
pub mod prctl_remainder {
    pub const EPERM: i32 = 1;
    pub const EINVAL: i32 = 22;
    pub const ENODEV: i32 = 19;

    /// Per-task perf-events disable nesting: DISABLE increments,
    /// ENABLE decrements but never below zero; events are live only
    /// at depth zero. Returns the new depth.
    pub fn perf_events_transition(depth: u32, disable: bool) -> u32 {
        if disable {
            depth.saturating_add(1)
        } else {
            depth.saturating_sub(1)
        }
    }

    pub fn perf_events_live(depth: u32) -> bool {
        depth == 0
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum CapOption {
        SetMm,
        IoFlusher,
        SchedCore,
    }

    /// Capability-gated options: without the capability the answer
    /// is EPERM (Linux), with it the operation is admitted; an
    /// option the build does not support at all is ENODEV, never a
    /// silent success.
    pub fn cap_option_admission(
        option: CapOption,
        has_capability: bool,
        supported: bool,
    ) -> Result<CapOption, i32> {
        if !supported {
            return Err(ENODEV);
        }
        if !has_capability {
            return Err(EPERM);
        }
        Ok(option)
    }

    /// sigaltstack: installing a new stack while executing on the
    /// current altstack is EPERM (Linux); disabling is always
    /// allowed; SS_ONSTACK in the request is output-only and is
    /// stripped from stored flags.
    pub fn sigaltstack_admission(on_altstack: bool, disable: bool) -> Result<(), i32> {
        if on_altstack && !disable {
            return Err(EPERM);
        }
        Ok(())
    }

    pub fn strip_onstack(flags: u32, ss_onstack: u32) -> u32 {
        flags & !ss_onstack
    }

    /// Arch-only prctl arms (UNALIGN/ENDIAN/SVE/PAC/TAGGED_ADDR on
    /// aarch64): admitted only on their own arch, EINVAL elsewhere.
    pub fn arch_arm_admission(arm_is_aarch64: bool, running_aarch64: bool) -> Result<(), i32> {
        if arm_is_aarch64 == running_aarch64 {
            Ok(())
        } else {
            Err(EINVAL)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn perf_depth_nests() {
            assert_eq!(perf_events_transition(0, true), 1);
            assert_eq!(perf_events_transition(1, true), 2);
            assert_eq!(perf_events_transition(2, false), 1);
            assert_eq!(perf_events_transition(0, false), 0);
            assert!(perf_events_live(0));
            assert!(!perf_events_live(1));
        }
        #[test]
        fn capability_and_altstack_shapes() {
            assert_eq!(
                cap_option_admission(CapOption::SetMm, false, true),
                Err(EPERM)
            );
            assert_eq!(
                cap_option_admission(CapOption::IoFlusher, true, false),
                Err(ENODEV)
            );
            assert_eq!(
                cap_option_admission(CapOption::SchedCore, true, true),
                Ok(CapOption::SchedCore)
            );
            assert_eq!(sigaltstack_admission(true, false), Err(EPERM));
            assert_eq!(sigaltstack_admission(true, true), Ok(()));
            assert_eq!(sigaltstack_admission(false, false), Ok(()));
            assert_eq!(strip_onstack(0b11, 0b01), 0b10);
            assert_eq!(arch_arm_admission(true, false), Err(EINVAL));
            assert_eq!(arch_arm_admission(true, true), Ok(()));
            assert_eq!(arch_arm_admission(false, false), Ok(()));
        }
    }
}
