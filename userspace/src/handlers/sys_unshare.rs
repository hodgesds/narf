// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

// The exact set `kernel/fork.c::check_unshare_flags` accepts. `unshare(2)`
// takes an `unsigned long`, so every other bit — including the whole upper
// half of the word — is rejected.
const CLONE_NEWTIME: u64 = 0x0000_0080;
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_SYSVSEM: u64 = 0x0004_0000;
const CLONE_NEWCGROUP: u64 = 0x0200_0000;
const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const UNSHARE_VALID_FLAGS: u64 = CLONE_THREAD
    | CLONE_FS
    | CLONE_NEWNS
    | CLONE_SIGHAND
    | CLONE_VM
    | CLONE_FILES
    | CLONE_SYSVSEM
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWNET
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWCGROUP
    | CLONE_NEWTIME;

/// `kernel/fork.c::ksys_unshare` → `check_unshare_flags`:
///
/// ```text
///   if (unshare_flags & ~(CLONE_THREAD|CLONE_FS|CLONE_NEWNS|CLONE_SIGHAND|
///                         CLONE_VM|CLONE_FILES|CLONE_SYSVSEM|
///                         CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNET|
///                         CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWCGROUP|
///                         CLONE_NEWTIME))
///           return -EINVAL;
/// ```
///
/// checked BEFORE any namespace is actually unshared, so a call carrying one
/// unsupported bit changes nothing at all. NARF used to ignore unknown bits
/// entirely and return 0, which is worse than a wrong errno: a runtime that
/// probes for a namespace feature by calling `unshare(CLONE_NEW<x>)` and
/// checking for EINVAL concluded the feature was present, then ran the
/// workload unisolated. Feature probing is exactly what runc, bubblewrap and
/// systemd's `RestrictNamespaces=` do at startup.
///
/// `ksys_unshare` folds CLONE_NEWUSER into CLONE_THREAD|CLONE_FS before
/// validating, and `check_unshare_flags` then requires a single-threaded
/// caller for CLONE_THREAD/SIGHAND/VM — so `unshare(CLONE_NEWUSER)` from a
/// multi-threaded process is -EINVAL. That is not a formality: creating a
/// user namespace re-credentials the caller, and doing so while siblings
/// share its address space would leave those siblings running against the
/// new namespace with the old credentials.
///
/// LINUX-GAP: the other two arms of `check_unshare_flags` — a sighand
/// refcount above 1 for CLONE_SIGHAND/VM, and `current_is_single_threaded`
/// for CLONE_VM — have no counterpart; NARF models neither a shared
/// sighand nor mm sharing separately from the thread group.
pub(crate) fn sys_unshare(ctx: &mut dyn TrapContext) {
    let flags = ctx.args().arg0;

    // `check_unshare_flags` runs before anything is unshared: an unsupported
    // bit leaves the caller's namespaces untouched.
    if flags & !UNSHARE_VALID_FLAGS != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // `kernel/nsproxy.c::unshare_nsproxy_namespaces`:
    //
    // ```text
    // if (!(unshare_flags & (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC |
    //                        CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWCGROUP |
    //                        CLONE_NEWTIME)))
    //         return 0;
    // user_ns = new_cred ? new_cred->user_ns : current_user_ns();
    // if (!ns_capable(user_ns, CAP_SYS_ADMIN))
    //         return -EPERM;
    // ```
    //
    // CLONE_NEWUSER is deliberately ABSENT from that list. Creating a user
    // namespace unprivileged is the entire point of user namespaces — it is
    // how an ordinary user gets a context in which it holds capabilities —
    // so gating it on CAP_SYS_ADMIN would invert the feature. Every OTHER
    // namespace type requires the capability.
    // `ksys_unshare`: `if (unshare_flags & CLONE_NEWUSER) unshare_flags |=
    // CLONE_THREAD | CLONE_FS;` then `check_unshare_flags`:
    // `if (unshare_flags & (CLONE_THREAD|CLONE_SIGHAND|CLONE_VM)) { if
    // (!thread_group_empty(current)) return -EINVAL; }`.
    //
    // The fold is why CLONE_NEWUSER appears in this mask at all — it is not
    // itself one of the three, but implies CLONE_THREAD.
    if flags & (CLONE_NEWUSER | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM) != 0
        && !thread_group_empty(current_task_id())
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // A build without the namespace bundle has no time namespace, and answers
    // as Linux without CONFIG_TIME_NS: `check_unshare_flags` accepts
    // CLONE_NEWTIME, `unshare_nsproxy_namespaces` applies the CAP_SYS_ADMIN
    // gate, then `copy_time_ns` returns -EINVAL. Success would tell a probing
    // runtime that the isolation existed. The check runs before CLONE_NEWUSER
    // is applied so a refused call changes nothing, as Linux's uncommitted
    // new_cred does; with CLONE_NEWUSER the capability gate passes by
    // construction in the new namespace.
    #[cfg(not(feature = "container"))]
    if flags & CLONE_NEWTIME != 0 {
        if flags & CLONE_NEWUSER == 0 && !capable_in_own_ns(CAP_SYS_ADMIN) {
            ctx.set_return(errno_ret(EPERM));
        } else {
            ctx.set_return(errno_ret(EINVAL));
        }
        return;
    }

    // `if (!ns_capable(user_ns, CAP_SYS_ADMIN)) return -EPERM;`, where `user_ns`
    // is the caller's or the one that CLONE_NEWUSER makes. In that one, the
    // caller holds every capability, so there is nothing to ask. That is how
    // `unshare(CLONE_NEWUSER | CLONE_NEWUTS)`, what every rootless container
    // runtime issues at startup, works for an ordinary user.
    const NS_NEEDS_SYS_ADMIN: u64 = CLONE_NEWNS
        | CLONE_NEWUTS
        | CLONE_NEWIPC
        | CLONE_NEWNET
        | CLONE_NEWPID
        | CLONE_NEWCGROUP
        | CLONE_NEWTIME;
    let new_user_ns = cfg!(feature = "container") && flags & CLONE_NEWUSER != 0;
    if flags & NS_NEEDS_SYS_ADMIN != 0 && !new_user_ns && !capable_in_own_ns(CAP_SYS_ADMIN) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    // `unshare_userns`, ahead of the other namespaces: the new one, which is in
    // place only once nothing below can fail, and is gone if something does.
    // Linux preserves all kernel-global IDs and supplementary groups.
    // An empty map makes their userspace representation overflow IDs.
    #[cfg(feature = "container")]
    let user_ns = if new_user_ns {
        match crate::namespaces::new_child_user_ns(current_task_id()) {
            Ok(ns) => Some(ns),
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    } else {
        None
    };

    // `create_pid_namespace`: -ENOSPC for a level too many, asked before
    // anything is counted or made.
    #[cfg(feature = "container")]
    if let Err(errno) =
        crate::pid_ns::clone_pid_levels(current_task_id(), flags & CLONE_NEWPID != 0)
    {
        ctx.set_return(errno_ret(errno as i64));
        return;
    }

    // `create_new_namespaces`: -ENOMEM for namespaces that the memory cgroup of
    // the caller has no room for.
    #[cfg(feature = "container")]
    if !crate::namespaces::room_for(flags) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    #[cfg(feature = "container")]
    let net_memory = if flags & crate::namespaces::CLONE_NEWNET != 0 {
        let Some(memory) = crate::namespaces::NetNamespace::memory() else {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        };
        memory
    } else {
        Default::default()
    };

    // ucount enforcement (#4120): charge every requested namespace
    // kind against its max_*_namespaces sysctl for the caller's
    // real uid before mutating anything; a refusal is -ENOSPC.
    #[cfg(feature = "container")]
    if !crate::ns_ucount::charge_for_flags(read_uidgid(current_task_id()).uid, flags) {
        ctx.set_return(errno_ret(28)); // ENOSPC
        return;
    }

    let mut any = false;

    // `ksys_unshare` makes the new credential first (`unshare_userns`), then the
    // other namespaces, which that credential's user namespace owns
    // (`unshare_nsproxy_namespaces`), and puts all in place at the end. Here,
    // what can fail is made before the credential is in place.
    #[cfg(feature = "container")]
    let time_ns = {
        let task = current_task_id();
        let ids = read_uidgid(task);
        // `copy_time_ns`: the namespace for the children to come. The caller's
        // own clocks stay as they are.
        let time_ns = if flags & CLONE_NEWTIME != 0 {
            let owner = user_ns
                .clone()
                .or_else(|| crate::namespaces::user_ns_of(task));
            match crate::time_ns::unshared(task, owner, ids.uid) {
                Ok(ns) => Some(ns),
                Err(errno) => {
                    crate::ns_ucount::release_for_flags(ids.uid, flags & !CLONE_NEWTIME);
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
        } else {
            None
        };
        if let Some(ns) = user_ns {
            // `set_cred_user_ns`: full permitted/effective/bounding, empty
            // inheritable/ambient — worth everything inside the new namespace
            // and nothing outside it, because `capable()` is host-scoped.
            set_cred_user_ns(task, ns);
            any = true;
        }
        time_ns
    };

    // `unshare_fs`: CLONE_FS — and CLONE_NEWNS / CLONE_NEWUSER, which
    // `ksys_unshare` folds into it — gives a shared fs_struct a private copy,
    // so the caller's later chdir/chroot no longer moves its CLONE_FS
    // siblings.
    if flags & (CLONE_FS | CLONE_NEWNS | CLONE_NEWUSER) != 0 {
        fs_unshare(current_task_id());
    }

    if flags & CLONE_NEWNS != 0 {
        task_mount_ns_init();
        let task = current_task_id();
        // Owned by the credential CLONE_NEWUSER installed above, if any:
        // `unshare_nsproxy_namespaces` hands `new_cred->user_ns` on.
        let snap = snapshot_current_mount_namespace(ns_owner_for(task));
        move_fs_paths_into_copy(task, &snap);
        install_mount_namespace(task, snap);
        any = true;
    }

    #[cfg(feature = "container")]
    if flags & CLONE_NEWPID != 0 {
        let task = current_task_id();
        if let Err(errno) = crate::pid_ns::unshare_pid_ns_for_children(task) {
            ctx.set_return(errno_ret(errno as i64));
            return;
        }
        any = true;
    }

    // Wave-72 — UTS / NET / IPC namespaces.
    #[cfg(feature = "container")]
    {
        let task = current_task_id();
        // CLONE_NEWUSER was applied above: the user namespace of the credential
        // it installed owns these.
        if flags & crate::namespaces::CLONE_NEWUTS != 0 {
            crate::namespaces::unshare_uts(task);
            any = true;
        }
        if flags & crate::namespaces::CLONE_NEWNET != 0 {
            crate::namespaces::unshare_net(task, net_memory);
            any = true;
        }
        if flags & crate::namespaces::CLONE_NEWIPC != 0 {
            crate::namespaces::unshare_ipc(task);
            any = true;
        }
        if let Some(ns) = time_ns {
            crate::time_ns::set_for_children(task, ns);
            any = true;
        }
    }

    // CLONE_NEWCGROUP — pin the calling process's current cgroup as its
    // cgroup-namespace root so /proc/self/cgroup renders relative to it.
    #[cfg(all(feature = "cgroup", feature = "container"))]
    if flags & CLONE_NEWCGROUP != 0 {
        let task = current_task_id();
        let pid = task_to_pid_raw(task).unwrap_or(task);
        // `copy_cgroup_ns` stamps the creating task's user namespace onto the
        // new cgroup namespace; `setns` into it is measured against that.
        narf_filesystem::cgroupfs::unshare_cgroup_ns_owned_by(pid, ns_owner_for(current_task_id()));
        any = true;
    }

    // CLONE_FILES — `unshare_fd` builds a private copy of a shared fd table,
    // and `ksys_unshare` swaps it in with the other results only once every
    // fallible step above has succeeded.
    if flags & CLONE_FILES != 0 {
        crate::fd::unshare_table(current_task_id());
        any = true;
    }

    // Honour the no-op path (no NS bits set) as success — Linux unshare
    // returns 0 with flags=0.
    let _ = any;
    crate::perf_event::on_namespaces(current_task_id());
    ctx.set_return(SyscallReturn::ok(0));
}
