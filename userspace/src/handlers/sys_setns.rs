// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;
#[cfg(feature = "container")]
use crate::namespaces::{HeldNs, NsFlavour};
#[cfg(feature = "container")]
use narf_lib::tcb_arena::TcbArc;

/// The namespaces that `setns` with a pidfd takes, in the order in which
/// `validate_nsset` installs them.
#[cfg(feature = "container")]
const JOINED: &[NsFlavour] = &[
    NsFlavour::User,
    NsFlavour::Mnt,
    NsFlavour::Uts,
    NsFlavour::Ipc,
    NsFlavour::Pid,
    #[cfg(feature = "cgroup")]
    NsFlavour::Cgroup,
    NsFlavour::Net,
    NsFlavour::Time,
];

/// `check_setns_flags`, and the look at the task in `validate_nsset`: the
/// namespaces of the task that `pidfd` stands for which `flags` names, all taken
/// before the first of them is looked at.
#[cfg(feature = "container")]
fn namespaces_by_pidfd(
    caller: u64,
    pidfd: &crate::pidfd::PidFdState,
    flags: u64,
) -> Result<alloc::vec::Vec<HeldNs>, i64> {
    let known = (JOINED.iter()).fold(0, |known, flavour| known | flavour.clone_flag());
    if flags == 0 || flags & !known != 0 {
        return Err(EINVAL);
    }
    let target = pidfd_task(pidfd).ok_or(ESRCH)?;
    // `ptrace_may_access(tsk, PTRACE_MODE_READ_REALCREDS)`.
    if !ptrace_may_access(caller, target) {
        return Err(EPERM);
    }
    let set = (JOINED.iter())
        .filter(|flavour| flags & flavour.clone_flag() != 0)
        .map(|flavour| Some(namespace_fd_for_task(target, *flavour)?.held().clone()))
        .collect::<Option<_>>();
    // A task that has exited has no `nsproxy`, whatever is asked for.
    if target != caller && crate::task::task_has_exited(target) {
        return Err(ESRCH);
    }
    set.ok_or(ESRCH)
}

/// `validate_ns` for each of `set`, then `commit_nsset`: the caller joins all of
/// them, or none.
#[cfg(feature = "container")]
fn join(caller: u64, set: &[HeldNs]) -> Result<(), i64> {
    let user_ns = set.iter().find_map(|held| match held {
        HeldNs::User(ns) => Some(ns.as_ref()),
        _ => None,
    });
    let mut root = None;
    for held in set {
        match setns_install_check(caller, held, user_ns) {
            SetnsVerdict::Ok => {}
            SetnsVerdict::Einval => return Err(EINVAL),
            SetnsVerdict::Eperm => return Err(EPERM),
            SetnsVerdict::Eusers => return Err(EUSERS),
        }
        // `mntns_install`: "Find the root".
        if let HeldNs::Mnt(mnt) = held {
            root = Some(mnt.store().namespace_root_mount().ok_or(ENOENT)?);
        }
    }
    // A time namespace also changes the memory of the caller, which can fail.
    // Nothing else has changed then.
    for held in set {
        if let HeldNs::Time(ns) = held {
            crate::time_ns::join(caller, ns)?;
        }
    }
    let outer = task_to_pid_raw(caller).unwrap_or(caller);
    for held in set {
        match held {
            HeldNs::Time(_) => {}
            // Rejoining the INITIAL mount namespace drops the per-task override
            // rather than installing it — the initial namespace borrows the
            // global registry, and a task that never left it has no entry at
            // all.
            HeldNs::Mnt(mnt) if mnt.id() == narf_filesystem::NS_INIT_ID_MNT => {
                install_initial_mount_namespace(caller);
            }
            HeldNs::Mnt(mnt) => install_mount_namespace(caller, mnt.clone()),
            // Joining a user namespace ends in `set_cred_user_ns`, as creating
            // one does (`userns_install`): a full capability set, bound to
            // that namespace. The re-entry EINVAL above keeps that from being
            // a way to regain dropped capabilities.
            _ => {
                crate::namespaces::install_held_ns(caller, outer, held, 0);
            }
        }
    }
    if let Some(root) = root {
        // "Update the pwd and root". Nobody else has them
        // (`setns_install_check`), and where they were is in the namespace that
        // the caller left.
        let pin = || Some((TcbArc::clone(&root.root), root.id));
        let active = || Some(TcbArc::clone(&root.active));
        set_fs_root(caller, root.path.clone(), active(), pin());
        set_fs_pwd(caller, alloc::string::String::from("/"), active(), pin());
    }
    crate::perf_event::on_namespaces(caller);
    Ok(())
}

/// `kernel/nsproxy.c::SYSCALL_DEFINE2(setns, int fd, int flags)`:
///
/// ```text
///   if (fd_empty(f))                      return -EBADF;
///   if (proc_ns_file(fd_file(f))) {
///           ns = get_proc_ns(...);
///           if (flags && (ns->ns_type != flags)) err = -EINVAL;
///   } else if (!IS_ERR(pidfd_pid(fd_file(f)))) {
///           err = check_setns_flags(flags);        /* -EINVAL */
///   } else {
///           err = -EINVAL;
///   }
/// ```
///
/// All four failures were the bare `-1` sentinel, i.e. EPERM. That is the
/// one answer setns(2) never gives for these, and it is actively misleading:
/// a container runtime that gets EPERM from setns concludes it is running
/// unprivileged and abandons the join, when the real fault is a descriptor
/// it closed too early (EBADF) or an `nstype` that does not match the
/// namespace the fd names (EINVAL) — both of which it can fix and retry.
///
/// The EBADF/EINVAL split is exactly Linux's: "not an open descriptor" is
/// EBADF, "an open descriptor that is neither a namespace file nor a pidfd" is
/// EINVAL. The split is decided from the fd table alone, so it holds in builds
/// without the `container` namespace bundle too — there, no descriptor can ever
/// be a namespace file and no process has a namespace to join, so every open fd
/// is EINVAL.
///
/// The capability test is the per-flavour `install` hook's, and it runs LAST:
/// after -EBADF for a closed descriptor, after -EINVAL for one that is not a
/// namespace file, and after -EINVAL for a namespace of the wrong type. An
/// unprivileged caller that passes an ordinary fd learns its argument was
/// wrong, not that it lacked privilege.
///
/// See [`setns_install_check`] for the rules themselves — CAP_SYS_ADMIN in
/// both the target's and the caller's user namespace, plus CAP_SYS_CHROOT for
/// a mount namespace, and a different rule entirely for a user namespace.
pub(crate) fn sys_setns(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Both arguments are `int`: the upper 32 bits of the syscall registers
    // are not part of the call. A negative fd can never name an open file,
    // so it takes the same -EBADF as an unoccupied slot.
    let fd = args.arg0 as i32;
    let caller = current_task_id();

    // `fd_empty(f)` → -EBADF. `fdget` leaves out O_PATH files (FMODE_PATH).
    let ops = u32::try_from(fd).ok().and_then(|fd| {
        crate::fd::with_table(caller, |t| {
            if t.status_flags(fd)? & crate::fd::O_PATH != 0 {
                return None;
            }
            Some(t.get(fd)?.ops.clone())
        })
        .flatten()
    });
    let Some(ops) = ops else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };

    #[cfg(feature = "container")]
    {
        let flags = args.arg1 as u32 as u64;
        let held = ops
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::namespaces::NsFd>())
            .map(|nsfd| nsfd.held().clone());
        let joined = if let Some(held) = held {
            // One opened from /proc/<pid>/ns/<flavour>. The held `Arc` keeps the
            // namespace alive even after its originator exited.
            if flags != 0 && flags != held.flavour().clone_flag() {
                Err(EINVAL)
            } else {
                join(caller, core::slice::from_ref(&held))
            }
        } else if let Some(pidfd) = crate::pidfd::state_of(&*ops) {
            namespaces_by_pidfd(caller, &pidfd, flags).and_then(|set| join(caller, &set))
        } else {
            Err(EINVAL)
        };
        ctx.set_return(match joined {
            Ok(()) => SyscallReturn::ok(0),
            Err(errno) => errno_ret(errno),
        });
    }

    // Linux setns(2) takes ONLY an fd; the old "legacy TaskId path"
    // reinterpreted the fd NUMBER as an outer pid and joined that process's
    // namespaces with NO pid-namespace translation — a containment hazard
    // reachable by any caller passing a stray integer, and non-Linux. No caller
    // or test depended on it (#34).
    #[cfg(not(feature = "container"))]
    {
        drop(ops);
        ctx.set_return(errno_ret(EINVAL));
    }
}
