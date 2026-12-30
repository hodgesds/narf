// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `migrate_pages(pid, maxnode, old_nodes, new_nodes)` — migrate the
/// caller's resident private pages between NUMA node sets.
///
/// `mm/mempolicy.c::kernel_migrate_pages` fixes both the codes and the order
/// in which they are decided:
///
/// ```text
///     err = get_nodes(old, old_nodes, maxnode);   /* -EINVAL / -EFAULT */
///     if (err) goto out;
///     err = get_nodes(new, new_nodes, maxnode);   /* -EINVAL / -EFAULT */
///     if (err) goto out;
///     task = pid ? find_task_by_vpid(pid) : current;
///     if (!task) { err = -ESRCH; goto out; }
///     err = -EINVAL;
///     if (!ptrace_may_access(task, PTRACE_MODE_READ_REALCREDS)) {
///             err = -EPERM; goto out_put;
///     }
/// ```
///
/// Two divergences mattered here.
///
/// **ESRCH vs EPERM.** A pid that does not resolve is ESRCH; only a pid that
/// *does* resolve but fails the ptrace check is EPERM. `numactl --all
/// --pid=N`, and every NUMA balancer that walks `/proc` and migrates each
/// process it finds, races process exit constantly: ESRCH means "it died,
/// move on to the next pid", EPERM means "you are not privileged enough" and
/// makes the tool abort with a permissions diagnostic that sends the operator
/// hunting for a capability that was never the problem.
///
/// **Order.** The node-mask arguments are validated *before* the pid is
/// resolved, so a malformed nodemask beats a stale pid. Doing the pid first
/// reported ESRCH/EPERM for a request that Linux rejects as EINVAL/EFAULT
/// regardless of which process it named.
pub(crate) fn sys_migrate_pages(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    // get_nodes() x2 — both node masks are read and validated before the
    // target task is looked up.
    let masks = mpol_get_nodes(a.arg2, a.arg1)
        .and_then(|old| mpol_get_nodes(a.arg3, a.arg1).map(|new| (old, new)));
    let (old_nodes, new_nodes) = match masks {
        Ok(masks) => masks,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };

    // `kernel_migrate_pages` (mm/mempolicy.c:1882-1899): `pid ?
    // find_task_by_vpid(pid) : current` in the CALLER's pid namespace — any
    // thread, a non-leader's tid included — else -ESRCH; then
    // ptrace_may_access, else -EPERM.
    if let Err(errno) = resolve_mm_target(current_task_id(), a.arg0 as i32) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    // The target shares the caller's address space, so one cpuset answers for
    // both: a node outside it needs CAP_SYS_NICE, and is left out then.
    let allowed = online_mems_allowed(current_task_id());
    if new_nodes & !allowed != 0 && !capable(CAP_SYS_NICE) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let new_nodes = new_nodes & allowed;
    if new_nodes == 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let Some(as_ref) = current_address_space() else {
        ctx.set_return(no_address_space());
        return;
    };
    if old_nodes == 0 {
        // `do_migrate_pages` finds nothing to move.
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // `MPOL_MF_MOVE_ALL` for whoever may, else `MPOL_MF_MOVE`.
    let all = capable(CAP_SYS_NICE);
    // SAFETY: the current task owns/uses this live address space.
    match unsafe { as_ref.migrate_pages_between(old_nodes, new_nodes, all) } {
        Ok(failed) => ctx.set_return(SyscallReturn::ok(failed as u64)),
        Err(_) => ctx.set_return(errno_ret(EINVAL)),
    }
}
