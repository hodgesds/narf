// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `set_mempolicy(mode, nodemask, maxnode)` — Linux `kernel_set_mempolicy`:
/// the mode and its flags (`sanitize_mpol_flags`), then the node mask
/// (`get_nodes`), then `do_set_mempolicy`.
pub(crate) fn sys_set_mempolicy(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let mode = a.arg0 as u32;
    if !mpol_mode_valid(mode) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let nodemask = match mpol_get_nodes(a.arg1, a.arg2) {
        Ok(nodes) => nodes,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if !mpol_policy_shape_valid(mode, nodemask) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    let allowed = online_mems_allowed(task);
    if !mpol_initial_nodemask_valid(mode, nodemask, allowed) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Publish possibility before the table mutation. A racing fault may
    // conservatively enter the locks early, but cannot miss this policy after
    // the syscall returns.
    CUSTOM_MEMPOLICY_POSSIBLE.store(true, core::sync::atomic::Ordering::Release);
    install_mempolicy_hooks();
    let policy = if mode & !MPOL_MODE_FLAGS == narf_memory::MPOL_DEFAULT {
        // `mpol_new` returns no policy, whatever the flags.
        StoredPolicy::DEFAULT
    } else {
        StoredPolicy {
            mode,
            nodemask,
            home_node: u32::MAX,
        }
    };
    {
        // The policy and where its interleave cycle begins change together. The rest looks
        // the address space up, which is not for a lock that page faults take
        // (`do_set_mempolicy` holds `task_lock` for no more either).
        let mut policies = MEMPOLICY_TABLE.lock();
        policies
            .get_or_insert_with(alloc::collections::BTreeMap::new)
            .insert(task, policy);
        INTERLEAVE_INDEX_TABLE
            .lock()
            .get_or_insert_with(alloc::collections::BTreeMap::new)
            .insert(task, 0);
    }
    ensure_numa_balance_state(task);
    ctx.set_return(SyscallReturn::ok(0));
}
