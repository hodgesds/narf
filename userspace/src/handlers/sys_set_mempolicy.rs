// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `set_mempolicy(mode, nodemask, maxnode)`.
pub(crate) fn sys_set_mempolicy(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let mode = a.arg0 as u32;
    if !mpol_mode_valid(mode) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if a.arg2 > 64 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let nodemask = if a.arg1 != 0 {
        let mut bytes = [0u8; 8];
        // SAFETY: copy_from_user validates the one-word nodemask.
        if unsafe { copy_from_user(&mut bytes, a.arg1) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        u64::from_ne_bytes(bytes)
    } else {
        0
    };
    let maxnode_mask = if a.arg2 == 0 || a.arg2 == 64 {
        u64::MAX
    } else {
        (1u64 << a.arg2) - 1
    };
    let online = numa_node_count().min(64);
    let online_mask = if online == 64 {
        u64::MAX
    } else {
        (1u64 << online) - 1
    };
    if nodemask & !maxnode_mask != 0 || nodemask & !online_mask != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if !mpol_policy_shape_valid(mode, nodemask) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    let allowed = narf_scheduler::task_mems_allowed(task) & online_mask;
    if !mpol_initial_nodemask_valid(mode, nodemask, allowed) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Publish possibility before the table mutation. A racing fault may
    // conservatively enter the locks early, but cannot miss this policy after
    // the syscall returns.
    CUSTOM_MEMPOLICY_POSSIBLE.store(true, core::sync::atomic::Ordering::Release);
    narf_memory::hugetlb::install_policy_nodes_hook(hugetlb_policy_nodes);
    let mut g = MEMPOLICY_TABLE.lock();
    g.get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(
            task,
            StoredPolicy {
                mode,
                nodemask,
                home_node: u32::MAX,
            },
        );
    INTERLEAVE_INDEX_TABLE
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(task, 0);
    ensure_numa_balance_state(task);
    ctx.set_return(SyscallReturn::ok(0));
}

/// `mm/mempolicy.c::init_nodemask_of_mempolicy` for the calling task: the
/// nodes `nr_hugepages_mempolicy` writes resize on, or `None` for the default
/// policy (which resizes on every node with memory).
fn hugetlb_policy_nodes() -> Option<u64> {
    let task = current_task_id();
    let policy = MEMPOLICY_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())?;
    match policy.mode & !MPOL_MODE_FLAGS {
        narf_memory::MPOL_LOCAL => Some(1u64 << narf_memory::frame::local_node()),
        narf_memory::MPOL_PREFERRED if policy.nodemask == 0 => {
            Some(1u64 << narf_memory::frame::local_node())
        }
        narf_memory::MPOL_PREFERRED
        | narf_memory::MPOL_PREFERRED_MANY
        | narf_memory::MPOL_BIND
        | narf_memory::MPOL_INTERLEAVE
        | narf_memory::MPOL_WEIGHTED_INTERLEAVE => Some(policy.nodemask),
        _ => None,
    }
}
