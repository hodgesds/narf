// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `get_mempolicy(mode, nodemask, maxnode, addr, flags)` — report the
/// policy in force. Honors the query flags:
/// - `MPOL_F_ADDR`: report the policy of the mapping at `addr`,
///   `MPOL_DEFAULT` when it has none.
/// - `MPOL_F_NODE` (with `MPOL_F_ADDR`): write the node the page at
///   `addr` would allocate from into `*mode`.
/// - `MPOL_F_MEMS_ALLOWED`: write the set of allowed nodes into the
///   nodemask (all online nodes here).
pub(crate) fn sys_get_mempolicy(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let mode_ptr = a.arg0;
    let nodemask_ptr = a.arg1;
    let addr = a.arg3;
    let task = current_task_id();
    let valid_flags = MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED;
    if a.arg4 & !u64::from(valid_flags) != 0
        || (nodemask_ptr != 0 && a.arg2 < u64::from(numa_node_count()))
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let flags = a.arg4 as u32;
    // `kernel_get_mempolicy`: the mode goes out first, then the mask.
    let answer = |ctx: &mut dyn TrapContext, word: i32, nodes: u64| {
        // SAFETY: mode_ptr is the user int out-pointer; copy_to_user validates it.
        if mode_ptr != 0 && unsafe { copy_to_user(mode_ptr, &word.to_le_bytes()) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let stored = if nodemask_ptr != 0 {
            mpol_put_nodes(nodemask_ptr, nodes, a.arg2)
        } else {
            Ok(())
        };
        ctx.set_return(match stored {
            Ok(()) => SyscallReturn::ok(0),
            Err(errno) => errno_ret(errno),
        });
    };

    if flags & MPOL_F_MEMS_ALLOWED != 0 {
        if flags & (MPOL_F_NODE | MPOL_F_ADDR) != 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        // Report the cgroup-constrained mask of nodes this task may use.
        answer(ctx, 0, online_mems_allowed(task));
        return;
    }
    if addr != 0 && flags & MPOL_F_ADDR == 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    let as_ref = if flags & MPOL_F_ADDR != 0 {
        let Some(as_ref) = current_address_space() else {
            ctx.set_return(errno_ret(EFAULT));
            return;
        };
        if !as_ref.contains_address(VirtAddr::new(addr)) {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        Some(as_ref)
    } else {
        None
    };

    // `do_get_mempolicy`: an address without a policy of its own answers
    // MPOL_DEFAULT; the task's policy is not looked at.
    let policy = if flags & MPOL_F_ADDR != 0 {
        told_vma_policy(mbind_scope(), addr).unwrap_or(StoredPolicy::DEFAULT)
    } else {
        task_policy(task)
    };

    let out_word: i32 = match as_ref {
        Some(as_ref) if flags & MPOL_F_NODE != 0 => {
            let phys = if let Some(phys) = mapped_phys(&as_ref, addr) {
                Some(phys)
            } else {
                publish_mempolicy_for_fault(addr);
                // SAFETY: `addr` belongs to a mapped region in the current
                // live address space; this mirrors Linux lookup_node's GUP
                // fault-in behavior.
                let populated = unsafe { as_ref.demand_alloc_page(VirtAddr::new(addr)).is_ok() };
                clear_mempolicy_for_fault();
                if populated {
                    mapped_phys(&as_ref, addr)
                } else {
                    None
                }
            };
            let Some(phys) = phys else {
                ctx.set_return(errno_ret(EFAULT));
                return;
            };
            numa_node_for_phys(phys) as i32
        }
        None if flags & MPOL_F_NODE != 0 => {
            let policy_mode = policy.mode & !MPOL_MODE_FLAGS;
            if !matches!(
                policy_mode,
                narf_memory::MPOL_INTERLEAVE | narf_memory::MPOL_WEIGHTED_INTERLEAVE
            ) {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let mask = mpol_effective_nodemask(policy, online_mems_allowed(task));
            narf_memory::interleave_node_at(
                mask,
                policy_mode == narf_memory::MPOL_WEIGHTED_INTERLEAVE,
                task_interleave_index(task, false),
            ) as i32
        }
        _ => (mpol_mode(policy) | (policy.mode & MPOL_MODE_FLAGS)) as i32,
    };
    // The mask the user gave when the policy keeps it
    // (`mpol_store_user_nodemask`), else the nodes in use
    // (`get_policy_nodemask`).
    let nodes = if policy.mode & (MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES) != 0 {
        policy.nodemask
    } else {
        mpol_nodes(policy, online_mems_allowed(task))
    };
    answer(ctx, out_word, nodes);
}
