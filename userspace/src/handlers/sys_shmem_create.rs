// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_shmem_create(ctx: &mut dyn TrapContext) {
    let len = ctx.args().arg0;
    let v = match shmem_vtable() {
        Some(v) => v,
        None => {
            ctx.set_return(SyscallReturn::invalid_op());
            return;
        }
    };
    let h = (v.create)(current_process_id(), len);
    if h == 0 {
        ctx.set_return(SyscallReturn::invalid_op());
        return;
    }
    // The pages stay in RAM for as long as the region does, so they count
    // against the user's RLIMIT_MEMLOCK, as those of SHM_LOCK do and together
    // with them.
    let (user_ns, uid) = current_lock_user();
    let authority = current_mlock_authority();
    let counted = (v.lock)(
        h,
        user_ns,
        uid,
        authority.limit_bytes,
        authority.bypass_limit,
    );
    if counted.is_err() {
        let _ = (v.destroy)(h);
        ctx.set_return(SyscallReturn::invalid_op());
        return;
    }
    ctx.set_return(SyscallReturn::ok(h));
}
