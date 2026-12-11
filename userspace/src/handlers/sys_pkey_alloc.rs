// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pkey_alloc(flags, access_rights)`: the lowest free key of the address
/// space, with these rights for the calling thread.
pub(crate) fn sys_pkey_alloc(ctx: &mut dyn TrapContext) {
    const PKEY_ACCESS_MASK: u64 = 0b11;
    let a = *ctx.args();
    if a.arg0 != 0 || a.arg1 & !PKEY_ACCESS_MASK != 0 {
        return ctx.set_return(errno_ret(EINVAL));
    }
    let Some(aspace) = current_address_space() else {
        return ctx.set_return(no_address_space());
    };
    let Some(key) = aspace.protection_keys().alloc() else {
        return ctx.set_return(errno_ret(ENOSPC));
    };
    #[cfg(target_arch = "x86_64")]
    if !narf_arch::x86_64::pku::set_current_rights(key, a.arg1 as u32) {
        // Only a program that freed key 0 gets here on such a CPU.
        aspace.protection_keys().free(i32::from(key));
        return ctx.set_return(errno_ret(EINVAL));
    }
    ctx.set_return(SyscallReturn::ok(u64::from(key)));
}
