// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pkey_free(pkey)`. Like Linux it does not look for pages that have the key.
pub(crate) fn sys_pkey_free(ctx: &mut dyn TrapContext) {
    let key = ctx.args().arg0 as i32;
    let Some(aspace) = current_address_space() else {
        return ctx.set_return(no_address_space());
    };
    ctx.set_return(if aspace.protection_keys().free(key) {
        SyscallReturn::ok(0)
    } else {
        errno_ret(EINVAL)
    });
}
