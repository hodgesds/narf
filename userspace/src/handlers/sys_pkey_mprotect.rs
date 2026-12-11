// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pkey_mprotect(addr, len, prot, pkey)`: `mprotect` that also gives the pages
/// a protection key. With -1 it is `mprotect`.
pub(crate) fn sys_pkey_mprotect(ctx: &mut dyn TrapContext) {
    let key = ctx.args().arg3 as i32;
    handler_sys_mprotect::do_mprotect_pkey(ctx, key);
}
