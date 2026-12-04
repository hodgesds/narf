// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_getdents(ctx: &mut dyn TrapContext) {
    super::handler_sys_getdents64::sys_getdents_common(ctx, true);
}
