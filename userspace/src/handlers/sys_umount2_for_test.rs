// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

#[doc(hidden)]
pub fn sys_umount2_for_test(ctx: &mut dyn TrapContext) {
    sys_umount2(ctx);
}
