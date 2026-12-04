// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

#[cfg(feature = "container")]
#[doc(hidden)]
pub fn sys_pivot_root_for_test(ctx: &mut dyn TrapContext) {
    sys_pivot_root(ctx);
}
