// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pwritev(fd, iov, iovcnt, offset)` — positioned vectored write.
pub(crate) fn sys_pwritev(ctx: &mut dyn TrapContext) {
    preadv_pwritev(ctx, true, false);
}
