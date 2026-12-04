// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `preadv(fd, iov, iovcnt, offset)` — positioned vectored read.
pub(crate) fn sys_preadv(ctx: &mut dyn TrapContext) {
    preadv_pwritev(ctx, false, false);
}
