// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `rseq(rseq, len, flags, sig)` — register or unregister the calling
/// thread's restartable-sequence area (Linux `kernel/rseq.c`). The
/// registration and the return-to-user work it asks for are
/// [`crate::rseq`].
pub(crate) fn sys_rseq(ctx: &mut dyn TrapContext) {
    crate::rseq::sys_rseq(ctx);
}
