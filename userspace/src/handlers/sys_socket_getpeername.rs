// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `getpeername(fd, addr_out, addrlen_inout)`.
pub(crate) fn sys_socket_getpeername(ctx: &mut dyn TrapContext) {
    sys_socket_get_addr(ctx, true);
}
