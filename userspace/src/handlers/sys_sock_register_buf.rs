// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_sock_register_buf(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let ptr = args.arg0;
    let len = args.arg1;
    let task = current_task_id();
    // Modelled on io_uring IORING_REGISTER_BUFFERS (io_uring/rsrc.c): a NULL
    // buffer base with a non-zero length is -EFAULT (io_sqe_buffer_register:
    // `if (!iov->iov_base) { if (iov->iov_len) return -EFAULT; ... }`), and a
    // zero length is ALSO -EFAULT (io_validate_user_buf_range: `if (ulen >
    // SZ_1G || !ulen) return -EFAULT`). NARF does not implement sparse (NULL +
    // len 0) registrations, so both bad-base and zero-len reject with -EFAULT.
    // More buffers than IORING_MAX_REG_BUFFERS is -EINVAL.
    match crate::socket::register_user_buffer(task, ptr, len) {
        Ok(id) => ctx.set_return(SyscallReturn::ok(id as u64)),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}
