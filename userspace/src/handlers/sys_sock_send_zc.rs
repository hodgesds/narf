// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_sock_send_zc(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let buf_id = args.arg1 as u32;
    let off = args.arg2;
    let len = args.arg3;
    let _flags = args.arg4 as u32;
    // Per-branch errnos (the old bare -1 sentinel reached libc as EPERM for
    // every failure). Modelled on sendmsg(2): a bad/unknown registered buffer
    // or out-of-range slice is -EFAULT (bad send buffer), a bad fd is -EBADF,
    // a non-socket fd is -ENOTSOCK, and a send failure carries the socket's
    // own errno.
    let task = current_task_id();
    let (vaddr, slice_len) = match crate::socket::registered_buffer_slice(task, buf_id, off, len) {
        Some(s) => s,
        None => {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    };
    let sock = match current_socket_result(fd) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // "Zero-copy" in the NARF sense: copy once under SMAP bracket into
    // a kernel staging buffer, then hand to the socket dispatcher.
    // A real NIC TX path will map this as a DMA descriptor instead —
    // that upgrade lands when the NIC driver does; for now the
    // AF_UNIX/loopback path requires a kernel-owned buffer.
    // An oversized length is clamped as send(2) clamps it: a stream takes a
    // prefix, a datagram protocol answers -EMSGSIZE.
    let n_bytes = (slice_len as usize).min(MAX_USER_COPY);
    // SAFETY: vaddr lies in a buffer whose range was checked when it was
    // registered; the guarded copy checks it again and reports a fault.
    let kbuf = match unsafe { copy_from_user_vec(vaddr, n_bytes) } {
        Ok(kbuf) => kbuf,
        Err(errno) => {
            ctx.set_return(errno_ret(errno as i64));
            return;
        }
    };
    match sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: &kbuf,
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(n) => ctx.set_return(SyscallReturn::ok(n)),
        // Propagate the socket's real send errno (EPIPE, ECONNRESET, ENOTCONN,
        // EAGAIN, …) instead of a blanket -1/EPERM.
        crate::socket::SocketOpResult::Err(e) => {
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64))
        }
        _ => ctx.set_return(errno_ret(EINVAL)), // no other variant expected for Send
    }
}
