// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Upper bound on the optval bytes copied in for one setsockopt.
const SETSOCKOPT_MAX_COPY: usize = 4096;

/// `setsockopt(fd, level, optname, opt_val, opt_len)`.
/// Linux ref: net/socket.c:SYSCALL_DEFINE5(setsockopt, ...).
pub(crate) fn sys_socket_setsockopt(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let level = args.arg1 as u32;
    let name = args.arg2 as u32;
    let val_ptr = args.arg3;
    let val_len = args.arg4 as usize;
    // Linux __sys_setsockopt: sockfd_lookup_light → -EBADF / -ENOTSOCK, then
    // do_sock_setsockopt `optlen < 0 → -EINVAL`, then the option handler's own
    // length check (`optlen < sizeof(int) → -EINVAL` for int options; a zero
    // optlen is legal for SO_BINDTODEVICE, where it unbinds) and finally its
    // copy_from_user of optval → -EFAULT.
    let sock = match current_socket_result(fd) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if (val_len as i32) < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `alg_setsockopt` reads `optval` itself, per option: a key is as long
    // as `net.core.optmem_max` allows (no page clamp), and
    // `ALG_SET_AEAD_AUTHSIZE` takes its value from `optlen` and never
    // touches `optval`.
    if sock.domain == crate::socket::AF_ALG && level == crate::socket::SOL_ALG {
        let mut fetch = |dst: &mut [u8]| {
            // SAFETY: AS active; copy_from_user range-checks `[val_ptr,
            // val_ptr + dst.len())` and brackets SMAP.
            unsafe { copy_from_user(dst, val_ptr) }.is_ok()
        };
        let ret = match sock.alg_setsockopt(level, name, val_len as u32 as usize, &mut fetch) {
            Ok(()) => SyscallReturn::ok(0),
            Err(e) => errno_ret(e as i64),
        };
        ctx.set_return(ret);
        return;
    }
    // Few NARF-modelled options are larger than a page. Linux copies at
    // most the option's own size from optval, so clamp rather than reject a
    // longer buffer.
    let mut val_len = val_len as u32 as usize;
    if sock.filter_header(level, name).is_some() {
        // `ipv6_set_mcast_msfilter` and the like for IPv4 take all that the option
        // memory of a socket could hold, and do not look at more.
        if val_len > narf_filesystem::procfs::sys_net::optmem_max(sock.net_ns_id()) {
            ctx.set_return(errno_ret(ENOBUFS));
            return;
        }
    } else if level == crate::socket::IPPROTO_IPV6 && name == crate::socket::IPV6_FLOWLABEL_MGR {
        // The options of the label are behind the request.
        val_len = val_len.min(crate::socket::FLOW_LABEL_REQUEST_MAX);
    } else if level == crate::socket::IPPROTO_IPV6 && name == crate::socket::IPV6_2292PKTOPTIONS {
        // Control messages, whose length has a limit of its own.
        val_len = val_len.min(crate::socket::PKTOPTIONS_MAX + 1);
    } else {
        val_len = val_len.min(SETSOCKOPT_MAX_COPY);
    }
    let mut buf = alloc::vec![0u8; val_len];
    // SAFETY: AS active; SMAP bracket inside copy_from_user. A NULL/faulting
    // optval is caught here → -EFAULT.
    if val_len != 0 && unsafe { copy_from_user(&mut buf, val_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // `ipv6_flowlabel_get` tells the program which label it was given; a fault then is
    // no error.
    if sock.domain == crate::socket::AF_INET6
        && level == crate::socket::IPPROTO_IPV6
        && name == crate::socket::IPV6_FLOWLABEL_MGR
    {
        match sock.flow_label_set(&buf) {
            Ok(given) => {
                if let Some(label) = given {
                    let label = label.to_be_bytes();
                    // SAFETY: AS active; copy_to_user range-checks the four bytes at the
                    // label of the request, and brackets SMAP.
                    let _ = unsafe { copy_to_user(val_ptr.wrapping_add(16), &label) };
                }
                ctx.set_return(SyscallReturn::ok(0));
            }
            Err(errno) => ctx.set_return(errno_ret(i64::from(errno))),
        }
        return;
    }
    match sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level,
        name,
        value: &buf,
    }) {
        crate::socket::SocketOpResult::Ok(_) => ctx.set_return(SyscallReturn::ok(0)),
        // -ENOPROTOOPT (unknown option), -EINVAL, -EPERM, … from the handler.
        crate::socket::SocketOpResult::Err(e) => {
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
        }
        _ => ctx.set_return(errno_ret(EINVAL)), // unreachable
    }
}
