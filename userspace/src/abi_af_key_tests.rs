// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Interface constants from include/uapi/linux/pfkeyv2.h (GPL-2.0 WITH
// Linux-syscall-note) and include/linux/socket.h (AF_KEY).
// Related Linux source (v7.3-rc4): net/key/af_key.c (pfkey_create,
// pfkey_sendmsg, pfkey_recvmsg, pfkey_ops, pfkey_promisc),
// include/uapi/linux/pfkeyv2.h.
// Linux kernel credits: see LICENSES.md.

//! `AF_KEY` (PF_KEY v2) through the syscall surface: `socket` with
//! `pfkey_create`'s checks, `sendmsg` / `recvmsg` of PF_KEY messages
//! (header errors fail the call, later errors come back as messages),
//! `MSG_TRUNC`, `poll`, promiscuous listeners, `SOL_SOCKET` options and
//! the `sock_no_*` operations. The PF_KEY engine itself is covered by
//! the `net/ipsec` kernel tests.

use alloc::vec::Vec;

use crate::abi_test_support::*;

const AF_KEY: u64 = 15;
const PF_KEY_V2: u64 = 2;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOL_SOCKET: u64 = 1;
const SO_RCVBUF: u64 = 8;
const SOL_IP: u64 = 0;
const IP_TOS: u64 = 1;
const MSG_OOB: u64 = 0x1;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const CAP_NET_ADMIN_BIT: u64 = 1 << 12;

const SADB_REGISTER: u8 = 7;
const SADB_X_PROMISC: u8 = 11;
const SADB_SATYPE_UNSPEC: u8 = 0;
const SADB_SATYPE_ESP: u8 = 3;
const SADB_EXT_SUPPORTED_ENCRYPT: u16 = 15;
/// `sadb_msg_errno` of a second `SADB_REGISTER` for one SA type.
const EEXIST_U8: u8 = 17;

fn sys(s: Syscall, args: SyscallArgs) -> i64 {
    call(s.raw(), args).unwrap_or(i64::MIN)
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

fn socket(family: u64, kind: u64, protocol: u64) -> i64 {
    sys(Syscall::SocketOpen, a2(family, kind, protocol))
}

fn key_socket() -> Result<u64, &'static str> {
    match socket(AF_KEY, SOCK_RAW, PF_KEY_V2) {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_KEY, SOCK_RAW, PF_KEY_V2) failed"),
    }
}

/// A header-only PF_KEY v2 message.
fn msg(ty: u8, satype: u8, seq: u32) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[0] = PF_KEY_V2 as u8;
    m[1] = ty;
    m[3] = satype;
    m[4..6].copy_from_slice(&2u16.to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    m[12..16].copy_from_slice(&77u32.to_ne_bytes());
    m
}

fn send(fd: u64, data: &[u8], flags: u64) -> i64 {
    let mut args = a3(fd, data.as_ptr() as u64, data.len() as u64, flags);
    args.arg4 = 0;
    args.arg5 = 0;
    sys(Syscall::SocketSend, args)
}

fn recv(fd: u64, buf: &mut [u8], flags: u64) -> i64 {
    sys(
        Syscall::SocketRecv,
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, flags),
    )
}

/// The next message, non-blocking.
fn next(fd: u64) -> Result<Vec<u8>, i64> {
    let mut buf = alloc::vec![0u8; 4096];
    match recv(fd, &mut buf, MSG_DONTWAIT) {
        n if n >= 0 => {
            buf.truncate(n as usize);
            Ok(buf)
        }
        e => Err(e),
    }
}

/// `sadb_msg_seq`.
fn seq_of(m: &[u8]) -> u32 {
    u32::from_ne_bytes([m[8], m[9], m[10], m[11]])
}

/// Every queued message.
fn drain(fd: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Ok(m) = next(fd) {
        out.push(m);
    }
    out
}

/// `recvmsg` into `buf`: the return value and `msg_flags`.
fn recvmsg(fd: u64, buf: &mut [u8], flags: u64) -> (i64, u32) {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
    iov[8..16].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
    let mut msg = [0u8; 56];
    msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    let n = sys(
        Syscall::SocketRecvMsg,
        a2(fd, msg.as_mut_ptr() as u64, flags),
    );
    (n, u32::from_ne_bytes([msg[48], msg[49], msg[50], msg[51]]))
}

fn revents(fd: u64) -> u16 {
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_ne_bytes());
    let _ = sys(Syscall::Poll, a2(pfd.as_mut_ptr() as u64, 1, 0));
    u16::from_ne_bytes([pfd[6], pfd[7]])
}

fn setopt(fd: u64, level: u64, name: u64, val: &[u8]) -> i64 {
    sys(
        Syscall::SocketSetSockOpt,
        SyscallArgs {
            arg0: fd,
            arg1: level,
            arg2: name,
            arg3: val.as_ptr() as u64,
            arg4: val.len() as u64,
            ..SyscallArgs::default()
        },
    )
}

fn getopt(fd: u64, level: u64, name: u64, out: &mut [u8]) -> i64 {
    let mut len = out.len() as u32;
    sys(
        Syscall::SocketGetSockOpt,
        SyscallArgs {
            arg0: fd,
            arg1: level,
            arg2: name,
            arg3: out.as_mut_ptr() as u64,
            arg4: (&mut len as *mut u32) as u64,
            ..SyscallArgs::default()
        },
    )
}

/// `pfkey_create`: `CAP_NET_ADMIN` first, then the type, then the protocol.
fn smoke_af_key_socket_create() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_set_caps(
            FAKE_TASK,
            crate::handlers::CAP_FULL_SET & !CAP_NET_ADMIN_BIT,
            crate::handlers::CAP_FULL_SET,
        );
        let denied = socket(AF_KEY, SOCK_RAW, PF_KEY_V2);
        let denied_dgram = socket(AF_KEY, SOCK_DGRAM, PF_KEY_V2);
        crate::handlers::__test_caps_reset();
        if denied != EPERM {
            return Err("AF_KEY without CAP_NET_ADMIN was not EPERM");
        }
        if denied_dgram != EPERM {
            return Err("the CAP_NET_ADMIN check does not come before the type check");
        }
        if socket(AF_KEY, SOCK_DGRAM, PF_KEY_V2) != ESOCKTNOSUPPORT {
            return Err("SOCK_DGRAM AF_KEY socket was not ESOCKTNOSUPPORT");
        }
        if socket(AF_KEY, SOCK_RAW, 1) != EPROTONOSUPPORT {
            return Err("protocol 1 (PF_KEY v1) was not EPROTONOSUPPORT");
        }
        if socket(AF_KEY, SOCK_RAW, 0) != EPROTONOSUPPORT {
            return Err("protocol 0 was not EPROTONOSUPPORT");
        }
        let mut sv = [0u8; 8];
        if sys(
            Syscall::SocketPair,
            a3(AF_KEY, SOCK_RAW, PF_KEY_V2, sv.as_mut_ptr() as u64),
        ) != EOPNOTSUPP
        {
            return Err("socketpair(AF_KEY) was not EOPNOTSUPP");
        }
        let fd = key_socket()?;
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_key", smoke_af_key_socket_create);

/// One `SADB_REGISTER` round trip, the errors `sendmsg` itself returns,
/// an error carried in a reply, `MSG_TRUNC` and `poll`.
fn smoke_af_key_send_recv() -> TestResult {
    with_setup(|| {
        let fd = key_socket()?;
        if revents(fd) != POLLOUT {
            return Err("an idle PF_KEY socket does not poll writable only");
        }
        let reg = msg(SADB_REGISTER, SADB_SATYPE_ESP, 7);
        if send(fd, &reg, 0) != 16 {
            return Err("SADB_REGISTER send did not return its length");
        }
        if revents(fd) != POLLIN | POLLOUT {
            return Err("a queued reply does not poll readable");
        }
        let r = next(fd).map_err(|_| "no SADB_REGISTER reply")?;
        if r.len() < 16
            || r[0] != PF_KEY_V2 as u8
            || r[1] != SADB_REGISTER
            || r[2] != 0
            || r[3] != SADB_SATYPE_ESP
            || usize::from(u16::from_ne_bytes([r[4], r[5]])) * 8 != r.len()
            || seq_of(&r) != 7
            || u32::from_ne_bytes([r[12], r[13], r[14], r[15]]) != 77
        {
            return Err("SADB_REGISTER reply header");
        }
        // The supported ciphers follow the header (`cbc(aes)` at least).
        let mut off = 16;
        let mut ciphers = false;
        while off + 8 <= r.len() {
            let len = usize::from(u16::from_ne_bytes([r[off], r[off + 1]])) * 8;
            if len == 0 {
                break;
            }
            if u16::from_ne_bytes([r[off + 2], r[off + 3]]) == SADB_EXT_SUPPORTED_ENCRYPT {
                ciphers = len > 8;
            }
            off += len;
        }
        if !ciphers {
            return Err("no SADB_EXT_SUPPORTED_ENCRYPT algorithms");
        }
        if next(fd) != Err(EAGAIN) {
            return Err("an empty PF_KEY socket was not EAGAIN");
        }
        if revents(fd) != POLLOUT {
            return Err("POLLIN stays after the queue drained");
        }
        // A second registration is refused in a reply; sendmsg succeeds.
        if send(fd, &reg, 0) != 16 {
            return Err("a refused SADB_REGISTER failed sendmsg");
        }
        let r = next(fd).map_err(|_| "no error reply")?;
        if r.len() != 16 || r[2] != EEXIST_U8 {
            return Err("the error reply does not carry EEXIST");
        }
        // Header errors fail the call and queue nothing.
        let mut v1 = reg;
        v1[0] = 1;
        if send(fd, &v1, 0) != EINVAL {
            return Err("a PF_KEY v1 header was not EINVAL");
        }
        if send(fd, &reg[..8], 0) != EMSGSIZE {
            return Err("a short header was not EMSGSIZE");
        }
        if send(fd, &reg, MSG_OOB) != EOPNOTSUPP {
            return Err("MSG_OOB was not EOPNOTSUPP");
        }
        if next(fd) != Err(EAGAIN) {
            return Err("a refused header queued a reply");
        }
        // Truncation: MSG_TRUNC in msg_flags, and as a flag the full length.
        let any = msg(SADB_REGISTER, SADB_SATYPE_UNSPEC, 8);
        let _ = send(fd, &any, 0);
        let mut small = [0u8; 8];
        let (n, flags) = recvmsg(fd, &mut small, MSG_DONTWAIT);
        if n != 8 || flags & MSG_TRUNC as u32 == 0 {
            return Err("a truncated recvmsg did not report MSG_TRUNC");
        }
        let _ = send(fd, &any, 0);
        let full = recv(fd, &mut small, MSG_DONTWAIT | MSG_TRUNC);
        if full <= 8 {
            return Err("recv(MSG_TRUNC) did not return the message length");
        }
        if next(fd) != Err(EAGAIN) {
            return Err("a truncated message stayed queued");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_key", smoke_af_key_send_recv);

/// `SADB_X_PROMISC`: a promiscuous socket sees other sockets' requests
/// and the replies to them.
fn smoke_af_key_promisc() -> TestResult {
    with_setup(|| {
        let a = key_socket()?;
        let b = key_socket()?;
        if send(b, &msg(SADB_X_PROMISC, 1, 1), 0) != 16 {
            return Err("SADB_X_PROMISC send failed");
        }
        // The (promiscuous) sender gets its broadcast twice, the other once.
        if drain(b).len() != 2 || drain(a).len() != 1 {
            return Err("SADB_X_PROMISC broadcast");
        }
        let _ = send(a, &msg(SADB_REGISTER, SADB_SATYPE_UNSPEC, 5), 0);
        let seen = drain(b);
        if seen.len() != 2
            || !seen
                .iter()
                .all(|m| m.len() >= 16 && m[1] == SADB_REGISTER && seq_of(m) == 5)
        {
            return Err("the promiscuous socket did not see request and reply");
        }
        if drain(a).len() != 1 {
            return Err("the requester's reply");
        }
        let _ = send(b, &msg(SADB_X_PROMISC, 0, 2), 0);
        let _ = drain(a);
        let _ = drain(b);
        let _ = send(a, &msg(SADB_REGISTER, SADB_SATYPE_UNSPEC, 6), 0);
        if !drain(b).is_empty() {
            return Err("promiscuous mode did not turn off");
        }
        close(a);
        close(b);
        Ok(())
    })
}
kernel_test_in!("userspace/af_key", smoke_af_key_promisc);

/// `pfkey_ops`: `SOL_SOCKET` options work; every other level and the
/// `sock_no_*` operations are `EOPNOTSUPP`.
fn smoke_af_key_unsupported_ops() -> TestResult {
    with_setup(|| {
        let fd = key_socket()?;
        if setopt(fd, SOL_SOCKET, SO_RCVBUF, &65536i32.to_ne_bytes()) != 0 {
            return Err("SO_RCVBUF failed");
        }
        let mut out = [0u8; 4];
        if getopt(fd, SOL_SOCKET, SO_RCVBUF, &mut out) != 0 || i32::from_ne_bytes(out) <= 0 {
            return Err("getsockopt(SO_RCVBUF) failed");
        }
        if setopt(fd, SOL_IP, IP_TOS, &1i32.to_ne_bytes()) != EOPNOTSUPP {
            return Err("setsockopt below SOL_SOCKET was not EOPNOTSUPP");
        }
        if getopt(fd, SOL_IP, IP_TOS, &mut out) != EOPNOTSUPP {
            return Err("getsockopt below SOL_SOCKET was not EOPNOTSUPP");
        }
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&(AF_KEY as u16).to_ne_bytes());
        if sys(Syscall::SocketBind, a2(fd, sa.as_ptr() as u64, 16)) != EOPNOTSUPP {
            return Err("bind was not EOPNOTSUPP");
        }
        if sys(Syscall::SocketConnect, a2(fd, sa.as_ptr() as u64, 16)) != EOPNOTSUPP {
            return Err("connect was not EOPNOTSUPP");
        }
        if sys(Syscall::SocketListen, a1(fd, 1)) != EOPNOTSUPP {
            return Err("listen was not EOPNOTSUPP");
        }
        if sys(Syscall::SocketAccept, a2(fd, 0, 0)) != EOPNOTSUPP {
            return Err("accept was not EOPNOTSUPP");
        }
        if sys(Syscall::SocketShutdown, a1(fd, 2)) != EOPNOTSUPP {
            return Err("shutdown was not EOPNOTSUPP");
        }
        let mut name = [0u8; 32];
        let mut len = name.len() as u32;
        if sys(
            Syscall::SocketGetSockName,
            a2(fd, name.as_mut_ptr() as u64, (&mut len as *mut u32) as u64),
        ) != EOPNOTSUPP
        {
            return Err("getsockname was not EOPNOTSUPP");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_key", smoke_af_key_unsupported_ops);
