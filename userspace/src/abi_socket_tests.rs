// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — socket group.
use crate::abi_test_support::*;

#[cfg(feature = "kernel-test")]
mod addr_preferences;
#[cfg(feature = "kernel-test")]
mod dual_stack;
#[cfg(feature = "kernel-test")]
mod tcp6_device;

// ── Linux socket constants (subset the NARF handlers understand) ──
const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
/// Only used by the #2001 `kernel-test` regression cases (like
/// `open_inet_stream` below); ungated it warns dead-code in default builds.
#[cfg(feature = "kernel-test")]
const AF_INET6: u64 = 10;
/// IPv6 loopback ::1, as a 16-byte address (Linux `in6addr_loopback`).
const IN6ADDR_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_SEQPACKET: u64 = 5;
const SOL_SOCKET: u64 = 1;
const SO_REUSEADDR: u64 = 2;
const SO_TYPE: u64 = 3;
const SO_PASSCRED: u64 = 16;
const SO_PEERCRED: u64 = 17;
const SO_ACCEPTCONN: u64 = 30;
const SHUT_RDWR: u64 = 2;
/// SCM control-message types (SOL_SOCKET level).
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
const O_NONBLOCK: i64 = 0o4000;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const ENOTSOCK_ERR: i64 = -88;
const EMSGSIZE_ERR: i64 = -90;
const MSG_CMSG_COMPAT: u64 = 0x8000_0000;
/// A pointer outside the user half, so an import of it fails Linux
/// access_ok() with -EFAULT before any fd lookup or dequeue. The user half
/// ends at TASK_SIZE_MAX — 1 << 47 on x86_64, 1 << VA_BITS = 1 << 48 on
/// aarch64 (48-bit VA) — so the first non-user address is arch-specific.
/// 1 << 47 is a legitimate (if unmapped) user address on aarch64: a recvmsg
/// probe using it passes validation, the message is dequeued, and the fault
/// only surfaces at scatter time — after the data is consumed.
#[cfg(target_arch = "aarch64")]
const BAD_USER_PTR: u64 = 1 << 48;
#[cfg(not(target_arch = "aarch64"))]
const BAD_USER_PTR: u64 = 1 << 47;

// A clearly-invalid fd that no freshly-created table will ever hand out.
const BAD_FD: u64 = 4096;

/// Open an AF_UNIX SOCK_STREAM socket via the real `socket(2)` handler and
/// return its fd. Panics-as-Err if the handler reports the -1 sentinel.
fn open_unix_stream() -> Result<u64, &'static str> {
    let n = Syscall::SocketOpen.raw();
    match call(n, a2(AF_UNIX, SOCK_STREAM, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_UNIX, SOCK_STREAM) did not return a valid fd"),
    }
}

/// Open an AF_INET SOCK_STREAM socket via the real `socket(2)` handler and
/// return its fd. Panics-as-Err if the handler reports the -1 sentinel.
/// Only used by the #1995 `kernel-test` regression cases.
#[cfg(feature = "kernel-test")]
fn open_inet_stream() -> Result<u64, &'static str> {
    let n = Syscall::SocketOpen.raw();
    match call(n, a2(AF_INET, SOCK_STREAM, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_INET, SOCK_STREAM) did not return a valid fd"),
    }
}

/// Open an AF_INET6 SOCK_STREAM socket via the real `socket(2)` handler and
/// return its fd. Panics-as-Err if the handler reports the -1 sentinel.
/// Only used by the #2001 `kernel-test` regression cases.
#[cfg(feature = "kernel-test")]
fn open_inet6_stream() -> Result<u64, &'static str> {
    let n = Syscall::SocketOpen.raw();
    match call(n, a2(AF_INET6, SOCK_STREAM, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_INET6, SOCK_STREAM) did not return a valid fd"),
    }
}

fn open_unix_pair(kind: u64) -> Result<(u64, u64), &'static str> {
    let mut sv = [0u8; 8];
    if call(
        Syscall::SocketPair.raw(),
        a3(AF_UNIX, kind, 0, sv.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return Err("socketpair setup failed");
    }
    Ok((
        i32::from_ne_bytes(sv[0..4].try_into().unwrap()) as u64,
        i32::from_ne_bytes(sv[4..8].try_into().unwrap()) as u64,
    ))
}

fn enable_passcred(fd: u64) -> Result<(), &'static str> {
    let on = 1u32.to_ne_bytes();
    match call(
        Syscall::SocketSetSockOpt.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_PASSCRED,
            arg3: on.as_ptr() as u64,
            arg4: on.len() as u64,
            arg5: 0,
        },
    ) {
        Some(0) => Ok(()),
        _ => Err("setsockopt(SO_PASSCRED) failed"),
    }
}

fn scm_credentials_control(pid: u32, uid: u32, gid: u32) -> [u8; 32] {
    let mut ctrl = [0u8; 32];
    ctrl[0..8].copy_from_slice(&28u64.to_ne_bytes());
    ctrl[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
    ctrl[12..16].copy_from_slice(&SCM_CREDENTIALS.to_ne_bytes());
    ctrl[16..20].copy_from_slice(&pid.to_ne_bytes());
    ctrl[20..24].copy_from_slice(&uid.to_ne_bytes());
    ctrl[24..28].copy_from_slice(&gid.to_ne_bytes());
    ctrl
}

/// Build a NARF/Linux `sockaddr_un`-ish buffer: family(u16 LE) + path bytes.
/// The bind/connect path trims trailing NULs, so a bare path works.
fn unix_sockaddr(path: &[u8]) -> ([u8; 128], u64) {
    let mut buf = [0u8; 128];
    buf[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
    let n = core::cmp::min(path.len(), 110);
    buf[2..2 + n].copy_from_slice(&path[..n]);
    let len = (2 + n) as u64;
    (buf, len)
}

// ───────────────────────────── SocketOpen ─────────────────────────────

fn smoke_abi_socket_socket_open_pos() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketOpen.raw();
        let fd = call(n, a2(AF_UNIX, SOCK_STREAM, 0)).ok_or("status not Ok")?;
        if fd < 0 {
            return Err("socket() returned the -1 failure sentinel for a valid family");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_socket_open_pos);

fn smoke_abi_socket_socket_open_neg() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketOpen.raw();
        // Family 9999 is not AF_UNIX/INET/INET6/BYPASS/NETLINK → rejected.
        let r = call(n, a2(9999, SOCK_STREAM, 0)).ok_or("status not Ok")?;
        // Linux __sock_create returns -EAFNOSUPPORT for an unregistered family.
        if r != EAFNOSUPPORT {
            return Err("unknown family did not return -EAFNOSUPPORT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_socket_open_neg);

// ───────────────────────────── SocketBind ─────────────────────────────

fn smoke_abi_socket_bind_pos() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-bind-pos");
        let n = Syscall::SocketBind.raw();
        let r = call(n, a2(fd, addr.as_ptr() as u64, alen)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("bind() to a fresh path did not return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_bind_pos);

fn smoke_abi_socket_bind_neg() -> TestResult {
    with_setup(|| {
        let (addr, alen) = unix_sockaddr(b"/abi-bind-neg");
        let n = Syscall::SocketBind.raw();
        // No such fd → sockfd_lookup_light → -EBADF.
        let r = call(n, a2(BAD_FD, addr.as_ptr() as u64, alen)).ok_or("status not Ok")?;
        if r != EBADF {
            return Err("bind() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_bind_neg);

// ──────────────────────────── SocketListen ────────────────────────────

fn smoke_abi_socket_listen_pos() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-listen-pos");
        let bind = Syscall::SocketBind.raw();
        if call(bind, a2(fd, addr.as_ptr() as u64, alen)).ok_or("bind status")? != 0 {
            return Err("bind() pre-listen failed");
        }
        let n = Syscall::SocketListen.raw();
        let r = call(n, a1(fd, 16)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("listen() on a bound socket did not return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_listen_pos);

fn smoke_abi_socket_listen_neg() -> TestResult {
    with_setup(|| {
        // listen() on a fresh (unbound) socket: state is Fresh, not
        // UnixListener → dispatch returns InvalidArg. Linux unix_listen returns
        // -EINVAL for an unbound socket (`!u->addr`).
        let fd = open_unix_stream()?;
        let n = Syscall::SocketListen.raw();
        let r = call(n, a1(fd, 16)).ok_or("status not Ok")?;
        if r != EINVAL {
            return Err("listen() on an unbound socket did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_listen_neg);

// ──────────────────────────── SocketConnect ───────────────────────────

fn smoke_abi_socket_connect_pos() -> TestResult {
    with_setup(|| {
        // Stand up a listener, then connect a second socket to its path.
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-connect-pos");
        let bind = Syscall::SocketBind.raw();
        if call(bind, a2(srv, addr.as_ptr() as u64, alen)).ok_or("bind status")? != 0 {
            return Err("server bind failed");
        }
        let listen = Syscall::SocketListen.raw();
        if call(listen, a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("server listen failed");
        }
        let cli = open_unix_stream()?;
        let n = Syscall::SocketConnect.raw();
        let r = call(n, a2(cli, addr.as_ptr() as u64, alen)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("connect() to a live listener did not return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_connect_pos);

/// A stream `connect(2)` to a SYMLINKED socket path must FOLLOW the final
/// symlink to the real listener. systemd socket units publish alias entry
/// points this way (systemd-userdbd.socket `Symlinks=` points io.systemd.DropIn
/// at io.systemd.Multiplexer with an ABSOLUTE target). NARF used to key the
/// connect by the symlink node's own inode, found no listener, and returned
/// ECONNREFUSED — which wedged nss_systemd's userdb group lookup and failed the
/// systemd-user PAM session. The target is absolute, the case a single-fs
/// resolver mishandles across a mount boundary, so it is followed globally.
fn smoke_abi_socket_connect_follows_symlink() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    with_memfs("/sk", "sk", &[], || {
        // Server: bind + listen at the REAL path.
        let srv = open_unix_stream()?;
        let (raddr, ralen) = unix_sockaddr(b"/sk/real.sock");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, raddr.as_ptr() as u64, ralen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("server bind at real path failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("server listen failed");
        }
        // Alias: an ABSOLUTE-target symlink to the real socket (systemd's shape).
        let target = b"/sk/real.sock\0";
        let link = b"/sk/alias.sock\0";
        if call(
            Syscall::Symlinkat.raw(),
            a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
        )
        .ok_or("symlinkat status")?
            != 0
        {
            return Err("symlinkat alias -> real failed");
        }
        // Connecting via the SYMLINK must find the listener (return 0), NOT
        // ECONNREFUSED (the pre-fix behaviour of keying by the symlink inode).
        let cli = open_unix_stream()?;
        let (aaddr, aalen) = unix_sockaddr(b"/sk/alias.sock");
        match call(
            Syscall::SocketConnect.raw(),
            a2(cli, aaddr.as_ptr() as u64, aalen),
        ) {
            Some(0) => Ok(()),
            _ => Err("connect via a symlinked socket path did not return 0"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connect_follows_symlink
);

fn smoke_abi_socket_bound_client_connects() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (server_addr, server_len) = unix_sockaddr(b"/abi-bound-connect-server");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, server_addr.as_ptr() as u64, server_len),
        )
        .ok_or("server bind status")?
            != 0
            || call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0
        {
            return Err("bound-client test could not create listener");
        }

        let cli = open_unix_stream()?;
        let (client_addr, client_len) = unix_sockaddr(b"\0abi-bound-connect-client");
        if call(
            Syscall::SocketBind.raw(),
            a2(cli, client_addr.as_ptr() as u64, client_len),
        )
        .ok_or("client bind status")?
            != 0
        {
            return Err("client bind failed");
        }
        match call(
            Syscall::SocketConnect.raw(),
            a2(cli, server_addr.as_ptr() as u64, server_len),
        ) {
            Some(0) => Ok(()),
            _ => Err("connect() rejected a locally bound Unix client socket"),
        }
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_bound_client_connects);

fn smoke_abi_socket_connect_neg() -> TestResult {
    with_setup(|| {
        // No listener bound at this path → ConnectionRefused → -errno.
        let cli = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-connect-nope");
        let n = Syscall::SocketConnect.raw();
        let r = call(n, a2(cli, addr.as_ptr() as u64, alen)).ok_or("status not Ok")?;
        // Connect maps SockError → -errno; the only requirement that must hold
        // for a regression pin is that it is a negative failure, not 0.
        if r >= 0 {
            return Err("connect() to an absent path did not fail");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_connect_neg);

// ───────────────────────────── SocketAccept ───────────────────────────

fn smoke_abi_socket_accept_neg() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketAccept.raw();
        // sockfd_lookup_light on an absent fd → -EBADF.
        if call(n, a0(BAD_FD)) != Some(EBADF) {
            return Err("accept() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_accept_neg);

fn smoke_abi_socket_accept_empty_eagain() -> TestResult {
    with_setup(|| {
        // A bound+listen socket with no pending connection. In the kernel-test
        // harness there is no user-task executor, so the blocking WouldBlock
        // path falls through to -EAGAIN instead of parking.
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-accept-empty");
        let bind = Syscall::SocketBind.raw();
        if call(bind, a2(srv, addr.as_ptr() as u64, alen)).ok_or("bind status")? != 0 {
            return Err("bind failed");
        }
        let listen = Syscall::SocketListen.raw();
        if call(listen, a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("listen failed");
        }
        let n = Syscall::SocketAccept.raw();
        let r = call(n, a0(srv)).ok_or("status not Ok")?;
        if r != EAGAIN {
            return Err("accept() on an empty blocking listener did not return -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_accept_empty_eagain);

/// The varlink primitive: a path-bound AF_UNIX stream listener, a client
/// connect, the server accept()ing the queued connection, and BIDIRECTIONAL
/// request→reply data over the accepted pair. This is exactly the shape
/// systemd's sd-varlink uses (e.g. udevd → io.systemd.Multiplexer → userdbd
/// worker → reply). If a connect doesn't enqueue, accept doesn't dequeue, or
/// the reply doesn't flow back, a Type=notify service that gates readiness on
/// such a call hangs and times out.
fn smoke_abi_socket_unix_stream_request_reply() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-varlink-rr");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("server bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("server listen failed");
        }
        let cli = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != 0
        {
            return Err("client connect failed");
        }
        // Server accepts the queued connection.
        let conn = call(Syscall::SocketAccept.raw(), a0(srv)).ok_or("accept status")?;
        if conn < 0 {
            return Err("accept did not return a connection fd for a queued connect");
        }
        let conn = conn as u64;
        // Client → server request.
        let req = b"REQUEST";
        if call(
            Syscall::SocketSend.raw(),
            a3(cli, req.as_ptr() as u64, req.len() as u64, 0),
        )
        .ok_or("cli send status")?
            != req.len() as i64
        {
            return Err("client send did not write the whole request");
        }
        let mut sbuf = [0u8; 16];
        let rn = call(
            Syscall::SocketRecv.raw(),
            a3(conn, sbuf.as_mut_ptr() as u64, sbuf.len() as u64, 0),
        )
        .ok_or("srv recv status")?;
        if rn != req.len() as i64 || &sbuf[..req.len()] != req {
            return Err("server did not receive the client's request");
        }
        // Server → client reply.
        let rep = b"REPLY";
        if call(
            Syscall::SocketSend.raw(),
            a3(conn, rep.as_ptr() as u64, rep.len() as u64, 0),
        )
        .ok_or("srv send status")?
            != rep.len() as i64
        {
            return Err("server send did not write the whole reply");
        }
        let mut cbuf = [0u8; 16];
        let cn = call(
            Syscall::SocketRecv.raw(),
            a3(cli, cbuf.as_mut_ptr() as u64, cbuf.len() as u64, 0),
        )
        .ok_or("cli recv status")?;
        if cn != rep.len() as i64 || &cbuf[..rep.len()] != rep {
            return Err("client did not receive the server's reply");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_stream_request_reply
);

/// Regression for #1103 (unix-socket ghost-connect window): `connect()`
/// clones the listener `Arc` from the socket registry, and if the
/// listener's last fd closed in between, `unregister()` removed the name
/// but left the state `UnixListener` — so the in-flight connect enqueued
/// into a dead listener and returned success, with nobody left to ever
/// accept it.
///
/// The interleaving is staged deterministically with the `kernel-test`
/// seam in `dispatch_unix_stream` Connect: the armed hook runs the
/// listener's last-close teardown (`unregister()`) after the lookup
/// cloned the `Arc` and before the enqueue-time state check. Pre-fix
/// the connect returns success (the test fails); post-fix the state
/// check refuses it with -ECONNREFUSED. The seam is disarmed on every
/// path out of the connect call, so a failure here cannot poison later
/// cases. The tail of the test re-binds the released name and runs a
/// normal connect/accept, proving the fix did not break the live path.
#[cfg(feature = "kernel-test")]
fn smoke_abi_socket_unix_connect_racing_listener_close_refused() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-ghost-connect");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("server bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("server listen failed");
        }
        let cli = open_unix_stream()?;
        crate::socket::SocketFile::__test_arm_unix_connect_pre_enqueue_hook(
            crate::socket::SocketFile::__test_unregister_listener,
        );
        let r = call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        );
        crate::socket::SocketFile::__test_disarm_unix_connect_pre_enqueue_hook();
        let r = match r {
            Some(r) => r,
            None => return Err("connect status"),
        };
        if r != ECONNREFUSED {
            return Err("connect racing the listener's last close succeeded into a dead listener");
        }
        // The listener's registration was released, so after the usual
        // unlink of its socket node (a pathname bind creates an S_IFSOCK
        // inode that outlives the socket, so rebinding without it is
        // EADDRINUSE, as on Linux) a fresh listener can bind the name and
        // serve a normal connect/accept.
        unlink_socket_node(b"/abi-ghost-connect\0")?;
        let srv2 = open_unix_stream()?;
        if call(
            Syscall::SocketBind.raw(),
            a2(srv2, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("fresh listener bind failed after the ghost connect");
        }
        if call(Syscall::SocketListen.raw(), a1(srv2, 16)).ok_or("listen status")? != 0 {
            return Err("fresh listener listen failed after the ghost connect");
        }
        let cli2 = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli2, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != 0
        {
            return Err("normal connect to the fresh listener failed");
        }
        let conn = call(Syscall::SocketAccept.raw(), a0(srv2)).ok_or("accept status")?;
        if conn < 0 {
            return Err("fresh listener accept did not return a connection fd");
        }
        let _ = call(Syscall::Close.raw(), a0(cli));
        let _ = call(Syscall::Close.raw(), a0(cli2));
        let _ = call(Syscall::Close.raw(), a0(conn as u64));
        let _ = call(Syscall::Close.raw(), a0(srv));
        let _ = call(Syscall::Close.raw(), a0(srv2));
        unlink_socket_node(b"/abi-ghost-connect\0")
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_connect_racing_listener_close_refused
);

/// Unlink a pathname socket's S_IFSOCK node. The node is created
/// best-effort at bind, so a missing one (ENOENT) is fine.
#[cfg(feature = "kernel-test")]
fn unlink_socket_node(path: &[u8]) -> Result<(), &'static str> {
    match call(
        Syscall::Unlinkat.raw(),
        a2(AT_FDCWD, path.as_ptr() as u64, 0),
    ) {
        Some(0) | Some(ENOENT) => Ok(()),
        _ => Err("unlinking the socket node failed"),
    }
}

// ──────────────────────────── SocketAccept4 ───────────────────────────

fn smoke_abi_socket_accept4_neg() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketAccept4.raw();
        // Linux order (net/socket.c): fd_empty → -EBADF (before the flag
        // check), then __sys_accept4_file `flags & ~(SOCK_CLOEXEC|SOCK_NONBLOCK)
        // → -EINVAL` before sock_from_file → -ENOTSOCK.
        // An absent fd → -EBADF regardless of flags.
        if call(n, a3(BAD_FD, 0, 0, 0)) != Some(EBADF) {
            return Err("accept4() on a bad fd did not return -EBADF");
        }
        // A valid socket with an unknown flag bit → -EINVAL.
        let srv = open_unix_stream()?;
        if call(n, a3(srv, 0, 0, 0x1)) != Some(EINVAL) {
            return Err("accept4() with an unknown flag did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_accept4_neg);

fn smoke_abi_socket_accept4_empty_eagain() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-accept4-empty");
        let bind = Syscall::SocketBind.raw();
        if call(bind, a2(srv, addr.as_ptr() as u64, alen)).ok_or("bind status")? != 0 {
            return Err("bind failed");
        }
        let listen = Syscall::SocketListen.raw();
        if call(listen, a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("listen failed");
        }
        let n = Syscall::SocketAccept4.raw();
        let r = call(n, a3(srv, 0, 0, 0)).ok_or("status not Ok")?;
        if r != EAGAIN {
            return Err("accept4() on an empty blocking listener did not return -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_accept4_empty_eagain);

fn smoke_abi_socket_accept4_uses_shared_nonblock_state() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-accept4-shared-nonblock");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 16)) != Some(0) {
            return Err("listen failed");
        }

        // F_SETFL updates the SocketFile's shared open-file-description state
        // and the descriptor snapshot. Simulate an inherited/remapped fd whose
        // snapshot was rebuilt without status flags, as systemd socket
        // activation exposed during the CachyOS boot.
        if call(Syscall::Fcntl.raw(), a2(srv, F_SETFL, O_NONBLOCK as u64)) != Some(0) {
            return Err("F_SETFL(O_NONBLOCK) failed");
        }
        let cleared = fd::with_table(FAKE_TASK, |table| {
            table.get_mut(srv as u32).map(|mut entry| {
                entry.status_flags &= !(O_NONBLOCK as u32);
            })
        })
        .flatten()
        .is_some();
        if !cleared {
            return Err("listener fd disappeared");
        }
        if !crate::handlers::__test_socket_listener_nonblock(srv as u32) {
            return Err("accept4 ignored shared SocketFile O_NONBLOCK state");
        }

        let r =
            call(Syscall::SocketAccept4.raw(), a3(srv, 0, 0, 0)).ok_or("accept4 status not Ok")?;
        if r != EAGAIN {
            return Err("empty inherited nonblocking listener did not return -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_accept4_uses_shared_nonblock_state
);

// ───────────────────────────── SocketPair ─────────────────────────────

fn smoke_abi_socket_pair_pos() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let n = Syscall::SocketPair.raw();
        let r =
            call(n, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("socketpair(AF_UNIX, SOCK_STREAM) did not return 0");
        }
        // sv[0]/sv[1] must be two valid (>=0) fds written by the handler.
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]);
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]);
        if fd0 < 0 || fd1 < 0 || fd0 == fd1 {
            return Err("socketpair did not write two distinct valid fds into sv[2]");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_pair_pos);

fn smoke_abi_socket_pair_neg() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let n = Syscall::SocketPair.raw();
        // AF_INET is not implemented for socketpair → -1.
        let r =
            call(n, a3(AF_INET, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("status not Ok")?;
        // A known family with no ->socketpair op (AF_INET) → -EOPNOTSUPP.
        if r != EOPNOTSUPP {
            return Err("socketpair(AF_INET, ...) did not return -EOPNOTSUPP");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_pair_neg);

/// `net/socket.c::__sys_socketpair`:
///
/// ```text
///     flags = type & ~SOCK_TYPE_MASK;
///     if (flags & ~(SOCK_CLOEXEC | SOCK_NONBLOCK))
///             return -EINVAL;
/// ```
///
/// Bit 4 is outside SOCK_TYPE_MASK (0xf) and is neither SOCK_CLOEXEC nor
/// SOCK_NONBLOCK, so it is an undefined flag. This used to be peeled off
/// and ignored, which tells a caller probing for a flag this kernel does
/// not implement that it took effect.
fn smoke_abi_socket_pair_undefined_flag_einval() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let n = Syscall::SocketPair.raw();
        let r = call(
            n,
            a3(AF_UNIX, SOCK_STREAM | 0x10, 0, sv.as_mut_ptr() as u64),
        )
        .ok_or("status not Ok")?;
        if r != EINVAL {
            return Err("socketpair with an undefined type flag did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_pair_undefined_flag_einval
);

/// ORDER PIN. The flag word is validated before the family is looked at,
/// so when BOTH are wrong Linux reports -EINVAL, not -EAFNOSUPPORT.
/// Getting this backwards sends a caller off diagnosing the family when
/// the flags are what it got wrong.
fn smoke_abi_socket_pair_flag_check_precedes_family() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let n = Syscall::SocketPair.raw();
        // Family 9999 is unknown AND bit 4 is an undefined flag.
        let r = call(n, a3(9999, SOCK_STREAM | 0x10, 0, sv.as_mut_ptr() as u64))
            .ok_or("status not Ok")?;
        if r == EAFNOSUPPORT {
            return Err("socketpair checked the family before the type flags");
        }
        if r != EINVAL {
            return Err("socketpair with a bad family and a bad flag did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_pair_flag_check_precedes_family
);

/// The other half of the check: the two DEFINED flags must still be
/// accepted, or the EINVAL arm above would be over-rejecting.
fn smoke_abi_socket_pair_defined_flags_accepted() -> TestResult {
    with_setup(|| {
        const SOCK_CLOEXEC: u64 = 0o2000000;
        const SOCK_NONBLOCK: u64 = 0o4000;
        let mut sv = [0u8; 8];
        let n = Syscall::SocketPair.raw();
        let r = call(
            n,
            a3(
                AF_UNIX,
                SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                0,
                sv.as_mut_ptr() as u64,
            ),
        )
        .ok_or("status not Ok")?;
        if r != 0 {
            return Err("socketpair rejected SOCK_CLOEXEC|SOCK_NONBLOCK");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]);
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]);
        if fd0 < 0 || fd1 < 0 || fd0 == fd1 {
            return Err("socketpair with valid flags did not write two distinct fds");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_pair_defined_flags_accepted
);

/// `net/socket.c::__sys_socket_create` carries the SAME check, and it runs
/// before `sock_create` — so socket(2) has the same arm and the same order.
fn smoke_abi_socket_open_undefined_flag_einval() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketOpen.raw();
        let r = call(n, a2(AF_UNIX, SOCK_STREAM | 0x10, 0)).ok_or("status not Ok")?;
        if r != EINVAL {
            return Err("socket() with an undefined type flag did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_open_undefined_flag_einval
);

/// ORDER PIN for socket(2), mirroring the socketpair one above.
fn smoke_abi_socket_open_flag_check_precedes_family() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketOpen.raw();
        let r = call(n, a2(9999, SOCK_STREAM | 0x10, 0)).ok_or("status not Ok")?;
        if r == EAFNOSUPPORT {
            return Err("socket() checked the family before the type flags");
        }
        if r != EINVAL {
            return Err("socket() with a bad family and a bad flag did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_open_flag_check_precedes_family
);

// ───────────────────────────── SocketSend ─────────────────────────────

fn smoke_abi_socket_send_pos() -> TestResult {
    with_setup(|| {
        // socketpair gives a connected stream pair; send into one half.
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let payload = b"hello-narf";
        let n = Syscall::SocketSend.raw();
        let r = call(n, a3(fd0, payload.as_ptr() as u64, payload.len() as u64, 0))
            .ok_or("status not Ok")?;
        if r != payload.len() as i64 {
            return Err("send() into a connected pair did not return the byte count");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_send_pos);

fn smoke_abi_socket_send_neg() -> TestResult {
    with_setup(|| {
        let payload = b"x";
        let n = Syscall::SocketSend.raw();
        let r = call(
            n,
            a3(BAD_FD, payload.as_ptr() as u64, payload.len() as u64, 0),
        )
        .ok_or("status not Ok")?;
        if r != EBADF {
            return Err("send() on a bad fd did not return EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_send_neg);

fn smoke_abi_socket_send_errno_order() -> TestResult {
    with_setup(|| {
        // sendto imports its payload iterator before fd lookup.
        if call(Syscall::SocketSend.raw(), a3(BAD_FD, BAD_USER_PTR, 1, 0)) != Some(EFAULT) {
            return Err("send invalid payload did not precede EBADF");
        }
        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let non_socket = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        let payload = b"x";
        if call(
            Syscall::SocketSend.raw(),
            a3(non_socket, payload.as_ptr() as u64, 1, 0),
        ) != Some(ENOTSOCK_ERR)
        {
            return Err("send on a non-socket fd did not return ENOTSOCK");
        }
        if call(
            Syscall::SocketSend.raw(),
            a3(non_socket, BAD_USER_PTR, 1, 0),
        ) != Some(EFAULT)
        {
            return Err("send invalid payload did not precede ENOTSOCK");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_send_errno_order);

/// Linux errno parity for the socket connection-lifecycle syscalls: an
/// unregistered family is -EAFNOSUPPORT, an absent fd is -EBADF, a live
/// non-socket fd is -ENOTSOCK, a bad addr is -EINVAL/-EFAULT, and
/// socketpair distinguishes -EAFNOSUPPORT from -EOPNOTSUPP.
fn smoke_abi_socket_errno_parity() -> TestResult {
    with_setup(|| {
        // socket() with an unregistered family → -EAFNOSUPPORT.
        if call(Syscall::SocketOpen.raw(), a2(9999, SOCK_STREAM, 0)) != Some(EAFNOSUPPORT) {
            return Err("socket(bad family) should return -EAFNOSUPPORT");
        }
        // An absent descriptor → -EBADF for every fd-first socket call.
        let (addr, _alen) = unix_sockaddr(b"/tmp/narf-errno-probe");
        let ap = addr.as_ptr() as u64;
        if call(Syscall::SocketBind.raw(), a2(BAD_FD, ap, 16)) != Some(EBADF) {
            return Err("bind(bad fd) should return -EBADF");
        }
        if call(Syscall::SocketConnect.raw(), a2(BAD_FD, ap, 16)) != Some(EBADF) {
            return Err("connect(bad fd) should return -EBADF");
        }
        if call(Syscall::SocketListen.raw(), a1(BAD_FD, 16)) != Some(EBADF) {
            return Err("listen(bad fd) should return -EBADF");
        }
        if call(Syscall::SocketShutdown.raw(), a1(BAD_FD, SHUT_RDWR)) != Some(EBADF) {
            return Err("shutdown(bad fd) should return -EBADF");
        }
        // A live non-socket fd → -ENOTSOCK (sockfd_lookup_light's 2nd error).
        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let non_socket = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        if call(Syscall::SocketListen.raw(), a1(non_socket, 16)) != Some(ENOTSOCK) {
            return Err("listen(non-socket fd) should return -ENOTSOCK");
        }
        // bind addr validation on a real socket: addrlen < 2 → -EINVAL;
        // a faulting addr of valid length → -EFAULT (move_addr_to_kernel).
        let sock = open_unix_stream()?;
        if call(Syscall::SocketBind.raw(), a2(sock, ap, 1)) != Some(EINVAL) {
            return Err("bind with addrlen < 2 should return -EINVAL");
        }
        if call(Syscall::SocketBind.raw(), a2(sock, BAD_USER_PTR, 16)) != Some(EFAULT) {
            return Err("bind with a faulting addr should return -EFAULT");
        }
        // socketpair: a known family with no ->socketpair op → -EOPNOTSUPP;
        // an unregistered family → -EAFNOSUPPORT.
        let mut sv = [0u8; 8];
        let svp = sv.as_mut_ptr() as u64;
        if call(Syscall::SocketPair.raw(), a3(AF_INET, SOCK_STREAM, 0, svp)) != Some(EOPNOTSUPP) {
            return Err("socketpair(AF_INET) should return -EOPNOTSUPP");
        }
        if call(Syscall::SocketPair.raw(), a3(9999, SOCK_STREAM, 0, svp)) != Some(EAFNOSUPPORT) {
            return Err("socketpair(bad family) should return -EAFNOSUPPORT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_errno_parity);

// ───────────────────────────── SocketRecv ─────────────────────────────

fn smoke_abi_socket_recv_pos() -> TestResult {
    with_setup(|| {
        // Send into one half of a pair, then recv from the other half.
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;

        let payload = b"abcd";
        let send = Syscall::SocketSend.raw();
        if call(
            send,
            a3(fd0, payload.as_ptr() as u64, payload.len() as u64, 0),
        )
        .ok_or("send status")?
            != payload.len() as i64
        {
            return Err("priming send failed");
        }
        let mut rbuf = [0u8; 16];
        let n = Syscall::SocketRecv.raw();
        let r = call(n, a3(fd1, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0))
            .ok_or("status not Ok")?;
        if r != payload.len() as i64 {
            return Err("recv() did not return the sent byte count");
        }
        if &rbuf[..payload.len()] != payload {
            return Err("recv() did not deliver the sent bytes");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_recv_pos);

fn smoke_abi_socket_recv_neg() -> TestResult {
    with_setup(|| {
        let mut rbuf = [0u8; 8];
        let n = Syscall::SocketRecv.raw();
        let r = call(
            n,
            a3(BAD_FD, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
        )
        .ok_or("status not Ok")?;
        // sockfd_lookup_light on an absent fd → -EBADF.
        if r != EBADF {
            return Err("recv() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_recv_neg);

// ── Non-blocking empty-but-open stream must EAGAIN, never a phantom 0 ──
// Regression for the AF_UNIX read/recv spurious-EOF bug: a non-blocking read
// or recv on an empty-but-OPEN stream socket returned 0 (which the caller
// reads as EOF / peer-hangup) instead of -EAGAIN. GLib's GDBus/GSocket poll
// loop treated that phantom 0 as a hangup and the KDE session-bus handshake
// (and libdbus's next marshalled message) desynced. The file op now returns
// `WouldBlock` while the peer is open, so EOF (peer closed) stays 0.
const SOCK_NONBLOCK: u64 = 0x800;
const MSG_DONTWAIT: u64 = 0x40;

fn make_pair(kind: u64) -> Result<(u64, u64), &'static str> {
    let mut sv = [0u8; 8];
    let pair = Syscall::SocketPair.raw();
    if call(pair, a3(AF_UNIX, kind, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")? != 0 {
        return Err("socketpair setup failed");
    }
    let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
    let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;
    Ok((fd0, fd1))
}

/// Slab allocations and frees so far, on every CPU.
fn slab_operations() -> u64 {
    let stats = narf_memory::slab::magazine_stats();
    stats.mag_hit_count.wrapping_add(stats.mag_miss_count)
}

/// A short message costs the same to receive whatever the size of the buffer
/// offered for it: the bytes are staged by what the socket holds. `read(2)`
/// allocated and zeroed a buffer of the request's size, and `recv(2)` did so
/// for every request.
fn smoke_abi_unix_stream_receive_stages_what_is_queued() -> TestResult {
    with_setup(|| {
        const ROUNDS: u64 = 256;
        const MSG_DONTWAIT: u64 = 0x40;
        const LARGE: usize = 1024;
        let probe = slab_operations();
        drop(core::hint::black_box(alloc::vec![0u8; LARGE]));
        if slab_operations() == probe {
            return Err("the slab counters did not see an allocation of the request's size");
        }
        let (tx, rx) = make_pair(SOCK_STREAM)?;
        let write = Syscall::Write.raw();
        let read = Syscall::Read.raw();
        let recv = Syscall::SocketRecv.raw();
        let message = [0x5au8; 8];
        let mut small = [0u8; 64];
        let mut large = alloc::vec![0u8; LARGE];
        let send = || call(write, a2(tx, message.as_ptr() as u64, 8)) == Some(8);
        let start = slab_operations();
        for _ in 0..ROUNDS {
            if !send() || call(read, a2(rx, small.as_mut_ptr() as u64, 64)) != Some(8) {
                return Err("a short stream message was not read into a small buffer");
            }
        }
        let baseline = slab_operations().wrapping_sub(start);
        let start = slab_operations();
        for _ in 0..ROUNDS {
            if !send() || call(read, a2(rx, large.as_mut_ptr() as u64, LARGE as u64)) != Some(8) {
                return Err("a short stream message was not read into a large buffer");
            }
        }
        let read_large = slab_operations().wrapping_sub(start);
        let start = slab_operations();
        for _ in 0..ROUNDS {
            if !send()
                || call(
                    recv,
                    a3(rx, large.as_mut_ptr() as u64, LARGE as u64, MSG_DONTWAIT),
                ) != Some(8)
            {
                return Err("a short stream message was not received into a large buffer");
            }
        }
        let recv_large = slab_operations().wrapping_sub(start);
        // The whole request is still delivered when that much is queued.
        let filled = [0xa5u8; 512];
        let all = call(write, a2(tx, filled.as_ptr() as u64, 512)) == Some(512)
            && call(read, a2(rx, large.as_mut_ptr() as u64, LARGE as u64)) == Some(512)
            && large[..512] == filled[..];
        let empty = call(
            recv,
            a3(rx, large.as_mut_ptr() as u64, LARGE as u64, MSG_DONTWAIT),
        );
        let _ = call(Syscall::Close.raw(), a0(tx));
        let _ = call(Syscall::Close.raw(), a0(rx));
        if !all {
            return Err("a read did not take all the queued bytes its buffer had room for");
        }
        if empty != Some(-11) {
            return Err("a non-blocking receive on an empty stream was not EAGAIN");
        }
        // One stray operation a round is allowed for whatever else runs
        // meanwhile; a staging buffer costs two.
        if read_large > baseline.saturating_add(ROUNDS) {
            return Err("a short message read into a large buffer allocated for the request");
        }
        if recv_large > baseline.saturating_add(ROUNDS) {
            return Err("a short message received into a large buffer allocated for the request");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_unix_stream_receive_stages_what_is_queued
);

fn add_level_epollin(fd: u64) -> Result<u64, &'static str> {
    let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
    if epfd < 0 {
        return Err("epoll_create failed");
    }
    let mut interest = [0u8; 12];
    interest[..4].copy_from_slice(&1u32.to_ne_bytes()); // EPOLLIN, no EPOLLET.
    interest[4..].copy_from_slice(&0x4442_5553u64.to_ne_bytes());
    if call(
        Syscall::EpollCtl.raw(),
        a3(epfd as u64, 1, fd, interest.as_ptr() as u64),
    ) != Some(0)
    {
        return Err("epoll_ctl ADD level EPOLLIN failed");
    }
    Ok(epfd as u64)
}

fn epoll_ready_now(epfd: u64) -> Result<i64, &'static str> {
    let mut event = [0u8; 12];
    call(
        Syscall::EpollWait.raw(),
        a3(epfd, event.as_mut_ptr() as u64, 1, 0),
    )
    .ok_or("epoll_wait status")
}

/// D-Bus commonly queues a method reply and a following broadcast on the same
/// connected AF_UNIX stream. If userspace consumes only the first complete
/// message, level-triggered epoll must immediately return the still-readable
/// fd again; it cannot require another peer write to manufacture a wake.
fn smoke_abi_socket_stream_epoll_level_redelivers_queued_message() -> TestResult {
    with_setup(|| {
        let (tx, rx) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let epfd = add_level_epollin(rx)?;
        let reply = b"method-reply";
        let broadcast = b"name-owner-changed";
        for message in [reply.as_slice(), broadcast.as_slice()] {
            if call(
                Syscall::SocketSend.raw(),
                a3(tx, message.as_ptr() as u64, message.len() as u64, 0),
            ) != Some(message.len() as i64)
            {
                return Err("AF_UNIX stream message send failed");
            }
        }
        if epoll_ready_now(epfd)? != 1 {
            return Err("epoll did not report the queued method reply");
        }
        let mut first = [0u8; 12];
        if call(
            Syscall::SocketRecv.raw(),
            a3(rx, first.as_mut_ptr() as u64, first.len() as u64, 0),
        ) != Some(reply.len() as i64)
            || &first != reply
        {
            return Err("recv did not consume exactly the first queued message");
        }
        if epoll_ready_now(epfd)? != 1 {
            return Err("level epoll lost the unread D-Bus-shaped broadcast");
        }
        let mut second = [0u8; 18];
        if call(
            Syscall::SocketRecv.raw(),
            a3(rx, second.as_mut_ptr() as u64, second.len() as u64, 0),
        ) != Some(broadcast.len() as i64)
            || &second != broadcast
        {
            return Err("recv did not deliver the queued broadcast");
        }
        if epoll_ready_now(epfd)? != 0 {
            return Err("drained AF_UNIX stream remained spuriously readable");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_stream_epoll_level_redelivers_queued_message
);

/// Cover the same level-trigger rule when both logical messages arrive in one
/// stream write and the first read stops inside a message. Message boundaries
/// are userspace state; kernel readiness must depend only on unread bytes.
fn smoke_abi_socket_stream_epoll_level_redelivers_partial_read() -> TestResult {
    with_setup(|| {
        let (tx, rx) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let epfd = add_level_epollin(rx)?;
        let wire = b"reply|broadcast";
        if call(
            Syscall::SocketSend.raw(),
            a3(tx, wire.as_ptr() as u64, wire.len() as u64, 0),
        ) != Some(wire.len() as i64)
        {
            return Err("coalesced AF_UNIX stream send failed");
        }
        if epoll_ready_now(epfd)? != 1 {
            return Err("epoll did not report coalesced stream bytes");
        }
        let mut prefix = [0u8; 3];
        if call(
            Syscall::SocketRecv.raw(),
            a3(rx, prefix.as_mut_ptr() as u64, prefix.len() as u64, 0),
        ) != Some(prefix.len() as i64)
            || &prefix != b"rep"
        {
            return Err("partial stream recv returned the wrong prefix");
        }
        if epoll_ready_now(epfd)? != 1 {
            return Err("level epoll lost unread bytes after a partial recv");
        }
        let mut rest = [0u8; 12];
        if call(
            Syscall::SocketRecv.raw(),
            a3(rx, rest.as_mut_ptr() as u64, rest.len() as u64, 0),
        ) != Some(rest.len() as i64)
            || &rest != b"ly|broadcast"
        {
            return Err("recv did not deliver the unread stream suffix");
        }
        if epoll_ready_now(epfd)? != 0 {
            return Err("drained partial-read stream remained readable");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_stream_epoll_level_redelivers_partial_read
);

fn smoke_abi_socket_read_nonblock_empty_eagain() -> TestResult {
    with_setup(|| {
        let (_fd0, fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let mut rbuf = [0u8; 16];
        let read = Syscall::Read.raw();
        let r = call(read, a2(fd1, rbuf.as_mut_ptr() as u64, rbuf.len() as u64))
            .ok_or("status not Ok")?;
        if r != EAGAIN {
            return Err("read() on an empty-but-open O_NONBLOCK socket returned a phantom 0/EOF instead of -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_read_nonblock_empty_eagain
);

fn smoke_abi_socket_recv_dontwait_empty_eagain() -> TestResult {
    with_setup(|| {
        // A *blocking* pair, but MSG_DONTWAIT forces non-blocking semantics:
        // an empty-open ring must EAGAIN immediately, never park.
        let (_fd0, fd1) = make_pair(SOCK_STREAM)?;
        let mut rbuf = [0u8; 16];
        let recv = Syscall::SocketRecv.raw();
        let r = call(
            recv,
            a3(
                fd1,
                rbuf.as_mut_ptr() as u64,
                rbuf.len() as u64,
                MSG_DONTWAIT,
            ),
        )
        .ok_or("status not Ok")?;
        if r != EAGAIN {
            return Err("recv(MSG_DONTWAIT) on an empty-but-open socket did not return -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_recv_dontwait_empty_eagain
);

fn smoke_abi_socket_read_nonblock_then_data() -> TestResult {
    with_setup(|| {
        // The EAGAIN must be transient: once data lands, the same non-blocking
        // read delivers it (proves we didn't just wire read() to always EAGAIN).
        let (fd0, fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let payload = b"xyz";
        let send = Syscall::SocketSend.raw();
        if call(
            send,
            a3(fd0, payload.as_ptr() as u64, payload.len() as u64, 0),
        )
        .ok_or("send status")?
            != payload.len() as i64
        {
            return Err("priming send failed");
        }
        let mut rbuf = [0u8; 16];
        let read = Syscall::Read.raw();
        let r = call(read, a2(fd1, rbuf.as_mut_ptr() as u64, rbuf.len() as u64))
            .ok_or("status not Ok")?;
        if r != payload.len() as i64 {
            return Err("non-blocking read() did not deliver buffered data");
        }
        if &rbuf[..payload.len()] != payload {
            return Err("non-blocking read() delivered wrong bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_read_nonblock_then_data
);

fn smoke_abi_socket_read_eof_after_peer_shutdown() -> TestResult {
    with_setup(|| {
        // A genuine EOF (peer half shut down) must still return 0, NOT EAGAIN —
        // the fix distinguishes empty-open (EAGAIN) from closed (EOF).
        let (fd0, fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let shutdown = Syscall::SocketShutdown.raw();
        let generation = narf_net::readiness::generation();
        if call(shutdown, a1(fd0, SHUT_RDWR)).ok_or("shutdown status")? != 0 {
            return Err("shutdown(fd0) failed");
        }
        if narf_net::readiness::generation() <= generation {
            return Err("shutdown did not publish a readiness wake");
        }
        let mut rbuf = [0u8; 16];
        let read = Syscall::Read.raw();
        let r = call(read, a2(fd1, rbuf.as_mut_ptr() as u64, rbuf.len() as u64))
            .ok_or("status not Ok")?;
        if r != 0 {
            return Err("read() after peer shutdown did not return 0 (EOF)");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_read_eof_after_peer_shutdown
);

/// A server parked in `ppoll`/`epoll_wait` with an INFINITE timeout on a
/// LISTENING AF_UNIX socket must wake within bounded time of a peer's
/// `connect()` (a compositor's wayland-0 listener is exactly this shape).
/// The park machinery (`park_should_block` + the readiness-generation
/// lost-wake guard + the ~10 ms backstop) already bounds the re-scan for
/// any event source that (a) publishes a readiness notify and (b) reports
/// POLLIN when the re-executed scan asks again. This pins BOTH halves for
/// the listen/accept side — the data side's equivalents are the shutdown
/// generation check above and the eventfd `readiness_notifies` test in
/// `tests/fd_io.rs`:
///   1. `connect()` must bump the readiness generation (the wake channel
///      that breaks an infinite park out of its re-park loop), and
///   2. the same poll scan a parked poller re-executes on wake must flip
///      the listener 0 → POLLIN once a connection is pending.
///
/// Either half regressing re-opens the "listener never accepts / accepts
/// only on an unrelated wake" class (weston no-serve).
fn smoke_abi_socket_unix_listener_connect_wakes_parked_poller() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-listener-wake");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("server bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("server listen failed");
        }

        // pollfd { fd: srv, events: POLLIN(0x1), revents: 0 } — 8 bytes.
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(srv as i32).to_ne_bytes());
        pfd[4..6].copy_from_slice(&0x1u16.to_ne_bytes());
        // Negative half: an idle listener must NOT report POLLIN — a false
        // positive here would make the parked server spin accept/EAGAIN.
        if call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) != Some(0) {
            return Err("idle listener reported ready before any connect");
        }

        let before = narf_net::readiness::generation();
        let cli = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != 0
        {
            return Err("client connect failed");
        }
        // Half 1: the wake channel. Without this bump a poller parked with
        // an infinite timeout only ever re-scans off the 10 ms backstop —
        // and before that backstop existed, never.
        if narf_net::readiness::generation() <= before {
            return Err("connect() did not publish a readiness wake for a parked listener");
        }
        // Half 2: the re-scan's answer. poll(timeout=0) runs the same
        // `poll_scan` a woken parked poller re-executes.
        pfd[6..8].copy_from_slice(&0u16.to_ne_bytes()); // clear revents
        match call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) {
            Some(1) if u16::from_ne_bytes(pfd[6..8].try_into().unwrap()) & 0x1 != 0 => {}
            _ => return Err("pending connection did not make the listener POLLIN"),
        }
        // And the accept the woken server then issues must deliver it.
        let conn = call(Syscall::SocketAccept.raw(), a0(srv)).ok_or("accept status")?;
        if conn < 0 {
            return Err("accept() after the poll wake did not return a connection fd");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_listener_connect_wakes_parked_poller
);

/// A second connect(2) on an already-connected AF_UNIX stream fd returns
/// EISCONN and must NOT leave a GHOST pending connection. The old connect path
/// pushed the server endpoint onto the listener's pending queue BEFORE
/// validating the client's own state, so a retry (or any connect on a
/// non-Fresh socket) enqueued a dead server half whose rx ring had no writer —
/// accept() then returned a permanently POLLIN-silent fd. That is the
/// dbus-broker system-bus strand fingerprint: an accepted connection that never
/// becomes readable. After the fix the listener yields exactly ONE live,
/// readable connection and no ghost.
fn smoke_abi_socket_connect_twice_no_ghost_pending() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-connect-twice");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
            return Err("listen failed");
        }
        let cli = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != 0
        {
            return Err("first connect failed");
        }
        // Second connect on the SAME connected fd: EISCONN, and it must NOT
        // enqueue a ghost server endpoint.
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect2 status")?
            != EISCONN
        {
            return Err("second connect on a connected fd did not return -EISCONN");
        }
        // Exactly ONE pending connection, and it is LIVE (a readable ring).
        let conn = call(Syscall::SocketAccept.raw(), a0(srv)).ok_or("accept status")?;
        if conn < 0 {
            return Err("accept did not return the one real connection");
        }
        let msg = b"ping";
        if call(
            Syscall::SocketSend.raw(),
            a3(cli, msg.as_ptr() as u64, msg.len() as u64, 0),
        ) != Some(msg.len() as i64)
        {
            return Err("client send on the accepted connection failed");
        }
        let mut buf = [0u8; 8];
        let n = call(
            Syscall::SocketRecv.raw(),
            a3(conn as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0),
        )
        .ok_or("recv status")?;
        if n != msg.len() as i64 || &buf[..msg.len()] != msg {
            return Err("accepted connection was not a live readable ring (ghost)");
        }
        // No ghost queued: a non-blocking accept4 on the now-empty listener must
        // return EAGAIN, not a second (dead) connection.
        if call(Syscall::SocketAccept4.raw(), a3(srv, 0, 0, SOCK_NONBLOCK))
            .ok_or("accept4 status")?
            != EAGAIN
        {
            return Err("a ghost pending connection was left queued after EISCONN");
        }
        let _ = call(Syscall::Close.raw(), a0(cli));
        let _ = call(Syscall::Close.raw(), a0(conn as u64));
        let _ = call(Syscall::Close.raw(), a0(srv));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connect_twice_no_ghost_pending
);

/// A listening AF_UNIX socket watched through an epoll fd that is ITSELF
/// polled — libwayland's shape. `wl_event_loop` owns an epoll containing
/// the display socket and hands its fd to the toolkit's main loop, which
/// `poll(2)`s it alongside everything else. So a client's `connect()` has
/// to travel: listener → epoll ready-list → the outer `poll` over the
/// epoll fd. A break anywhere on that chain looks identical from outside
/// — the compositor simply never accepts.
///
/// Covers both trigger modes deliberately. Level-triggered is a plain
/// "is the ready list non-empty" query; EPOLLET adds the edge bookkeeping
/// (`last_mask` rising bits plus ready-list membership) that
/// `EpollInstance::poll_readiness` has to mirror from `collect_ready`, and a
/// listener's edge comes from the `listener_readiness` wait-queue, which the
/// enqueue in `connect()` fires.
fn smoke_abi_socket_listener_readable_through_nested_epoll() -> TestResult {
    with_setup(|| {
        for (label, et) in [("level", 0u32), ("edge", crate::epoll::EPOLLET)] {
            let srv = open_unix_stream()?;
            let (addr, alen) = unix_sockaddr(if et == 0 {
                b"/abi-nested-epoll-lvl"
            } else {
                b"/abi-nested-epoll-et"
            });
            if call(
                Syscall::SocketBind.raw(),
                a2(srv, addr.as_ptr() as u64, alen),
            )
            .ok_or("bind status")?
                != 0
            {
                return Err("listener bind failed");
            }
            if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
                return Err("listen failed");
            }

            let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
            if epfd < 0 {
                return Err("epoll_create failed");
            }
            let epfd = epfd as u64;
            let mut interest = [0u8; 12];
            interest[..4].copy_from_slice(&(1u32 | et).to_ne_bytes()); // EPOLLIN [| EPOLLET]
            interest[4..].copy_from_slice(&0x4C49_5354u64.to_ne_bytes());
            if call(
                Syscall::EpollCtl.raw(),
                a3(epfd, 1, srv, interest.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("epoll_ctl ADD of the listener failed");
            }

            // pollfd { fd: epfd, events: POLLIN, revents: 0 }.
            let mut pfd = [0u8; 8];
            pfd[0..4].copy_from_slice(&(epfd as i32).to_ne_bytes());
            pfd[4..6].copy_from_slice(&0x1u16.to_ne_bytes());

            // Negative half: an idle listener must not make the epoll fd
            // readable, or the outer loop spins on an epoll_wait that
            // returns nothing.
            if call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) != Some(0) {
                return Err("idle listener made the nested epoll fd readable");
            }

            let cli = open_unix_stream()?;
            if call(
                Syscall::SocketConnect.raw(),
                a2(cli, addr.as_ptr() as u64, alen),
            )
            .ok_or("connect status")?
                != 0
            {
                return Err("client connect failed");
            }

            // The epoll fd must now be POLLIN to an outer poll(2)...
            pfd[6..8].copy_from_slice(&0u16.to_ne_bytes());
            match call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) {
                Some(1) if u16::from_ne_bytes(pfd[6..8].try_into().unwrap()) & 0x1 != 0 => {}
                _ => {
                    return Err(if et == 0 {
                        "pending connection did not make the nested epoll fd POLLIN (level)"
                    } else {
                        "pending connection did not make the nested epoll fd POLLIN (edge)"
                    })
                }
            }
            // ...and the epoll_wait the woken loop then runs must agree.
            // Disagreement here is worse than a miss: the outer poll returns
            // ready, epoll_wait returns nothing, and the loop spins hot.
            if epoll_ready_now(epfd)? != 1 {
                return Err(if et == 0 {
                    "outer poll said ready but epoll_wait delivered no event (level)"
                } else {
                    "outer poll said ready but epoll_wait delivered no event (edge)"
                });
            }
            // And the accept it then issues must produce the connection.
            let conn = call(Syscall::SocketAccept.raw(), a0(srv)).ok_or("accept status")?;
            if conn < 0 {
                return Err("accept after the nested-epoll wake returned no connection");
            }
            let _ = label;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_listener_readable_through_nested_epoll
);

/// Socket-activation shape: an AF_UNIX listener already has PENDING connections
/// BEFORE it is added to an epoll set. systemd queues client connections on the
/// socket-activated listener, hands the fd to the daemon (dbus-broker /
/// journald), and only THEN does the daemon `epoll_ctl(ADD)` it. The first
/// `epoll_wait` MUST report the already-ready listener — both level and edge
/// (EPOLLET owes an initial-readiness edge for an fd that is ready at ADD).
///
/// This is the exact strand a full-desktop boot dies on: the `/run/dbus/
/// system_bus_socket` listener carries queued connections, dbus-broker adds the
/// inherited fd to its epoll, `epoll_wait` never reports it, so it never
/// `accept`s — the session bus wedges and the Plasma greeter hangs waiting for
/// a bus reply that can't arrive. The neighbouring
/// `..._readable_through_nested_epoll` cannot catch this: it registers the
/// listener with epoll BEFORE the connection, so it exercises the arrival edge,
/// never the already-pending-at-registration state.
fn smoke_abi_socket_listener_pending_before_epoll_add_is_reported() -> TestResult {
    with_setup(|| {
        for (label, et) in [("level", 0u32), ("edge", crate::epoll::EPOLLET)] {
            let srv = open_unix_stream()?;
            let (addr, alen) = unix_sockaddr(if et == 0 {
                b"/abi-pending-preadd-lvl"
            } else {
                b"/abi-pending-preadd-et"
            });
            if call(
                Syscall::SocketBind.raw(),
                a2(srv, addr.as_ptr() as u64, alen),
            )
            .ok_or("bind status")?
                != 0
            {
                return Err("listener bind failed");
            }
            if call(Syscall::SocketListen.raw(), a1(srv, 16)).ok_or("listen status")? != 0 {
                return Err("listen failed");
            }

            // Queue a connection BEFORE the listener is watched — the socket
            // sits readable with a pending accept, exactly as an inherited
            // socket-activated fd does when the daemon finally epolls it.
            let cli = open_unix_stream()?;
            if call(
                Syscall::SocketConnect.raw(),
                a2(cli, addr.as_ptr() as u64, alen),
            )
            .ok_or("connect status")?
                != 0
            {
                return Err("client connect failed");
            }

            // NOW add the already-pending listener to a fresh epoll.
            let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
            if epfd < 0 {
                return Err("epoll_create failed");
            }
            let epfd = epfd as u64;
            let mut interest = [0u8; 12];
            interest[..4].copy_from_slice(&(1u32 | et).to_ne_bytes()); // EPOLLIN [| EPOLLET]
            interest[4..].copy_from_slice(&0x4C49_5354u64.to_ne_bytes());
            if call(
                Syscall::EpollCtl.raw(),
                a3(epfd, 1, srv, interest.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("epoll_ctl ADD of the already-pending listener failed");
            }

            // The very first epoll_wait must report the already-pending
            // listener. Missing it here is the dbus-broker never-accepts strand.
            if epoll_ready_now(epfd)? != 1 {
                return Err(if et == 0 {
                    "epoll_wait missed a listener already pending at ADD (level)"
                } else {
                    "epoll_wait missed a listener already pending at ADD (edge) — the socket-activation dbus-broker strand"
                });
            }
            // And the accept it then issues must produce the connection.
            let conn = call(Syscall::SocketAccept.raw(), a0(srv)).ok_or("accept status")?;
            if conn < 0 {
                return Err("accept after the epoll report returned no connection");
            }
            let _ = label;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_listener_pending_before_epoll_add_is_reported
);

/// A task parked in `epoll_wait` with an INFINITE timeout on a CONNECTED
/// AF_UNIX socketpair must wake when its peer sends.
///
/// This is the shape a udev worker sits in: `epoll_wait(-1)` on its worker
/// socket, waiting for udevd to hand it a device event. Measured on a real
/// boot, those workers park with `checks` CLIMBING — the park re-fires and
/// the scan re-runs — and still never see a message, until udevd is stuck
/// at "18 children at max", `/run/udev/data` stays empty, no device gets a
/// `seat` tag, and libinput enumerates nothing.
///
/// The neighbouring `..._epoll_level_redelivers_partial_read` covers the
/// SCAN (`epoll_wait` with timeout 0, asking "is it ready now"). It cannot
/// catch a missing wake, because a fresh scan finds the data whether or not
/// anything was ever notified. Both halves are asserted here for the same
/// reason they are on the listener test:
///   1. `send()` must wake the task parked on the I/O waiter registry and
///      bump the readiness generation — the channel that breaks an infinite
///      park out of its re-park loop. It leaves both out while nobody is
///      parked there (`RingBuf::wake_reader`), so a waiter is registered
///      first, as the park does.
///   2. the re-executed scan must then report the fd ready.
///
/// Half 1 failing is invisible to every timeout-0 epoll test in the file.
fn smoke_abi_socket_connected_pair_send_wakes_parked_epoll() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct Parked(AtomicU32);
    impl alloc::task::Wake for Parked {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    with_setup(|| {
        crate::handlers::io_waker_init();
        narf_net::readiness::set_hook(crate::handlers::wake_io_waiters);
        let (tx, rx) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let epfd = add_level_epollin(rx)?;

        // Negative half: an idle pair must not report ready, or a parked
        // worker degenerates into a read/EAGAIN spin.
        if epoll_ready_now(epfd)? != 0 {
            return Err("idle socketpair reported epoll-ready before any send");
        }

        let parked = Arc::new(Parked(AtomicU32::new(0)));
        if crate::handlers::register_io_waiter(FAKE_TASK, parked.clone().into()) {
            return Err("a wake was latched before any send");
        }
        let before = narf_net::readiness::generation();
        let wire = b"udev-device-event";
        let sent = call(
            Syscall::SocketSend.raw(),
            a3(tx, wire.as_ptr() as u64, wire.len() as u64, 0),
        );
        crate::handlers::drop_io_waiter(FAKE_TASK);
        if sent != Some(wire.len() as i64) {
            return Err("send on the connected pair failed");
        }

        // Half 1: the wake channel. Without this bump a peer parked in
        // `epoll_wait(-1)` only ever re-scans off the lost-wake backstop —
        // which is exactly the "checks climbing, nothing ever ready" shape
        // the udev workers show.
        if narf_net::readiness::generation() <= before {
            return Err("send() published no readiness wake for a parked epoll waiter");
        }
        if parked.0.load(Ordering::Acquire) != 1 {
            return Err("send() did not wake the parked epoll waiter");
        }
        // Half 2: the scan a woken waiter re-executes must see the data.
        if epoll_ready_now(epfd)? != 1 {
            return Err("sent bytes did not make the connected pair epoll-readable");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connected_pair_send_wakes_parked_epoll
);

/// A connected AF_UNIX stream whose PEER closes must become POLLIN|POLLHUP:
/// Linux reports POLLIN (so the reader runs read()→0=EOF and tears the
/// connection down) AND POLLHUP. The close travels `SocketFile::drop` →
/// `tx.close()`, which latches POLL_IN|POLL_HUP into the peer's rx ring — both
/// its durable readiness cell (waking a reader armed on it) and, via
/// `readiness::notify`, the legacy generation channel.
///
/// Same two-halves shape as the send-wake twin above:
///   1. the close must publish a readiness wake (generation bump) — without it
///      a reader parked in `poll(-1)`/`epoll_wait(-1)` never re-scans and the
///      fd hangs forever instead of surfacing EOF. Invisible to any timeout-0
///      scan, so it is asserted directly.
///   2. the re-scan a woken poller runs must then report POLLIN|POLLHUP.
fn smoke_abi_socket_connected_pair_peer_close_reports_hup() -> TestResult {
    with_setup(|| {
        const POLLIN: u16 = 0x1;
        const POLLHUP: u16 = 0x10;
        let (peer, rx) = make_pair(SOCK_STREAM)?;

        // pollfd { fd: rx, events: POLLIN, revents: 0 } — 8 bytes.
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(rx as i32).to_ne_bytes());
        pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        // Negative half: an open, idle pair must NOT report ready on POLLIN.
        if call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) != Some(0) {
            return Err("open idle connected pair reported POLLIN before peer close");
        }

        let before = narf_net::readiness::generation();
        // Drop the peer endpoint (its only fd). SocketFile::drop closes its tx
        // ring, i.e. OUR rx ring → EOF.
        if call(Syscall::Close.raw(), a0(peer)) != Some(0) {
            return Err("closing the peer half failed");
        }
        // Half 1: peer close must publish a readiness wake.
        if narf_net::readiness::generation() <= before {
            return Err("peer close published no readiness wake for a parked poller");
        }
        // Half 2: the re-scan reports POLLIN (EOF) and POLLHUP. POLLHUP is
        // reported even though only POLLIN was requested (poll_scan folds in
        // POLL_ERR|POLL_HUP|POLL_NVAL unconditionally, matching Linux).
        pfd[6..8].copy_from_slice(&0u16.to_ne_bytes());
        match call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) {
            Some(1) => {
                let revents = u16::from_le_bytes(pfd[6..8].try_into().unwrap());
                if revents & POLLIN == 0 {
                    return Err("peer-closed stream did not report POLLIN (EOF)");
                }
                if revents & POLLHUP == 0 {
                    return Err("peer-closed stream did not report POLLHUP");
                }
            }
            _ => return Err("peer-closed stream was not reported ready by poll"),
        }
        let _ = call(Syscall::Close.raw(), a0(rx));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connected_pair_peer_close_reports_hup
);

// ─────────────────────────── SocketShutdown ───────────────────────────

fn smoke_abi_socket_shutdown_pos() -> TestResult {
    with_setup(|| {
        // shutdown() on a connected pair half → Ok(0).
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let n = Syscall::SocketShutdown.raw();
        let r = call(n, a1(fd0, SHUT_RDWR)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("shutdown() on a connected socket did not return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_shutdown_pos);

fn smoke_abi_socket_shutdown_neg() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketShutdown.raw();
        let r = call(n, a1(BAD_FD, SHUT_RDWR)).ok_or("status not Ok")?;
        // sockfd_lookup_light on an absent fd → -EBADF.
        if r != EBADF {
            return Err("shutdown() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_shutdown_neg);

// ── AF_UNIX Linux-errno-parity fixes (audit vs net/unix/af_unix.c) ──

// unix_shutdown ALWAYS returns 0, even on a never-connected AF_UNIX socket
// (net/unix/af_unix.c: the only early return is the -EINVAL `how` check; the
// tail is an unconditional `return 0`). NARF used to return -ENOTCONN here.
fn smoke_abi_socket_shutdown_unconnected_ok() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let r = call(Syscall::SocketShutdown.raw(), a1(fd, SHUT_RDWR)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("shutdown() on an unconnected AF_UNIX socket must return 0");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_shutdown_unconnected_ok
);

// unix_shutdown rejects an out-of-range `how` with -EINVAL before anything
// else: `if (mode < SHUT_RD || mode > SHUT_RDWR) return -EINVAL`. how=3 is
// past SHUT_RDWR(2).
fn smoke_abi_socket_shutdown_bad_how_einval() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        )
        .ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        if call(Syscall::SocketShutdown.raw(), a1(fd0, 3)) != Some(EINVAL) {
            return Err("shutdown() with how=3 (> SHUT_RDWR) must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_shutdown_bad_how_einval
);

// unix_stream_read_generic returns -EINVAL (NOT -ENOTCONN) for a recv on a
// never-connected AF_UNIX stream socket (`sk_state != TCP_ESTABLISHED`).
fn smoke_abi_socket_recv_unconnected_einval() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let mut buf = [0u8; 8];
        if call(
            Syscall::SocketRecv.raw(),
            a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("recv() on an unconnected AF_UNIX stream socket must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_recv_unconnected_einval
);

// unix_dgram_sendmsg returns -ENOTCONN (NOT -EINVAL) for a send with no
// destination on an unconnected datagram socket (`other = unix_peer_get(sk)`
// is NULL → -ENOTCONN).
fn smoke_abi_socket_dgram_send_no_dest_enotconn() -> TestResult {
    with_setup(|| {
        let fd = match call(Syscall::SocketOpen.raw(), a2(AF_UNIX, SOCK_DGRAM, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_UNIX, SOCK_DGRAM) failed"),
        };
        let payload = b"x";
        if call(
            Syscall::SocketSend.raw(),
            a3(fd, payload.as_ptr() as u64, payload.len() as u64, 0),
        ) != Some(ENOTCONN)
        {
            return Err("send() with no dest on an unconnected dgram socket must return -ENOTCONN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_send_no_dest_enotconn
);

// connect() to a PATHNAME that does not exist is -ENOENT, not -ECONNREFUSED
// (Linux `unix_find_bsd` `kern_path` failure). Clients (libdbus/libwayland/Xlib)
// treat ENOENT as "server not up yet, retry" but ECONNREFUSED as fatal.
fn smoke_abi_socket_connect_missing_path_enoent() -> TestResult {
    with_setup(|| {
        let cli = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-enoent-never-bound.sock");
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        ) != Some(ENOENT)
        {
            return Err("connect() to a missing pathname must return -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connect_missing_path_enoent
);

// sendto() to a PATHNAME datagram address that does not exist is -ENOENT
// (Linux `unix_dgram_sendmsg`→`unix_find_other` `kern_path` failure).
fn smoke_abi_socket_dgram_sendto_missing_path_enoent() -> TestResult {
    with_setup(|| {
        let tx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"/abi-enoent-dgram-missing.sock");
        let payload = b"x";
        let send_args = SyscallArgs {
            arg0: tx,
            arg1: payload.as_ptr() as u64,
            arg2: payload.len() as u64,
            arg3: 0,
            arg4: addr.as_ptr() as u64,
            arg5: alen,
        };
        if call(Syscall::SocketSend.raw(), send_args) != Some(ENOENT) {
            return Err("sendto() to a missing pathname must return -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_sendto_missing_path_enoent
);

// connect() to a path that EXISTS but is not a live listener is -ECONNREFUSED,
// NOT -ENOENT (Linux `unix_find_bsd`: node present, not a bound socket →
// -ECONNREFUSED). A plain file stands in for the "present but not connectable"
// node — this proves the ENOENT/ECONNREFUSED split keys on node existence.
fn smoke_abi_socket_connect_existing_nonsocket_econnrefused() -> TestResult {
    with_memfs("/m", "m", &[], || {
        let plain = b"/m/plainfile\0";
        if call_creat(plain.as_ptr() as u64, 0o644).ok_or("creat status")? < 0 {
            return Err("creat of the stand-in file failed");
        }
        let cli = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/m/plainfile");
        // -111 == ECONNREFUSED: the node exists, so it is NOT the ENOENT path.
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        ) != Some(-111)
        {
            return Err("connect() to an existing non-socket path must return -ECONNREFUSED");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connect_existing_nonsocket_econnrefused
);

// MSG_OOB is unsupported on AF_UNIX (no CONFIG_AF_UNIX_OOB) → a send with it is
// -EOPNOTSUPP, both stream and datagram (Linux unix_stream/dgram_sendmsg).
fn smoke_abi_socket_send_msg_oob_eopnotsupp() -> TestResult {
    const MSG_OOB: u64 = 0x1;
    with_setup(|| {
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        )
        .ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let p = b"x";
        if call(
            Syscall::SocketSend.raw(),
            a3(fd0, p.as_ptr() as u64, 1, MSG_OOB),
        ) != Some(EOPNOTSUPP)
        {
            return Err("stream send(MSG_OOB) must return -EOPNOTSUPP");
        }
        let d = open_unix(SOCK_DGRAM)?;
        if call(
            Syscall::SocketSend.raw(),
            a3(d, p.as_ptr() as u64, 1, MSG_OOB),
        ) != Some(EOPNOTSUPP)
        {
            return Err("dgram send(MSG_OOB) must return -EOPNOTSUPP");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_send_msg_oob_eopnotsupp
);

// A datagram larger than the send buffer is -EMSGSIZE (Linux unix_dgram_sendmsg
// `len > sk_sndbuf - 32`), not the syscall-layer -EINVAL.
fn smoke_abi_socket_dgram_send_oversized_emsgsize() -> TestResult {
    with_setup(|| {
        let d = open_unix(SOCK_DGRAM)?;
        let big = alloc::vec![0u8; 213_000]; // > UNIX_DGRAM_SNDBUF(212992) - 32
        if call(
            Syscall::SocketSend.raw(),
            a3(d, big.as_ptr() as u64, big.len() as u64, 0),
        ) != Some(EMSGSIZE_ERR)
        {
            return Err("oversized datagram must return -EMSGSIZE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_send_oversized_emsgsize
);

// A stream connect to a path where a DATAGRAM socket is bound is -EPROTOTYPE
// (Linux unix_find_bsd `sk->sk_type != type`), not ECONNREFUSED/ENOENT.
fn smoke_abi_socket_stream_connect_wrong_type_eprototype() -> TestResult {
    with_memfs("/m", "m", &[], || {
        let d = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"/m/dsock");
        if call(Syscall::SocketBind.raw(), a2(d, addr.as_ptr() as u64, alen))
            .ok_or("bind status")?
            != 0
        {
            return Err("dgram bind failed");
        }
        let cli = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        ) != Some(EPROTOTYPE)
        {
            return Err("stream connect to a datagram-bound path must return -EPROTOTYPE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_stream_connect_wrong_type_eprototype
);

// Linux `unix_dgram_connect` validates the target at connect time: a datagram
// connect to a missing pathname is -ENOENT (not a deferred, always-Ok connect).
fn smoke_abi_socket_dgram_connect_missing_enoent() -> TestResult {
    with_setup(|| {
        let d = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"/abi-dgram-connect-missing.sock");
        if call(
            Syscall::SocketConnect.raw(),
            a2(d, addr.as_ptr() as u64, alen),
        ) != Some(ENOENT)
        {
            return Err("dgram connect to a missing path must return -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_connect_missing_enoent
);

// ──────────────────────────── SocketGetSockOpt ────────────────────────

fn smoke_abi_socket_getsockopt_pos() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let mut val = [0u8; 4];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let n = Syscall::SocketGetSockOpt.raw();
        // getsockopt(fd, SOL_SOCKET, SO_TYPE, &val, &optlen).
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_TYPE,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        let r = call(n, args).ok_or("status not Ok")?;
        if r != 0 {
            return Err("getsockopt(SO_TYPE) did not return 0");
        }
        // The handler writes the socket type back and updates optlen to 4.
        let got = u32::from_ne_bytes(val);
        if got != SOCK_STREAM as u32 {
            return Err("getsockopt(SO_TYPE) did not report SOCK_STREAM");
        }
        if u32::from_ne_bytes(optlen) != 4 {
            return Err("getsockopt did not update optlen to 4");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getsockopt_pos);

fn smoke_abi_socket_getsockopt_neg() -> TestResult {
    with_setup(|| {
        let n = Syscall::SocketGetSockOpt.raw();
        let mut val = [0u8; 4];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: BAD_FD,
            arg1: SOL_SOCKET,
            arg2: SO_TYPE,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        // sockfd_lookup_light on an absent fd → -EBADF.
        if call(n, args) != Some(EBADF) {
            return Err("getsockopt() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getsockopt_neg);

fn smoke_abi_socket_getsockopt_peersec_without_lsm() -> TestResult {
    with_setup(|| {
        const SO_PEERSEC: u64 = 31;
        let fd = open_unix_stream()?;
        let mut val = [0u8; 64];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_PEERSEC,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        match call(Syscall::SocketGetSockOpt.raw(), args) {
            Some(-92) => Ok(()),
            _ => Err("SO_PEERSEC without an LSM did not return ENOPROTOOPT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getsockopt_peersec_without_lsm
);

fn smoke_abi_socket_getsockopt_peergroups() -> TestResult {
    with_setup(|| {
        const SO_PEERGROUPS: u64 = 59;
        let groups = [12u32, 34, 56];
        if call(
            Syscall::Setgroups.raw(),
            a1(groups.len() as u64, groups.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups setup failed");
        }
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("socketpair setup failed");
        }
        let fd = i32::from_ne_bytes(sv[0..4].try_into().unwrap()) as u64;
        let mut val = [0u8; 64];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_PEERGROUPS,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::SocketGetSockOpt.raw(), args) != Some(0) {
            return Err("SO_PEERGROUPS failed");
        }
        if u32::from_ne_bytes(optlen) != 12 {
            return Err("SO_PEERGROUPS returned wrong length");
        }
        let returned = [
            u32::from_ne_bytes(val[0..4].try_into().unwrap()),
            u32::from_ne_bytes(val[4..8].try_into().unwrap()),
            u32::from_ne_bytes(val[8..12].try_into().unwrap()),
        ];
        if returned != groups {
            return Err("SO_PEERGROUPS returned wrong gids");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getsockopt_peergroups);

// A user in more supplementary groups than the caller's initial probe buffer
// holds. Linux answers with ERANGE and writes the REQUIRED byte length into
// *optlen so the caller can grow its buffer and retry. dbus-broker's
// sockopt_get_peergroups does exactly this (8-slot probe, realloc on ERANGE
// using the returned optlen); without the writeback its retry reused the same
// too-small size, ERANGEd again, and the broker rejected the peer with a fatal
// error — taking down the session bus and hanging every real login (the greeter
// user has ≤7 groups, so it never tripped this).
fn smoke_abi_socket_getsockopt_peergroups_erange_sets_optlen() -> TestResult {
    with_setup(|| {
        const SO_PEERGROUPS: u64 = 59;
        let groups = [11u32, 22, 33, 44, 55, 66, 77, 88]; // 8 groups → 32 bytes
        if call(
            Syscall::Setgroups.raw(),
            a1(groups.len() as u64, groups.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups setup failed");
        }
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("socketpair setup failed");
        }
        let fd = i32::from_ne_bytes(sv[0..4].try_into().unwrap()) as u64;

        // Probe with room for a single gid — must ERANGE and report the size.
        let mut small = [0u8; 4];
        let mut optlen = (small.len() as u32).to_ne_bytes();
        let probe = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_PEERGROUPS,
            arg3: small.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::SocketGetSockOpt.raw(), probe) != Some(-34) {
            return Err("too-small SO_PEERGROUPS did not return ERANGE");
        }
        if u32::from_ne_bytes(optlen) != 32 {
            return Err("SO_PEERGROUPS ERANGE did not set *optlen to the required size");
        }

        // Grow to the reported size and retry — must now succeed with all gids.
        let mut big = [0u8; 32];
        let mut optlen2 = (big.len() as u32).to_ne_bytes();
        let retry = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_PEERGROUPS,
            arg3: big.as_mut_ptr() as u64,
            arg4: optlen2.as_mut_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::SocketGetSockOpt.raw(), retry) != Some(0) {
            return Err("SO_PEERGROUPS retry with grown buffer failed");
        }
        if u32::from_ne_bytes(optlen2) != 32 {
            return Err("SO_PEERGROUPS retry returned wrong length");
        }
        for (i, want) in groups.iter().enumerate() {
            let got = u32::from_ne_bytes(big[i * 4..i * 4 + 4].try_into().unwrap());
            if got != *want {
                return Err("SO_PEERGROUPS retry returned wrong gids");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getsockopt_peergroups_erange_sets_optlen
);

fn smoke_abi_socket_getsockopt_peerpidfd_unavailable() -> TestResult {
    with_setup(|| {
        const SO_PEERPIDFD: u64 = 77;
        let fd = open_unix_stream()?;
        let mut val = [0u8; 8];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_PEERPIDFD,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        // `sk_getsockopt`: an unconnected socket has no `sk_peer_pid` →
        // -ENODATA. (This used to pin NARF's blanket -ENOPROTOOPT.)
        match call(Syscall::SocketGetSockOpt.raw(), args) {
            Some(-61) => Ok(()),
            _ => Err("SO_PEERPIDFD on an unconnected socket did not return ENODATA"),
        }
    })
}

/// `SO_PEERPIDFD` on a connected AF_UNIX socket returns a close-on-exec pidfd
/// for the peer (both ends of this socketpair are ours, so it names us), with
/// `optlen` clamped to `sizeof(int)`; a bad `optval` is -EFAULT.
fn smoke_abi_socket_getsockopt_peerpidfd_connected() -> TestResult {
    with_setup(|| {
        const SO_PEERPIDFD: u64 = 77;
        const F_GETFD: u64 = 1;
        const FD_CLOEXEC: i64 = 1;
        let (fd0, _fd1) = socketpair_fds()?;
        let mut val = [0xFFu8; 8];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd0,
            arg1: SOL_SOCKET,
            arg2: SO_PEERPIDFD,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        match call(Syscall::SocketGetSockOpt.raw(), args) {
            Some(0) => {}
            Some(-92) => return Err("SO_PEERPIDFD is still ENOPROTOOPT"),
            _ => return Err("SO_PEERPIDFD on a connected socket did not succeed"),
        }
        if u32::from_ne_bytes(optlen) != 4 {
            return Err("SO_PEERPIDFD optlen was not sizeof(int)");
        }
        let pidfd = i32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
        if pidfd < 0 || val[4..] != [0xFF; 4] {
            return Err("SO_PEERPIDFD did not write exactly one fd");
        }
        // It is a live pidfd naming this (the peer) process: signal 0 succeeds.
        if call(Syscall::PidfdSendSignal.raw(), a3(pidfd as u64, 0, 0, 0)) != Some(0) {
            return Err("the SO_PEERPIDFD fd is not a usable pidfd for the peer");
        }
        if call(Syscall::Fcntl.raw(), a1(pidfd as u64, F_GETFD)) != Some(FD_CLOEXEC) {
            return Err("the SO_PEERPIDFD fd is not close-on-exec");
        }
        // A bad optval faults after the pidfd is made, and must not leak it.
        let bad = SyscallArgs { arg3: 0x10, ..args };
        match call(Syscall::SocketGetSockOpt.raw(), bad) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("SO_PEERPIDFD with a bad optval was not EFAULT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getsockopt_peerpidfd_connected
);
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getsockopt_peerpidfd_unavailable
);

// getsockopt(SO_ACCEPTCONN) is the gate systemd's is_socket_internal() (behind
// sd_is_socket, which decides whether sd-bus negotiates SCM_RIGHTS fd-passing)
// probes whenever its `listening` arg is >= 0 — e.g. sd_bus's
// sd_is_socket(fd, AF_UNIX, 0, 0). A fresh (non-listening) socket must report 0;
// an error there disables NEGOTIATE_UNIX_FD and breaks elogind CreateSession.
fn smoke_abi_socket_acceptconn_not_listening() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let mut val = [0u8; 4];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_ACCEPTCONN,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        let r = call(Syscall::SocketGetSockOpt.raw(), args).ok_or("status not Ok")?;
        if r != 0 {
            return Err("getsockopt(SO_ACCEPTCONN) did not return 0");
        }
        if u32::from_ne_bytes(val) != 0 {
            return Err("SO_ACCEPTCONN on a non-listening socket was not 0");
        }
        if u32::from_ne_bytes(optlen) != 4 {
            return Err("getsockopt(SO_ACCEPTCONN) did not update optlen to 4");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_acceptconn_not_listening
);

fn smoke_abi_socket_acceptconn_listening() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-acceptconn");
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() pre-listen failed");
        }
        if call(Syscall::SocketListen.raw(), a1(fd, 16)).ok_or("listen status")? != 0 {
            return Err("listen() failed");
        }
        let mut val = [0u8; 4];
        let mut optlen = (val.len() as u32).to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_ACCEPTCONN,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        let r = call(Syscall::SocketGetSockOpt.raw(), args).ok_or("status not Ok")?;
        if r != 0 {
            return Err("getsockopt(SO_ACCEPTCONN) did not return 0");
        }
        if u32::from_ne_bytes(val) != 1 {
            return Err("SO_ACCEPTCONN on a listening socket was not 1");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_acceptconn_listening);

// A socket fd must `fstat` as S_IFSOCK (0o140000), not a char device. systemd's
// is_socket_internal() rejects any fd whose st_mode fails S_ISSOCK before it
// even looks at the family — so without this, sd-bus fd-passing never turns on.
fn smoke_abi_socket_fstat_is_sock() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        // This suite is linux-compat, so Fstat routes to sys_fstat_linux and
        // writes the arch's uapi `struct stat`.
        let mut stat = [0u8; 256];
        let r =
            call(Syscall::Fstat.raw(), a1(fd, stat.as_mut_ptr() as u64)).ok_or("status not Ok")?;
        if r != 0 {
            return Err("fstat of a socket fd did not return 0");
        }
        let mode = stat_mode(&stat);
        if mode & 0o170000 != 0o140000 {
            return Err("socket fd did not fstat as S_IFSOCK");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_fstat_is_sock);

// ──────────────────────────── SocketSetSockOpt ────────────────────────

fn smoke_abi_socket_setsockopt_pos() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let val = 1u32.to_ne_bytes();
        let n = Syscall::SocketSetSockOpt.raw();
        // setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &1, 4).
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_REUSEADDR,
            arg3: val.as_ptr() as u64,
            arg4: val.len() as u64,
            ..Default::default()
        };
        let r = call(n, args).ok_or("status not Ok")?;
        if r != 0 {
            return Err("setsockopt(SO_REUSEADDR) did not return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_setsockopt_pos);

fn smoke_abi_socket_setsockopt_neg() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let val = 1u32.to_ne_bytes();
        let n = Syscall::SocketSetSockOpt.raw();
        // val_len == 0 → handler rejects up front with the -1 sentinel.
        let args = SyscallArgs {
            arg0: fd,
            arg1: SOL_SOCKET,
            arg2: SO_REUSEADDR,
            arg3: val.as_ptr() as u64,
            arg4: 0,
            ..Default::default()
        };
        // optlen == 0 < sizeof(int): sock_setsockopt's per-option length check
        // → -EINVAL.
        if call(n, args) != Some(EINVAL) {
            return Err("setsockopt() with zero optlen did not return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_setsockopt_neg);

// ─────────────────────────── SocketGetSockName ────────────────────────

fn smoke_abi_socket_getsockname_pos() -> TestResult {
    with_setup(|| {
        // A bound UnixListener has a local_addr (its path).
        let fd = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-getsockname");
        let bind = Syscall::SocketBind.raw();
        if call(bind, a2(fd, addr.as_ptr() as u64, alen)).ok_or("bind status")? != 0 {
            return Err("bind failed");
        }
        let listen = Syscall::SocketListen.raw();
        if call(listen, a1(fd, 16)).ok_or("listen status")? != 0 {
            return Err("listen failed");
        }
        let mut out = [0u8; 128];
        let mut outlen = (out.len() as u32).to_ne_bytes();
        let n = Syscall::SocketGetSockName.raw();
        let r = call(
            n,
            a2(fd, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        )
        .ok_or("status not Ok")?;
        if r != 0 {
            return Err("getsockname() on a bound listener did not return 0");
        }
        // family u16 must be AF_UNIX.
        let fam = u16::from_le_bytes([out[0], out[1]]);
        if fam != AF_UNIX as u16 {
            return Err("getsockname() did not report AF_UNIX family");
        }
        // optlen reports the full encoded length (>= 2).
        if u32::from_ne_bytes(outlen) < 2 {
            return Err("getsockname() did not update the address length");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getsockname_pos);

fn smoke_abi_socket_getsockname_neg() -> TestResult {
    with_setup(|| {
        let mut out = [0u8; 16];
        let mut outlen = (out.len() as u32).to_ne_bytes();
        let n = Syscall::SocketGetSockName.raw();
        let r = call(
            n,
            a2(BAD_FD, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        )
        .ok_or("status not Ok")?;
        // sockfd_lookup_light on an absent fd → -EBADF.
        if r != EBADF {
            return Err("getsockname() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getsockname_neg);

// ─────────────────────────── SocketGetPeerName ────────────────────────

fn smoke_abi_socket_getpeername_socketpair_pos() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;

        // An unnamed AF_UNIX peer is encoded as sa_family alone.  Keep the
        // caller capacity at one byte to also pin Linux's truncation rule:
        // copy only the available prefix, but report the full length.
        let mut out = [0xa5u8; 1];
        let mut outlen = 1u32.to_ne_bytes();
        let n = Syscall::SocketGetPeerName.raw();
        let r = call(
            n,
            a2(fd0, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        )
        .ok_or("status not Ok")?;
        if r != 0 {
            return Err("getpeername() on an unnamed socketpair failed");
        }
        if out[0] != (AF_UNIX as u16).to_le_bytes()[0] {
            return Err("getpeername() did not copy the available address prefix");
        }
        if u32::from_ne_bytes(outlen) != 2 {
            return Err("getpeername() did not report the full unnamed address length");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getpeername_socketpair_pos
);

fn smoke_abi_socket_getpeername_neg_badfd() -> TestResult {
    with_setup(|| {
        let mut out = [0u8; 16];
        let mut outlen = (out.len() as u32).to_ne_bytes();
        let n = Syscall::SocketGetPeerName.raw();
        let r = call(
            n,
            a2(BAD_FD, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        )
        .ok_or("status not Ok")?;
        // sockfd_lookup_light on an absent fd → -EBADF.
        if r != EBADF {
            return Err("getpeername() on a bad fd did not return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getpeername_neg_badfd);

fn smoke_abi_socket_getpeername_neg_unconnected() -> TestResult {
    with_setup(|| {
        // A fresh socket has no peer_addr() entry:
        // GetPeerName → NotConnected → -1.
        let fd = open_unix_stream()?;
        let mut out = [0u8; 16];
        let mut outlen = (out.len() as u32).to_ne_bytes();
        let n = Syscall::SocketGetPeerName.raw();
        let r = call(
            n,
            a2(fd, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        )
        .ok_or("status not Ok")?;
        // getpeername on a socket with no peer → -ENOTCONN.
        if r != ENOTCONN {
            return Err("getpeername() on an unconnected socket did not return -ENOTCONN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getpeername_neg_unconnected
);

// ───────────────────────────── SocketSendMsg ──────────────────────────

fn smoke_abi_socket_sendmsg_pos() -> TestResult {
    with_setup(|| {
        // Connected pair + a crafted msghdr with one iovec.
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;

        let payload = b"msg-bytes";
        // struct iovec { void *base; size_t len; }
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        // struct msghdr { name; namelen; iov; iovlen; ctrl; ctrllen; flags }
        let mut msg = [0u8; 56];
        // name = 0, namelen = 0 (offsets 0..12 stay zero)
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes()); // iov ptr
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes()); // iovlen = 1
                                                          // ctrl = 0, ctrllen = 0 (offsets 32..48 stay zero)
        let n = Syscall::SocketSendMsg.raw();
        let r = call(n, a2(fd0, msg.as_ptr() as u64, 0)).ok_or("status not Ok")?;
        if r != payload.len() as i64 {
            return Err("sendmsg() did not return the iovec byte count");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sendmsg_pos);

fn smoke_abi_socket_sendmsg_neg() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let n = Syscall::SocketSendMsg.raw();
        // A valid socket plus an unreadable msghdr is EFAULT.
        let r = call(n, a2(fd, 0, 0)).ok_or("status not Ok")?;
        if r != EFAULT {
            return Err("sendmsg() with NULL msghdr did not return EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sendmsg_neg);

fn smoke_abi_socket_sendmsg_exact_validation() -> TestResult {
    with_setup(|| {
        // MSG_CMSG_COMPAT is rejected before fd lookup; fd/type errors precede
        // importing the msghdr itself.
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(BAD_FD, BAD_USER_PTR, MSG_CMSG_COMPAT),
        ) != Some(EINVAL)
        {
            return Err("sendmsg compat flag did not precede EBADF");
        }
        if call(Syscall::SocketSendMsg.raw(), a2(BAD_FD, BAD_USER_PTR, 0)) != Some(EBADF) {
            return Err("sendmsg bad fd did not precede msghdr EFAULT");
        }
        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let non_socket = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(non_socket, BAD_USER_PTR, 0),
        ) != Some(ENOTSOCK_ERR)
        {
            return Err("sendmsg non-socket fd did not precede msghdr EFAULT");
        }

        let (tx, _rx) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&BAD_USER_PTR.to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0)) != Some(EFAULT) {
            return Err("sendmsg did not report an unreadable iovec array");
        }
        msg[16..24].copy_from_slice(&0u64.to_ne_bytes());
        msg[24..32].copy_from_slice(&1025u64.to_ne_bytes());
        if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0)) != Some(EMSGSIZE_ERR)
        {
            return Err("sendmsg iovlen > UIO_MAXIOV did not return EMSGSIZE");
        }

        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&BAD_USER_PTR.to_ne_bytes());
        iov[8..].copy_from_slice(&1u64.to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0)) != Some(EFAULT) {
            return Err("sendmsg ignored an unreadable iovec payload");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sendmsg_exact_validation
);

/// `____sys_sendmsg` copies the control messages into a `sock_kmalloc`
/// buffer: a length of `net.core.optmem_max` or more is ENOBUFS, and one
/// below it is taken.
fn smoke_abi_socket_sendmsg_control_is_bounded_by_optmem_max() -> TestResult {
    with_setup(|| {
        let (tx, rx) = socketpair_fds()?;
        let optmem = narf_filesystem::procfs::sys_net::optmem_max(0);
        // One record of a level AF_UNIX skips, as long as the buffer.
        let mut control = alloc::vec![0u8; optmem];
        control[8..12].copy_from_slice(&9999i32.to_ne_bytes());
        let payload = b"m";
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&1u64.to_ne_bytes());
        for (len, want) in [
            (optmem as u64, ENOBUFS),
            (i32::MAX as u64 + 1, ENOBUFS),
            (optmem as u64 - 16, 1),
        ] {
            control[..8].copy_from_slice(&len.to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            msg[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&len.to_ne_bytes());
            let r = call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0));
            if r != Some(want) {
                return Err("sendmsg did not bound its control messages by optmem_max");
            }
        }
        for fd in [tx, rx] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sendmsg_control_is_bounded_by_optmem_max
);

/// `sock_kmalloc` and `sk_filter_charge` count what the socket holds already
/// (`sk_omem_alloc`): an attached filter leaves less for control messages, a
/// filter for which there is no room is ENOMEM, and both are possible again
/// once the filter is gone.
fn smoke_abi_socket_option_memory_is_one_limit() -> TestResult {
    const SOL_SOCKET: u64 = 1;
    const SO_ATTACH_FILTER: u64 = 26;
    const SO_DETACH_FILTER: u64 = 27;
    /// `BPF_RET | BPF_K` of all bytes.
    const ACCEPT: [u8; 8] = [0x06, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
    const SO_MEMINFO: u64 = 55;
    /// `bpf_prog_size(4096)`.
    const LARGEST: usize = 72 + 4096 * 8;
    let max = &narf_filesystem::procfs::sys_net::OPTMEM_MAX;
    let saved = max.load(core::sync::atomic::Ordering::Relaxed);
    let result = with_setup(|| {
        max.store(100_000, core::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = socketpair_fds()?;
        let filter = ACCEPT.repeat(4096);
        let mut fprog = [0u8; 16];
        fprog[8..].copy_from_slice(&(filter.as_ptr() as u64).to_ne_bytes());
        let mut setsockopt = |name: u64, insns: u16| {
            fprog[..2].copy_from_slice(&insns.to_ne_bytes());
            call(
                Syscall::SocketSetSockOpt.raw(),
                SyscallArgs {
                    arg0: tx,
                    arg1: SOL_SOCKET,
                    arg2: name,
                    arg3: fprog.as_ptr() as u64,
                    arg4: 16,
                    arg5: 0,
                },
            )
        };
        let payload = b"m";
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&1u64.to_ne_bytes());
        // One record of a level AF_UNIX skips, as long as the buffer.
        let mut control = alloc::vec![0u8; 100_000];
        control[8..12].copy_from_slice(&9999i32.to_ne_bytes());
        let mut send_with = |len: usize| {
            control[..8].copy_from_slice(&(len as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            msg[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&(len as u64).to_ne_bytes());
            call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
        };
        let left = 100_000 - LARGEST;
        if setsockopt(SO_ATTACH_FILTER, 4096) != Some(0) {
            return Err("a filter within optmem_max was refused");
        }
        // SK_MEMINFO_OPTMEM.
        let mut meminfo = [0u8; 36];
        sockopt_get(tx, SOL_SOCKET, SO_MEMINFO, &mut meminfo)?;
        if meminfo[24..28] != (LARGEST as u32).to_ne_bytes() {
            return Err("SO_MEMINFO does not report the filter");
        }
        if send_with(left) != Some(ENOBUFS) || send_with(left - 8) != Some(1) {
            return Err("control messages are not limited by what the filter leaves");
        }
        // The old filter counts until the new one is in its place.
        if setsockopt(SO_ATTACH_FILTER, 4096) != Some(0) {
            return Err("a filter could not be replaced within optmem_max");
        }
        max.store(60_000, core::sync::atomic::Ordering::Relaxed);
        if setsockopt(SO_ATTACH_FILTER, 4096) != Some(ENOMEM) {
            return Err("a filter past optmem_max is not ENOMEM");
        }
        if setsockopt(SO_DETACH_FILTER, 0) != Some(0)
            || send_with(60_000 - 8) != Some(1)
            || setsockopt(SO_ATTACH_FILTER, 4096) != Some(0)
        {
            return Err("a detached filter still counts");
        }
        for fd in [tx, rx] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        Ok(())
    });
    max.store(saved, core::sync::atomic::Ordering::Relaxed);
    result
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_option_memory_is_one_limit
);

/// Exercise both inline scratch and heap fallbacks while preserving scatter
/// order, all descriptor imports before I/O, and SCM_RIGHTS identity/flags.
fn smoke_abi_socket_message_scratch_boundaries() -> TestResult {
    use alloc::sync::Arc;

    with_setup(|| {
        let passed = call(
            Syscall::SocketOpen.raw(),
            a2(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0),
        )
        .filter(|fd| *fd >= 0)
        .ok_or("passed socket setup failed")? as u32;
        for (iov_count, payload_len, rights_count) in [
            (1usize, 1usize, 1usize),
            (8, 128, 1),
            (9, 129, 3),
            (9, 129, 17),
        ] {
            let (tx, rx) = open_unix_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
            let mut input = [0u8; 129];
            for (i, byte) in input.iter_mut().enumerate() {
                *byte = (i as u8).wrapping_mul(37);
            }
            let mut iov = [0u8; 9 * 16];
            let mut offset = 0;
            for i in 0..iov_count {
                let len = if i + 1 == iov_count {
                    payload_len - offset
                } else {
                    payload_len / iov_count
                };
                iov[i * 16..i * 16 + 8]
                    .copy_from_slice(&(input[offset..].as_ptr() as u64).to_ne_bytes());
                iov[i * 16 + 8..i * 16 + 16].copy_from_slice(&(len as u64).to_ne_bytes());
                offset += len;
            }
            let mut control = [0u8; 17 * 24];
            for i in 0..rights_count {
                let start = i * 24;
                control[start..start + 8].copy_from_slice(&20u64.to_ne_bytes());
                control[start + 8..start + 12].copy_from_slice(&1i32.to_ne_bytes());
                control[start + 12..start + 16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
                control[start + 16..start + 20].copy_from_slice(&passed.to_ne_bytes());
            }
            let mut msg = [0u8; 56];
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&(iov_count as u64).to_ne_bytes());
            msg[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&((rights_count * 24) as u64).to_ne_bytes());
            let mut output = [0u8; 129];
            if iov_count == 9 {
                let saved: [u8; 8] = iov[8 * 16..8 * 16 + 8].try_into().unwrap();
                iov[8 * 16..8 * 16 + 8].copy_from_slice(&BAD_USER_PTR.to_ne_bytes());
                let result = call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0));
                iov[8 * 16..8 * 16 + 8].copy_from_slice(&saved);
                if result != Some(EFAULT)
                    || call(
                        Syscall::SocketRecv.raw(),
                        a3(rx, output.as_mut_ptr() as u64, 1, 0),
                    ) != Some(EAGAIN)
                {
                    return Err("late invalid send iovec published partial data");
                }
            }
            if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
                != Some(payload_len as i64)
            {
                return Err("scratch-boundary sendmsg failed");
            }

            offset = 0;
            for i in 0..iov_count {
                let len = if i + 1 == iov_count {
                    payload_len - offset
                } else {
                    payload_len / iov_count
                };
                iov[i * 16..i * 16 + 8]
                    .copy_from_slice(&(output[offset..].as_mut_ptr() as u64).to_ne_bytes());
                offset += len;
            }
            let mut received_control = [0u8; 88];
            msg[32..40].copy_from_slice(&(received_control.as_mut_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&88u64.to_ne_bytes());
            if iov_count == 9 {
                let saved: [u8; 8] = iov[8 * 16..8 * 16 + 8].try_into().unwrap();
                iov[8 * 16..8 * 16 + 8].copy_from_slice(&BAD_USER_PTR.to_ne_bytes());
                let result = call(Syscall::SocketRecvMsg.raw(), a2(rx, msg.as_ptr() as u64, 0));
                iov[8 * 16..8 * 16 + 8].copy_from_slice(&saved);
                if result != Some(EFAULT) {
                    return Err("late invalid receive iovec was accepted");
                }
            }
            if call(
                Syscall::SocketRecvMsg.raw(),
                a2(rx, msg.as_ptr() as u64, 0x4000_0000),
            ) != Some(payload_len as i64)
                || output[..payload_len] != input[..payload_len]
                || u64::from_ne_bytes(received_control[..8].try_into().unwrap())
                    != (16 + rights_count * 4) as u64
                || u32::from_ne_bytes(msg[48..52].try_into().unwrap()) != 0
            {
                return Err("scratch-boundary recvmsg lost data or ancillary records");
            }
            let original = fd::lookup(FAKE_TASK, passed).ok_or("passed fd disappeared")?;
            for i in 0..rights_count {
                let start = 16 + i * 4;
                let received =
                    u32::from_ne_bytes(received_control[start..start + 4].try_into().unwrap());
                let copy = fd::lookup(FAKE_TASK, received).ok_or("received fd missing")?;
                if !narf_lib::tcb_arena::TcbArc::ptr_eq(&copy.ops, &original.ops)
                    || !Arc::ptr_eq(&copy.description, &original.description)
                    || copy.flags != fd::FD_CLOEXEC
                    || copy.description.status_flags() & fd::O_NONBLOCK == 0
                {
                    return Err("scratch-boundary rights changed identity or flags");
                }
                let _ = call(Syscall::Close.raw(), a0(received as u64));
            }
            let _ = call(Syscall::Close.raw(), a0(tx));
            let _ = call(Syscall::Close.raw(), a0(rx));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_message_scratch_boundaries
);

// ───────────────────────────── SocketRecvMsg ──────────────────────────

fn smoke_abi_socket_recvmsg_pos() -> TestResult {
    with_setup(|| {
        // Prime one half of a pair, then recvmsg from the other.
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;
        let payload = b"rcv";
        let send = Syscall::SocketSend.raw();
        if call(
            send,
            a3(fd0, payload.as_ptr() as u64, payload.len() as u64, 0),
        )
        .ok_or("send status")?
            != payload.len() as i64
        {
            return Err("priming send failed");
        }

        let mut dst = [0u8; 16];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        let n = Syscall::SocketRecvMsg.raw();
        let r = call(n, a2(fd1, msg.as_ptr() as u64, 0)).ok_or("status not Ok")?;
        if r != payload.len() as i64 {
            return Err("recvmsg() did not return the sent byte count");
        }
        if &dst[..payload.len()] != payload {
            return Err("recvmsg() did not scatter the sent bytes into the iovec");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_recvmsg_pos);

fn smoke_abi_socket_recvmsg_neg() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let n = Syscall::SocketRecvMsg.raw();
        // ___sys_recvmsg's copy_msghdr_from_user faults on a NULL msghdr →
        // -EFAULT.
        if call(n, a2(fd, 0, 0)) != Some(EFAULT) {
            return Err("recvmsg() with NULL msghdr did not return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_recvmsg_neg);

// ─────────────────────────── SockRegisterBuf ──────────────────────────

fn smoke_abi_socket_sock_register_buf_pos() -> TestResult {
    with_setup(|| {
        let backing = [0u8; 64];
        let n = Syscall::SockRegisterBuf.raw();
        let r =
            call(n, a1(backing.as_ptr() as u64, backing.len() as u64)).ok_or("status not Ok")?;
        // Returns a non-negative buffer id (>= 0) on success.
        if r < 0 {
            return Err("sock_register_buf() did not return a valid buffer id");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sock_register_buf_pos);

fn smoke_abi_socket_sock_register_buf_neg() -> TestResult {
    with_setup(|| {
        let n = Syscall::SockRegisterBuf.raw();
        // A NULL buffer base is -EFAULT (io_uring io_buffer_validate access_ok),
        // NOT the old bare -1 that libc read as EPERM.
        let r = call(n, a1(0, 64)).ok_or("status not Ok")?;
        if r != -14 {
            return Err("sock_register_buf(NULL) must return -EFAULT (-14)");
        }
        // A zero-length registration is also -EFAULT (io_validate_user_buf_range
        // rejects `!ulen` with -EFAULT), NOT -EINVAL.
        let backing = [0u8; 8];
        let r = call(n, a1(backing.as_ptr() as u64, 0)).ok_or("status not Ok")?;
        if r != -14 {
            return Err("sock_register_buf(len=0) must return -EFAULT (-14)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sock_register_buf_neg);

// ───────────────────────────── SockSendZc ─────────────────────────────

fn smoke_abi_socket_sock_send_zc_pos() -> TestResult {
    with_setup(|| {
        // Register a buffer, connect a pair, send the registered slice.
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;

        let backing = *b"zerocopy";
        let reg = Syscall::SockRegisterBuf.raw();
        let buf_id = call(reg, a1(backing.as_ptr() as u64, backing.len() as u64))
            .ok_or("register status")?;
        if buf_id < 0 {
            return Err("buffer registration failed");
        }
        let n = Syscall::SockSendZc.raw();
        // sock_send_zc(fd, buf_id, off=0, len=8, flags=0).
        let r = call(n, a3(fd0, buf_id as u64, 0, backing.len() as u64)).ok_or("status not Ok")?;
        if r != backing.len() as i64 {
            return Err("sock_send_zc() did not return the sent byte count");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sock_send_zc_pos);

fn smoke_abi_socket_sock_send_zc_neg() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let n = Syscall::SockSendZc.raw();
        // An unregistered buf_id → registered_buffer_slice None → -EFAULT (a bad
        // send buffer, sendmsg(2)), NOT the old bare -1 (EPERM).
        let r = call(n, a3(fd, 9999, 0, 8)).ok_or("status not Ok")?;
        if r != -14 {
            return Err("sock_send_zc(bad buf_id) must return -EFAULT (-14)");
        }
        // A bad fd (after registering a valid buffer) → -EBADF, not EPERM.
        let backing = [0u8; 8];
        let bid = call(
            Syscall::SockRegisterBuf.raw(),
            a1(backing.as_ptr() as u64, 8),
        )
        .ok_or("status not Ok")?;
        if bid < 0 {
            return Err("could not register a buffer for the bad-fd case");
        }
        let r = call(n, a3(0xFFFF_FFFF, bid as u64, 0, 8)).ok_or("status not Ok")?;
        if r != -9 {
            return Err("sock_send_zc(bad fd) must return -EBADF (-9)");
        }
        // A live non-socket fd (e.g. pipe) → -ENOTSOCK (-88).
        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let non_socket = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        let r = call(n, a3(non_socket, bid as u64, 0, 8)).ok_or("status not Ok")?;
        if r != -88 {
            return Err("sock_send_zc(non-socket fd) must return -ENOTSOCK (-88)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sock_send_zc_neg);

/// Registered buffers follow io_uring's rules: at most 1 GiB each, inside
/// the user half (EFAULT), at most `IORING_MAX_REG_BUFFERS` for a task
/// (EINVAL), and gone with the task. A send of a whole 1 GiB buffer that is
/// not mapped is an errno.
fn smoke_abi_socket_registered_buffer_limits() -> TestResult {
    use crate::socket::{
        register_user_buffer, registered_buffer_slice, release_registered_buffers,
        MAX_REGISTERED_BUFS,
    };
    // Unmapped user address, as in the guarded-copy cases.
    const UNMAPPED_USER: u64 = 0x0000_0080_0000_0000;
    const SZ_1G: u64 = 1 << 30;
    // An owner no real task has.
    const OWNER: u64 = u64::MAX - 0x5e4d;
    with_setup(|| {
        let reg = Syscall::SockRegisterBuf.raw();
        if call(reg, a1(UNMAPPED_USER, SZ_1G + 1)) != Some(EFAULT)
            || call(reg, a1(BAD_USER_PTR - 8, 4096)) != Some(EFAULT)
        {
            return Err("a buffer past 1 GiB or the user half was registered");
        }
        let id = call(reg, a1(UNMAPPED_USER, SZ_1G))
            .filter(|id| *id > 0)
            .ok_or("a 1 GiB buffer was not registered")? as u64;
        let (fd0, fd1) = socketpair_fds()?;
        let sent = call(Syscall::SockSendZc.raw(), a3(fd0, id, 0, SZ_1G));
        for fd in [fd0, fd1] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        release_registered_buffers(crate::handlers::current_task_id());
        // The staging copy may fail first when memory is short.
        if !matches!(sent, Some(EFAULT) | Some(ENOMEM)) {
            return Err("sock_send_zc of an unmapped 1 GiB buffer must be EFAULT");
        }

        let mut last = 0;
        for _ in 0..MAX_REGISTERED_BUFS {
            last = register_user_buffer(OWNER, UNMAPPED_USER, 4096)
                .map_err(|_| "a buffer below the limit was refused")?;
        }
        let over = register_user_buffer(OWNER, UNMAPPED_USER, 4096);
        let held = registered_buffer_slice(OWNER, last, 8, 16);
        release_registered_buffers(OWNER);
        if over != Err(-EINVAL) {
            return Err("a task registered more than IORING_MAX_REG_BUFFERS buffers");
        }
        if held != Some((UNMAPPED_USER + 8, 16)) {
            return Err("a buffer at the limit could not be used");
        }
        if registered_buffer_slice(OWNER, last, 8, 16).is_some() {
            return Err("a released buffer could still be used");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_registered_buffer_limits
);

/// A zero-copy send on a stream socket whose peer has CLOSED is -EPIPE, matching
/// unix_stream_sendmsg (net/unix/af_unix.c: a dead peer sets `err = -EPIPE`).
/// This exercises the send-failure branch (SockError::Pipe -> errno 32), which
/// the bad-arg neg test above does not reach. NARF returns EPIPE here but does
/// NOT raise SIGPIPE (a known parity gap vs Linux's `send_sig(SIGPIPE)` when
/// MSG_NOSIGNAL is unset), so the syscall return is observable without the
/// process being killed.
fn smoke_abi_socket_sock_send_zc_pipe() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;

        let backing = *b"zerocopy";
        let buf_id = call(
            Syscall::SockRegisterBuf.raw(),
            a1(backing.as_ptr() as u64, 8),
        )
        .ok_or("register status")?;
        if buf_id < 0 {
            return Err("buffer registration failed");
        }
        // Close the peer: this closes our TX ring (see socket.rs "peer close
        // closes the peer's rings"), so the send discovers a broken pipe.
        if call(Syscall::Close.raw(), a0(fd1)) != Some(0) {
            return Err("close(peer) failed");
        }
        let r =
            call(Syscall::SockSendZc.raw(), a3(fd0, buf_id as u64, 0, 8)).ok_or("status not Ok")?;
        if r != -32 {
            return Err("sock_send_zc() to a closed peer must return -EPIPE (-32)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sock_send_zc_pipe);

/// send() on a stream socket whose PEER has closed is -EPIPE, matching
/// unix_stream_sendmsg (net/unix/af_unix.c: a SOCK_DEAD peer → `err = -EPIPE`).
/// Covers the SocketFile::drop fix: closing an endpoint must close BOTH its
/// rings — its rx (the peer's tx) too — so a peer send fails with EPIPE instead
/// of silently buffering into a ring no one will read. Exercises the regular
/// send path (not just the zero-copy wrapper). NARF does not raise SIGPIPE here,
/// so the syscall return is observed directly.
fn smoke_abi_socket_send_after_peer_close_epipe() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;
        // Close the peer: its drop closes our TX ring (its rx), so the reader is
        // gone and the next send must EPIPE.
        if call(Syscall::Close.raw(), a0(fd1)) != Some(0) {
            return Err("close(peer) failed");
        }
        // flags=0 (no MSG_NOSIGNAL): -EPIPE AND a raised SIGPIPE, matching
        // sk_stream_error / unix_stream_sendmsg. In-kernel tests never return to
        // user, so the pending SIGPIPE is observed via its pending bit rather
        // than terminating the harness. Clear any stale bit first, clear after.
        let task = crate::handlers::current_task_id();
        crate::handlers::clear_signal_pending(task, 13);
        let msg = *b"hello";
        let r = call(
            Syscall::SocketSend.raw(),
            a3(fd0, msg.as_ptr() as u64, msg.len() as u64, 0),
        )
        .ok_or("status not Ok")?;
        if r != -32 {
            crate::handlers::clear_signal_pending(task, 13);
            return Err("send() to a closed peer must return -EPIPE (-32)");
        }
        let sigpipe_raised =
            crate::handlers::signal_pending_bits(task) & crate::handlers::sig_bit(13) != 0;
        crate::handlers::clear_signal_pending(task, 13);
        if !sigpipe_raised {
            return Err("send() to a closed peer (flags=0) must raise SIGPIPE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_send_after_peer_close_epipe
);

/// send(MSG_NOSIGNAL) to a closed-peer stream socket still returns -EPIPE but
/// must NOT raise SIGPIPE — the negative half of the SIGPIPE parity
/// (net/core/stream.c:194 gates send_sig on `!(flags & MSG_NOSIGNAL)`).
fn smoke_abi_socket_send_peer_close_nosignal_no_sigpipe() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let pair = Syscall::SocketPair.raw();
        if call(pair, a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64)).ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;
        if call(Syscall::Close.raw(), a0(fd1)) != Some(0) {
            return Err("close(peer) failed");
        }
        let task = crate::handlers::current_task_id();
        crate::handlers::clear_signal_pending(task, 13);
        const MSG_NOSIGNAL: u64 = 0x4000;
        let msg = *b"hello";
        let r = call(
            Syscall::SocketSend.raw(),
            a3(fd0, msg.as_ptr() as u64, msg.len() as u64, MSG_NOSIGNAL),
        )
        .ok_or("status not Ok")?;
        if r != -32 {
            crate::handlers::clear_signal_pending(task, 13);
            return Err("send(MSG_NOSIGNAL) to a closed peer must still return -EPIPE");
        }
        let sigpipe_raised =
            crate::handlers::signal_pending_bits(task) & crate::handlers::sig_bit(13) != 0;
        crate::handlers::clear_signal_pending(task, 13);
        if sigpipe_raised {
            return Err("send(MSG_NOSIGNAL) must NOT raise SIGPIPE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_send_peer_close_nosignal_no_sigpipe
);

// ─────────────────── AF_UNIX abstract namespace ───────────────────

/// Build a `sockaddr_un` for the ABSTRACT namespace: family + a leading
/// NUL + the abstract name. `addrlen` counts the leading NUL, matching
/// how systemd forms `$NOTIFY_SOCKET`.
fn abstract_sockaddr(name: &[u8]) -> ([u8; 128], u64) {
    let mut buf = [0u8; 128];
    buf[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
    // buf[2] is the leading NUL (already zero); name follows.
    let n = core::cmp::min(name.len(), 100);
    buf[3..3 + n].copy_from_slice(&name[..n]);
    // addrlen = 2 (family) + 1 (leading NUL) + name length.
    let len = (2 + 1 + n) as u64;
    (buf, len)
}

/// Open an AF_UNIX socket of the given `kind`, returning its fd.
fn open_unix(kind: u64) -> Result<u64, &'static str> {
    match call(Syscall::SocketOpen.raw(), a2(AF_UNIX, kind, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_UNIX) did not return a valid fd"),
    }
}

/// Abstract datagram roundtrip: bind a receiver to an abstract name, then
/// `sendto` a payload from a second socket and read it back.
fn smoke_abi_socket_abstract_dgram_roundtrip() -> TestResult {
    with_setup(|| {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = abstract_sockaddr(b"narf-abstract-dgram");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() to an abstract datagram name did not return 0");
        }

        let tx = open_unix(SOCK_DGRAM)?;
        let payload = b"READY=1\n";
        // sendto(fd, buf, len, flags, dest_addr, dest_len) — dest in arg4/arg5.
        let send_args = SyscallArgs {
            arg0: tx,
            arg1: payload.as_ptr() as u64,
            arg2: payload.len() as u64,
            arg3: 0,
            arg4: addr.as_ptr() as u64,
            arg5: alen,
        };
        let sent = call(Syscall::SocketSend.raw(), send_args).ok_or("send status")?;
        if sent != payload.len() as i64 {
            return Err("sendto() to an abstract name did not return the byte count");
        }

        let mut rbuf = [0u8; 32];
        let got = call(
            Syscall::SocketRecv.raw(),
            a3(rx, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
        )
        .ok_or("recv status")?;
        if got != payload.len() as i64 {
            return Err("recvfrom() on the abstract socket returned the wrong count");
        }
        if &rbuf[..payload.len()] != payload {
            return Err("recvfrom() delivered the wrong bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_dgram_roundtrip
);

/// #4095 items 2+3: `unix_may_send` — a datagram socket connected to
/// a peer refuses third-party sendto/connect with -EPERM — and
/// datagram shutdown: SHUT_RD purges + EOF recv, SHUT_WR send -EPIPE.
fn smoke_abi_socket_unix_dgram_may_send_and_shutdown() -> TestResult {
    const EPERM_ERR: i64 = -1;
    const EPIPE_ERR: i64 = -32;
    with_setup(|| {
        let a = open_unix(SOCK_DGRAM)?;
        let b = open_unix(SOCK_DGRAM)?;
        let (addr_a, alen_a) = abstract_sockaddr(b"narf-dgram-may-a");
        let (addr_b, alen_b) = abstract_sockaddr(b"narf-dgram-may-b");
        for (fd, addr, alen) in [(a, &addr_a, alen_a), (b, &addr_b, alen_b)] {
            if call(
                Syscall::SocketBind.raw(),
                a2(fd, addr.as_ptr() as u64, alen),
            )
            .ok_or("bind status")?
                != 0
            {
                return Err("bind abstract dgram failed");
            }
        }
        // Mutually connect A<->B.
        for (fd, addr, alen) in [(a, &addr_b, alen_b), (b, &addr_a, alen_a)] {
            if call(
                Syscall::SocketConnect.raw(),
                a2(fd, addr.as_ptr() as u64, alen),
            )
            .ok_or("connect status")?
                != 0
            {
                return Err("mutual dgram connect failed");
            }
        }
        // Third party C: sendto and connect to A are both -EPERM.
        let c = open_unix(SOCK_DGRAM)?;
        let payload = b"hi";
        let send_args = SyscallArgs {
            arg0: c,
            arg1: payload.as_ptr() as u64,
            arg2: payload.len() as u64,
            arg3: 0,
            arg4: addr_a.as_ptr() as u64,
            arg5: alen_a,
        };
        if call(Syscall::SocketSend.raw(), send_args).ok_or("send status")? != EPERM_ERR {
            return Err("third-party sendto to connected dgram socket was not EPERM");
        }
        if call(
            Syscall::SocketConnect.raw(),
            a2(c, addr_a.as_ptr() as u64, alen_a),
        )
        .ok_or("connect status")?
            != EPERM_ERR
        {
            return Err("third-party connect to connected dgram socket was not EPERM");
        }
        // The connected peer still sends; A receives it.
        if call(
            Syscall::SocketSend.raw(),
            a3(b, payload.as_ptr() as u64, 2, 0),
        )
        .ok_or("peer send status")?
            != 2
        {
            return Err("connected peer send failed");
        }
        let mut rbuf = [0u8; 8];
        if call(
            Syscall::SocketRecv.raw(),
            a3(a, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
        )
        .ok_or("recv status")?
            != 2
        {
            return Err("peer datagram not received");
        }
        // shutdown(SHUT_RD) on A: recv reports EOF (0), not EAGAIN.
        if call(Syscall::SocketShutdown.raw(), a1(a, 0)).ok_or("shutdown status")? != 0 {
            return Err("dgram shutdown(SHUT_RD) failed");
        }
        if call(
            Syscall::SocketRecv.raw(),
            a3(a, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
        )
        .ok_or("recv status")?
            != 0
        {
            return Err("recv after dgram SHUT_RD was not EOF");
        }
        // shutdown(SHUT_WR) on B: send is -EPIPE.
        if call(Syscall::SocketShutdown.raw(), a1(b, 1)).ok_or("shutdown status")? != 0 {
            return Err("dgram shutdown(SHUT_WR) failed");
        }
        if call(
            Syscall::SocketSend.raw(),
            a3(b, payload.as_ptr() as u64, 2, 0),
        )
        .ok_or("send status")?
            != EPIPE_ERR
        {
            return Err("send after dgram SHUT_WR was not EPIPE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_dgram_may_send_and_shutdown
);

/// #4094: listen backlog bounds the AF_UNIX accept queue
/// (`unix_recvq_full`: qlen > backlog). backlog 0 admits one
/// pending connect; the next is -EAGAIN (kernel-test context
/// cannot park, so the blocking park surfaces as EAGAIN here),
/// the client stays connectable, and a repeat listen() growing
/// the backlog admits it.
fn smoke_abi_socket_unix_listen_backlog_bounds_queue() -> TestResult {
    const EAGAIN_ERR: i64 = -11;
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = abstract_sockaddr(b"narf-backlog-4094");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind abstract stream failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 0)).ok_or("listen status")? != 0 {
            return Err("listen(0) failed");
        }
        let c1 = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(c1, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != 0
        {
            return Err("first connect within backlog failed");
        }
        let c2 = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(c2, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != EAGAIN_ERR
        {
            return Err("connect past backlog was not EAGAIN");
        }
        // Repeat listen() grows the backlog; the same client retries.
        if call(Syscall::SocketListen.raw(), a1(srv, 8)).ok_or("listen status")? != 0 {
            return Err("repeat listen failed");
        }
        if call(
            Syscall::SocketConnect.raw(),
            a2(c2, addr.as_ptr() as u64, alen),
        )
        .ok_or("connect status")?
            != 0
        {
            return Err("connect after backlog growth failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_listen_backlog_bounds_queue
);

/// A bound AF_UNIX datagram socket (the shape of systemd's
/// `$NOTIFY_SOCKET`) must retain an EPOLLET edge across a drain/refill even
/// when no epoll scan observes its inbox empty. Connected socketpairs use
/// RingBuf tokens; named datagram endpoints keep their own inbox and need the
/// same guarantee.
fn smoke_abi_socket_abstract_dgram_epollet_drain_refill() -> TestResult {
    with_setup(|| {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = abstract_sockaddr(b"narf-abstract-dgram-et");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() to abstract EPOLLET datagram name failed");
        }

        let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
        if epfd < 0 {
            return Err("epoll_create failed");
        }
        let mut interest = [0u8; 12];
        interest[..4].copy_from_slice(&(1u32 | (1u32 << 31)).to_ne_bytes());
        interest[4..].copy_from_slice(&0x4E4F_5449_4659u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd as u64, 1, rx, interest.as_ptr() as u64),
        )
        .ok_or("epoll_ctl status")?
            != 0
        {
            return Err("epoll_ctl ADD EPOLLET failed");
        }

        let tx = open_unix(SOCK_DGRAM)?;
        let mut out = [0u8; 12];
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            let sent = call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: tx,
                    arg1: payload.as_ptr() as u64,
                    arg2: payload.len() as u64,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                    ..SyscallArgs::default()
                },
            )
            .ok_or("sendto status")?;
            if sent != payload.len() as i64 {
                return Err("sendto() to abstract EPOLLET datagram name failed");
            }

            let ready = call(
                Syscall::EpollWait.raw(),
                a3(epfd as u64, out.as_mut_ptr() as u64, 1, 0),
            )
            .ok_or("epoll_wait status")?;
            if ready != 1 {
                return Err("EPOLLET lost abstract datagram drain/refill edge");
            }

            let mut buf = [0u8; 8];
            let received = call(
                Syscall::SocketRecv.raw(),
                a3(rx, buf.as_mut_ptr() as u64, buf.len() as u64, 0),
            )
            .ok_or("recv status")?;
            if received != payload.len() as i64 || &buf[..payload.len()] != payload {
                return Err("recv() did not drain the abstract datagram");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_dgram_epollet_drain_refill
);

/// The exact sd_notify(READY=1) → PID 1 shape end-to-end: a PATH-bound AF_UNIX
/// SOCK_DGRAM notify socket ($NOTIFY_SOCKET = /run/systemd/notify) with
/// SO_PASSCRED, waited on via epoll. A service sends a PLAIN datagram (a normal
/// notify has send_ucred=false, so it attaches NO SCM_CREDENTIALS — the KERNEL
/// must stamp the sender's credentials on the SO_PASSCRED receiver). PID 1's
/// epoll_wait must wake, and recvmsg must deliver the payload plus an
/// SCM_CREDENTIALS cmsg naming the sender; otherwise the Type=notify unit never
/// sees READY and times out. Abstract-name delivery is covered above; this pins
/// the PATH-bound (UNIX_DGRAM_BOUND) path systemd actually uses.
fn smoke_abi_socket_notify_path_dgram_epoll_scm() -> TestResult {
    with_setup(|| {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"/notify-e2e.sock");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() of the PATH notify datagram socket failed");
        }
        // PID 1 sets SO_PASSCRED so the kernel attaches sender creds on recvmsg.
        let on = 1u32.to_ne_bytes();
        call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: rx,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: on.as_ptr() as u64,
                arg4: on.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("setsockopt status")?;

        let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
        if epfd < 0 {
            return Err("epoll_create failed");
        }
        let mut interest = [0u8; 12];
        interest[..4].copy_from_slice(&1u32.to_ne_bytes()); // EPOLLIN
        interest[4..].copy_from_slice(&0xABCDu64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd as u64, 1, rx, interest.as_ptr() as u64),
        )
        .ok_or("epoll_ctl status")?
            != 0
        {
            return Err("epoll_ctl ADD of notify fd failed");
        }

        // Service sends a plain READY=1 datagram (no control message).
        let tx = open_unix(SOCK_DGRAM)?;
        let payload = b"READY=1\n";
        let sent = call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: tx,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: addr.as_ptr() as u64,
                arg5: alen,
                ..SyscallArgs::default()
            },
        )
        .ok_or("sendto status")?;
        if sent != payload.len() as i64 {
            return Err("sendto() of READY=1 to the notify path failed");
        }

        // PID 1's epoll_wait must report the notify fd readable.
        let mut out = [0u8; 12];
        let ready = call(
            Syscall::EpollWait.raw(),
            a3(epfd as u64, out.as_mut_ptr() as u64, 1, 0),
        )
        .ok_or("epoll_wait status")?;
        if ready != 1 {
            return Err("epoll_wait did not wake on the PATH notify datagram (READY lost)");
        }

        // recvmsg delivers the payload + an SCM_CREDENTIALS cmsg for the sender.
        let mut dst = [0u8; 32];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 64];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        let n = call(Syscall::SocketRecvMsg.raw(), a2(rx, msg.as_ptr() as u64, 0))
            .ok_or("recvmsg status")?;
        if n != payload.len() as i64 || &dst[..payload.len()] != payload {
            return Err("recvmsg did not deliver the READY=1 payload");
        }
        let ctrllen = u64::from_ne_bytes([
            msg[40], msg[41], msg[42], msg[43], msg[44], msg[45], msg[46], msg[47],
        ]) as usize;
        if ctrllen < 16 + 12 {
            return Err("recvmsg did not attach SCM_CREDENTIALS for a plain notify datagram");
        }
        let ctype = i32::from_le_bytes([ctrl[12], ctrl[13], ctrl[14], ctrl[15]]);
        if ctype != SCM_CREDENTIALS {
            return Err("notify cmsg was not SCM_CREDENTIALS");
        }
        let cred_pid = u32::from_le_bytes([ctrl[16], ctrl[17], ctrl[18], ctrl[19]]);
        let my_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        if cred_pid != my_pid {
            return Err("notify SCM_CREDENTIALS pid did not name the sender");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_path_dgram_epoll_scm
);

/// `sd_notify()` sends its plain `READY=1` datagram with `sendmsg()`, rather
/// than `sendto()`.  PID 1 enables `SO_PASSCRED` on `/run/systemd/notify`, so
/// the path-bound datagram must wake its epoll waiter and arrive with the
/// sender's credentials even when the sender supplied no control messages.
fn smoke_abi_socket_notify_path_sendmsg_epoll_scm() -> TestResult {
    with_setup(|| {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"/notify-sendmsg-e2e.sock");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind() of the sendmsg notify datagram socket failed");
        }

        let on = 1u32.to_ne_bytes();
        if call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: rx,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: on.as_ptr() as u64,
                arg4: on.len() as u64,
                arg5: 0,
            },
        ) != Some(0)
        {
            return Err("setsockopt(SO_PASSCRED) for sendmsg notify failed");
        }

        let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
        if epfd < 0 {
            return Err("epoll_create for sendmsg notify failed");
        }
        let mut interest = [0u8; 12];
        interest[..4].copy_from_slice(&1u32.to_ne_bytes()); // EPOLLIN
        interest[4..].copy_from_slice(&0xD0D0u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd as u64, 1, rx, interest.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl ADD for sendmsg notify failed");
        }

        let tx = open_unix(SOCK_DGRAM)?;
        let payload = b"READY=1\n";
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let mut msg = [0u8; 56];
        msg[..8].copy_from_slice(&(addr.as_ptr() as u64).to_ne_bytes());
        msg[8..16].copy_from_slice(&alen.to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
            != Some(payload.len() as i64)
        {
            return Err("sendmsg() of READY=1 to the notify path failed");
        }

        let mut events = [0u8; 12];
        if call(
            Syscall::EpollWait.raw(),
            a3(epfd as u64, events.as_mut_ptr() as u64, 1, 0),
        ) != Some(1)
        {
            return Err("epoll_wait did not wake for sendmsg READY=1");
        }

        let mut dst = [0u8; 32];
        let mut riov = [0u8; 16];
        riov[..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 64];
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(rx, rmsg.as_ptr() as u64, 0),
        ) != Some(payload.len() as i64)
            || &dst[..payload.len()] != payload
        {
            return Err("recvmsg did not receive sendmsg READY=1");
        }
        let cred_type = i32::from_le_bytes(ctrl[12..16].try_into().unwrap());
        let cred_pid = u32::from_le_bytes(ctrl[16..20].try_into().unwrap());
        let sender_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        if cred_type != SCM_CREDENTIALS || cred_pid != sender_pid {
            return Err("sendmsg READY=1 did not carry the sender SCM_CREDENTIALS");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_path_sendmsg_epoll_scm
);

/// `systemd` identifies a Type=notify sender from SCM_CREDENTIALS in PID 1's
/// PID namespace. Exercise the real sendmsg/recvmsg transport with distinct
/// outer task IDs and assert that a child service arrives as PID 2, rather
/// than leaking its host-visible PID to the manager.
#[cfg(feature = "container")]
fn smoke_abi_socket_notify_sendmsg_pid_namespace_credentials() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xC100;
        const MANAGER_PID: u64 = 4100;
        const SERVICE_TASK: u64 = 0xC101;
        const SERVICE_PID: u64 = 4101;

        crate::pid_ns::__test_reset();
        let result = (|| {
            set_task(MANAGER_TASK);
            crate::handlers::register_pid_task_mapping(MANAGER_PID, MANAGER_TASK);
            crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);

            let rx = open_unix(SOCK_DGRAM)?;
            let (addr, alen) = unix_sockaddr(b"/notify-pidns-e2e.sock");
            if call(
                Syscall::SocketBind.raw(),
                a2(rx, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("manager could not bind its notify socket");
            }
            let on = 1u32.to_ne_bytes();
            if call(
                Syscall::SocketSetSockOpt.raw(),
                SyscallArgs {
                    arg0: rx,
                    arg1: SOL_SOCKET,
                    arg2: SO_PASSCRED,
                    arg3: on.as_ptr() as u64,
                    arg4: on.len() as u64,
                    arg5: 0,
                },
            ) != Some(0)
            {
                return Err("manager could not enable SO_PASSCRED");
            }

            crate::handlers::register_pid_task_mapping(SERVICE_PID, SERVICE_TASK);
            if crate::pid_ns::inherit_into_child(MANAGER_TASK, SERVICE_TASK, SERVICE_PID) != Some(2)
            {
                return Err("service was not assigned PID 2 in the manager namespace");
            }
            set_task(SERVICE_TASK);
            let tx = open_unix(SOCK_DGRAM)?;
            let payload = b"READY=1\n";
            let mut iov = [0u8; 16];
            iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
            iov[8..].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[..8].copy_from_slice(&(addr.as_ptr() as u64).to_ne_bytes());
            msg[8..16].copy_from_slice(&alen.to_ne_bytes());
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
                != Some(payload.len() as i64)
            {
                return Err("service sendmsg(READY=1) failed");
            }

            set_task(MANAGER_TASK);
            let mut dst = [0u8; 32];
            let mut iov = [0u8; 16];
            iov[..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
            iov[8..].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
            let mut ctrl = [0u8; 64];
            let mut msg = [0u8; 56];
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
            if call(Syscall::SocketRecvMsg.raw(), a2(rx, msg.as_ptr() as u64, 0))
                != Some(payload.len() as i64)
                || &dst[..payload.len()] != payload
            {
                return Err("manager did not receive the service READY=1 datagram");
            }
            let cred_type = i32::from_le_bytes(ctrl[12..16].try_into().unwrap());
            let cred_pid = u32::from_le_bytes(ctrl[16..20].try_into().unwrap());
            if cred_type != SCM_CREDENTIALS || cred_pid != 2 {
                return Err("SCM_CREDENTIALS did not report the service as PID 2");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        crate::pid_ns::__test_reset();
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_sendmsg_pid_namespace_credentials
);

/// `PrivateMounts=yes` gives a service a cloned mount tree, rather than an
/// unrelated filesystem. A pathname `$NOTIFY_SOCKET` bound by PID 1 must
/// therefore remain reachable after the service unshares only its mount
/// namespace. This is the systemd Type=notify topology: path lookup is in the
/// service's namespace, while the socket inode is shared with the manager.
fn smoke_abi_socket_notify_sendmsg_across_cloned_mount_namespace() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xC180;
        const SERVICE_TASK: u64 = 0xC181;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MOUNT: &str = "/abi-notify-shared-mount-ns";
        const SOCKET: &[u8] = b"/abi-notify-shared-mount-ns/notify";

        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let mount = registry()
            .mount_arc(
                &auth,
                MOUNT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-shared", &[])),
            )
            .map_err(|_| "shared notify mount setup failed")?;
        let result = (|| {
            set_task(MANAGER_TASK);
            let rx = open_unix(SOCK_DGRAM)?;
            let (addr, alen) = unix_sockaddr(SOCKET);
            if call(
                Syscall::SocketBind.raw(),
                a2(rx, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("manager could not bind the shared notify socket");
            }
            let on = 1u32.to_ne_bytes();
            if call(
                Syscall::SocketSetSockOpt.raw(),
                SyscallArgs {
                    arg0: rx,
                    arg1: SOL_SOCKET,
                    arg2: SO_PASSCRED,
                    arg3: on.as_ptr() as u64,
                    arg4: on.len() as u64,
                    arg5: 0,
                },
            ) != Some(0)
            {
                return Err("manager could not enable SO_PASSCRED");
            }
            let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create failed")?;
            let mut interest = [0u8; 12];
            interest[..4].copy_from_slice(&1u32.to_ne_bytes());
            if call(
                Syscall::EpollCtl.raw(),
                a3(epfd as u64, 1, rx, interest.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("manager could not add notify socket to epoll");
            }

            set_task(SERVICE_TASK);
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("service could not clone its mount namespace");
            }
            let tx = open_unix(SOCK_DGRAM)?;
            let payload = b"READY=1\nSTATUS=Processing requests...";
            let mut iov = [0u8; 16];
            iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
            iov[8..].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[..8].copy_from_slice(&(addr.as_ptr() as u64).to_ne_bytes());
            msg[8..16].copy_from_slice(&alen.to_ne_bytes());
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
                != Some(payload.len() as i64)
            {
                return Err("service sendmsg(READY=1) did not reach the shared notify socket");
            }

            set_task(MANAGER_TASK);
            let mut events = [0u8; 12];
            if call(
                Syscall::EpollWait.raw(),
                a3(epfd as u64, events.as_mut_ptr() as u64, 1, 0),
            ) != Some(1)
            {
                return Err("manager epoll did not observe service READY=1");
            }
            let mut received = [0u8; 64];
            if call(
                Syscall::SocketRecv.raw(),
                a3(rx, received.as_mut_ptr() as u64, received.len() as u64, 0),
            ) != Some(payload.len() as i64)
                || &received[..payload.len()] != payload
            {
                return Err("manager did not receive service READY=1");
            }
            Ok(())
        })();
        set_task(SERVICE_TASK);
        crate::handlers::clear_current_mount_namespace_for_test();
        set_task(MANAGER_TASK);
        let _ = registry().unmount(&mount, MOUNT);
        set_task(FAKE_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_sendmsg_across_cloned_mount_namespace
);

/// A systemd service sandbox recursively bind-mounts its root before entering
/// it. Its `/run` is a distinct mount, and PID 1's `$NOTIFY_SOCKET` lives
/// there. The recursive bind must consequently clone the `/run` attachment
/// beneath the sandbox root, preserving the pathname socket's VFS identity.
/// Otherwise `sd_notify("READY=1")` sees ENOENT after the root switch and the
/// service times out even though it is otherwise healthy.
fn smoke_abi_socket_notify_survives_recursive_bind_root_swap() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xC190;
        const SERVICE_TASK: u64 = 0xC191;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_BIND: u64 = 1 << 12;
        const MS_REC: u64 = 1 << 14;
        const SOURCE_ROOT: &str = "/abi-notify-rbind-root";
        const SOURCE_RUN: &str = "/abi-notify-rbind-root/run";
        const SOURCE_SOCKET: &[u8] = b"/abi-notify-rbind-root/run/systemd/notify\0";
        const SANDBOX_SOCKET: &[u8] = b"/run/systemd/notify\0";

        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let source_root = registry()
            .mount_arc(
                &auth,
                SOURCE_ROOT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-rbind-root", &[])),
            )
            .map_err(|_| "recursive-bind root setup failed")?;
        let source_run = registry()
            .mount_arc(
                &auth,
                SOURCE_RUN,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-rbind-run", &[])),
            )
            .map_err(|_| "recursive-bind /run setup failed")?;
        let result = (|| {
            set_task(MANAGER_TASK);
            let systemd_dir = b"/abi-notify-rbind-root/run/systemd\0";
            if call(
                Syscall::Mkdir.raw(),
                a2(systemd_dir.as_ptr() as u64, 0o755, 0),
            ) != Some(0)
            {
                return Err("could not create the notify socket directory");
            }
            let sandbox_dir = b"/abi-notify-rbind-root/run/systemd/mount-rootfs\0";
            if call(
                Syscall::Mkdir.raw(),
                a2(sandbox_dir.as_ptr() as u64, 0o755, 0),
            ) != Some(0)
            {
                return Err("could not create the sandbox root directory");
            }
            let rx = open_unix(SOCK_DGRAM)?;
            let (source_addr, source_len) = unix_sockaddr(SOURCE_SOCKET);
            if call(
                Syscall::SocketBind.raw(),
                a2(rx, source_addr.as_ptr() as u64, source_len),
            ) != Some(0)
            {
                return Err("manager could not bind the source notify socket");
            }

            set_task(SERVICE_TASK);
            if !crate::handlers::install_root_dir(SERVICE_TASK, SOURCE_ROOT) {
                return Err("service could not enter its source root");
            }
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("service could not clone its mount namespace");
            }
            // systemd runs this after its root has become `/mnt`: both paths
            // below are visible paths, translated by apply_chroot() to the
            // source root and its mount-rootfs child respectively.
            let source = b"/\0";
            let target = b"/run/systemd/mount-rootfs\0";
            if call(
                Syscall::Mount.raw(),
                SyscallArgs {
                    arg0: source.as_ptr() as u64,
                    arg1: target.as_ptr() as u64,
                    arg3: MS_BIND | MS_REC,
                    ..Default::default()
                },
            ) != Some(0)
            {
                return Err("service could not recursively bind its root");
            }
            // Match systemd's effective mount_switch_root_pivot() sequence:
            // it fchdirs to the new root (a chdir reaches the same cwd state
            // here), pivots with (".", "."), then lazily detaches the
            // stacked old root. The detach must leave the recursive `/run`
            // clone in place.
            if call(Syscall::Chdir.raw(), a0(target.as_ptr() as u64)) != Some(0) {
                return Err("service could not enter the recursively-bound root");
            }
            let dot = b".\0";
            if call(
                Syscall::PivotRoot.raw(),
                a1(dot.as_ptr() as u64, dot.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("service could not pivot into its recursively-bound root");
            }
            if call(Syscall::Umount2.raw(), a1(dot.as_ptr() as u64, 2)) != Some(0) {
                return Err("service could not detach the stacked old root");
            }

            let tx = open_unix(SOCK_DGRAM)?;
            let (sandbox_addr, sandbox_len) = unix_sockaddr(SANDBOX_SOCKET);
            let payload = b"READY=1\nSTATUS=recursive bind root swap";
            let mut iov = [0u8; 16];
            iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
            iov[8..].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[..8].copy_from_slice(&(sandbox_addr.as_ptr() as u64).to_ne_bytes());
            msg[8..16].copy_from_slice(&sandbox_len.to_ne_bytes());
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
                != Some(payload.len() as i64)
            {
                return Err("READY=1 vanished through the recursively-bound /run mount");
            }

            set_task(MANAGER_TASK);
            let mut received = [0u8; 64];
            if call(
                Syscall::SocketRecv.raw(),
                a3(rx, received.as_mut_ptr() as u64, received.len() as u64, 0),
            ) != Some(payload.len() as i64)
                || &received[..payload.len()] != payload
            {
                return Err("manager did not receive READY=1 through the sandbox root");
            }
            Ok(())
        })();

        set_task(SERVICE_TASK);
        crate::handlers::clear_current_mount_namespace_for_test();
        crate::handlers::__test_root_dir_reset();
        set_task(MANAGER_TASK);
        let _ = registry().unmount(&source_run, SOURCE_RUN);
        let _ = registry().unmount(&source_root, SOURCE_ROOT);
        set_task(FAKE_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_survives_recursive_bind_root_swap
);

/// `connect(2)` on an AF_UNIX pathname walks the path like any other lookup
/// (`unix_find_bsd` -> `kern_path(..., LOOKUP_FOLLOW, ...)`), so a symlinked
/// DIRECTORY on the way is followed even when its target is on another
/// mount. This is `/var/run/dbus/system_bus_socket` on every systemd
/// distribution: `/var/run -> ../run`, `/run` a tmpfs. zbus defaults to that
/// spelling, and on NARF the connect returned -ENOENT (kameleon's helper:
/// "Connection(Os { code: 2 ... /var/run/dbus/system_bus_socket"), while
/// clients naming `/run/dbus/system_bus_socket` worked.
fn smoke_abi_socket_connect_through_symlinked_parent_dir() -> TestResult {
    with_setup(|| {
        const VAR_MOUNT: &str = "/abi-unix-symvar";
        const RUN_MOUNT: &str = "/abi-unix-symrun";
        const LISTEN_PATH: &[u8] = b"/abi-unix-symrun/bus\0";
        const VIA_LINK_PATH: &[u8] = b"/abi-unix-symvar/run/bus\0";
        const AT_FDCWD: u64 = (-100i64) as u64;

        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let var = registry()
            .mount_arc(
                &auth,
                VAR_MOUNT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("unix-symvar", &[])),
            )
            .map_err(|_| "var mount setup failed")?;
        let run = registry()
            .mount_arc(
                &auth,
                RUN_MOUNT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("unix-symrun", &[])),
            )
            .map_err(|_| "run mount setup failed")?;

        let result = (|| {
            // /abi-unix-symvar/run -> ../abi-unix-symrun, as /var/run -> ../run.
            let target = b"../abi-unix-symrun\0";
            let link = b"/abi-unix-symvar/run\0";
            if call(
                Syscall::Symlinkat.raw(),
                a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("symlinkat setup failed");
            }
            let srv = open_unix_stream()?;
            let (addr, alen) = unix_sockaddr(LISTEN_PATH);
            if call(
                Syscall::SocketBind.raw(),
                a2(srv, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("bind of the listener failed");
            }
            if call(Syscall::SocketListen.raw(), a1(srv, 16)) != Some(0) {
                return Err("listen failed");
            }
            let cli = open_unix_stream()?;
            let (via, vlen) = unix_sockaddr(VIA_LINK_PATH);
            let r = call(
                Syscall::SocketConnect.raw(),
                a2(cli, via.as_ptr() as u64, vlen),
            );
            let _ = call(Syscall::Close.raw(), a0(cli));
            let _ = call(Syscall::Close.raw(), a0(srv));
            match r {
                Some(0) => Ok(()),
                Some(v) if v == ENOENT => {
                    Err("connect through a symlinked parent directory returned ENOENT")
                }
                _ => Err("connect through a symlinked parent directory did not return 0"),
            }
        })();
        let _ = registry().unmount(&run, RUN_MOUNT);
        let _ = registry().unmount(&var, VAR_MOUNT);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connect_through_symlinked_parent_dir
);

/// systemd's `PrivateMounts=yes` setup may overmount the directory that holds
/// `$NOTIFY_SOCKET`, then bind the notify *file* back into the service view.
/// The target spelling is therefore under a different parent mount even though
/// it denotes the same socket inode. A Type=notify service must still deliver
/// `READY=1` to PID 1 through that stacked file bind.
fn smoke_abi_socket_notify_sendmsg_through_stacked_file_bind() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xC1A0;
        const SERVICE_TASK: u64 = 0xC1A1;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_BIND: u64 = 1 << 12;
        const SOURCE_MOUNT: &str = "/abi-notify-file-bind-source";
        const PRIVATE_MOUNT: &str = "/abi-notify-file-bind-private";
        const SOURCE_PATH: &str = "/abi-notify-file-bind-source/notify";
        const TARGET_PATH: &str = "/abi-notify-file-bind-private/notify";
        const SOURCE_SOCKET: &[u8] = b"/abi-notify-file-bind-source/notify\0";
        const TARGET_SOCKET: &[u8] = b"/abi-notify-file-bind-private/notify\0";

        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let source = registry()
            .mount_arc(
                &auth,
                SOURCE_MOUNT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-file-source", &[])),
            )
            .map_err(|_| "notify source mount setup failed")?;
        let private = registry()
            .mount_arc(
                &auth,
                PRIVATE_MOUNT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-file-private", &[])),
            )
            .map_err(|_| "notify private mount setup failed")?;

        let result = (|| {
            set_task(MANAGER_TASK);
            let rx = open_unix(SOCK_DGRAM)?;
            let (source_addr, source_len) = unix_sockaddr(SOURCE_SOCKET);
            if call(
                Syscall::SocketBind.raw(),
                a2(rx, source_addr.as_ptr() as u64, source_len),
            ) != Some(0)
            {
                return Err("manager could not bind the source notify socket");
            }
            let source_key = crate::handlers::unix_socket_path_key(
                core::str::from_utf8(&SOURCE_SOCKET[..SOURCE_SOCKET.len() - 1])
                    .map_err(|_| "source notify path was not UTF-8")?,
                false,
            )
            .ok_or("manager notify socket has no VFS identity")?;
            let source_inode =
                crate::handlers::current_resolve_absolute(SOURCE_PATH, |fs, root, rel| {
                    narf_filesystem::resolve_dentry(root, rel)
                        .ok()
                        .map(|file| (fs.backing_identity(), file.ino()))
                })
                .flatten()
                .ok_or("manager bind did not materialise its socket inode")?;
            let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create failed")?;
            let mut interest = [0u8; 12];
            interest[..4].copy_from_slice(&1u32.to_ne_bytes());
            if call(
                Syscall::EpollCtl.raw(),
                a3(epfd as u64, 1, rx, interest.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("manager could not watch source notify socket");
            }

            set_task(SERVICE_TASK);
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("service could not clone its mount namespace");
            }
            let ns = crate::handlers::current_mount_namespace()
                .ok_or("service mount namespace missing after unshare")?;
            ns.mount_arc(
                &auth,
                PRIVATE_MOUNT,
                // Seed the bind TARGET into the OVERMOUNT — this is the
                // filesystem the service's namespace actually sees at
                // PRIVATE_MOUNT, so a file seeded into the outer mount is
                // shadowed by it. A file bind mount requires its target to
                // exist: `do_mount` resolves it before `path_mount`, and
                // `graft_tree` then compares dir-ness of the two ends. This
                // case previously relied on NARF attaching a mount at a path
                // with no node.
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds(
                    "notify-private-overmount",
                    &[("notify", b"")],
                )),
            )
            .map_err(|_| "service could not overmount notify parent")?;

            if call(
                Syscall::Mount.raw(),
                SyscallArgs {
                    arg0: SOURCE_SOCKET.as_ptr() as u64,
                    arg1: TARGET_SOCKET.as_ptr() as u64,
                    arg3: MS_BIND,
                    ..Default::default()
                },
            ) != Some(0)
            {
                return Err("service could not bind the notify file into its private mount");
            }
            let target_key = crate::handlers::unix_socket_path_key(
                core::str::from_utf8(&TARGET_SOCKET[..TARGET_SOCKET.len() - 1])
                    .map_err(|_| "target notify path was not UTF-8")?,
                false,
            )
            .ok_or("private notify file bind has no VFS identity")?;
            let target_inode =
                crate::handlers::current_resolve_absolute(TARGET_PATH, |fs, _root, rel| {
                    if !rel.is_empty() {
                        return None;
                    }
                    fs.root_file()
                        .map(|file| (fs.backing_identity(), file.ino()))
                })
                .flatten()
                .ok_or("private notify bind did not install a file-rooted mount")?;
            if target_inode.0 != source_inode.0 {
                return Err("file bind changed the notify socket backing filesystem");
            }
            if target_inode.1 != source_inode.1 {
                return Err("file bind changed the notify socket inode");
            }
            if target_key != source_key {
                return Err("file bind did not preserve the notify socket VFS identity");
            }

            let tx = open_unix(SOCK_DGRAM)?;
            let (target_addr, target_len) = unix_sockaddr(TARGET_SOCKET);
            let payload = b"READY=1\nSTATUS=stacked file bind";
            let mut iov = [0u8; 16];
            iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
            iov[8..].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[..8].copy_from_slice(&(target_addr.as_ptr() as u64).to_ne_bytes());
            msg[8..16].copy_from_slice(&target_len.to_ne_bytes());
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0))
                != Some(payload.len() as i64)
            {
                return Err("sendmsg through stacked notify file bind did not reach PID 1");
            }

            set_task(MANAGER_TASK);
            let mut events = [0u8; 12];
            if call(
                Syscall::EpollWait.raw(),
                a3(epfd as u64, events.as_mut_ptr() as u64, 1, 0),
            ) != Some(1)
            {
                return Err("PID 1 epoll did not observe stacked-bind READY=1");
            }
            let mut received = [0u8; 64];
            if call(
                Syscall::SocketRecv.raw(),
                a3(rx, received.as_mut_ptr() as u64, received.len() as u64, 0),
            ) != Some(payload.len() as i64)
                || &received[..payload.len()] != payload
            {
                return Err("PID 1 did not receive stacked-bind READY=1");
            }
            Ok(())
        })();

        set_task(SERVICE_TASK);
        crate::handlers::clear_current_mount_namespace_for_test();
        set_task(MANAGER_TASK);
        let _ = registry().unmount(&private, PRIVATE_MOUNT);
        let _ = registry().unmount(&source, SOURCE_MOUNT);
        set_task(FAKE_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_sendmsg_through_stacked_file_bind
);

/// Pathname AF_UNIX sockets name filesystem inodes, not globally interned
/// strings.  Two services whose private mount namespaces overmount the same
/// `/run` directory therefore may bind the same visible notify pathname: each
/// name resolves to a different socket inode.  This is how systemd's
/// `PrivateTmp=`/mount-sandboxed services avoid colliding with host sockets.
fn smoke_abi_socket_bind_pathname_isolated_by_mount_namespace() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xC200;
        const SERVICE_TASK: u64 = 0xC201;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MOUNT: &str = "/abi-notify-mount-ns";
        const SOCKET: &[u8] = b"/abi-notify-mount-ns/notify.sock";

        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let global = registry()
            .mount_arc(
                &auth,
                MOUNT,
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-global", &[])),
            )
            .map_err(|_| "global notify mount setup failed")?;
        let result = (|| {
            set_task(MANAGER_TASK);
            let manager_rx = open_unix(SOCK_DGRAM)?;
            let (addr, alen) = unix_sockaddr(SOCKET);
            if call(
                Syscall::SocketBind.raw(),
                a2(manager_rx, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("manager could not bind its pathname socket");
            }

            set_task(SERVICE_TASK);
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("service could not unshare its mount namespace");
            }
            let private = crate::handlers::current_mount_namespace()
                .ok_or("unshare did not install a private mount namespace")?;
            private
                .mount_arc(
                    &auth,
                    MOUNT,
                    narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("notify-private", &[])),
                )
                .map_err(|_| "private notify mount setup failed")?;

            let service_rx = open_unix(SOCK_DGRAM)?;
            if call(
                Syscall::SocketBind.raw(),
                a2(service_rx, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("private mount namespace collided with the manager socket");
            }
            Ok(())
        })();
        set_task(SERVICE_TASK);
        crate::handlers::clear_current_mount_namespace_for_test();
        set_task(MANAGER_TASK);
        let _ = registry().unmount(&global, MOUNT);
        set_task(FAKE_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_bind_pathname_isolated_by_mount_namespace
);

/// A bind mount is a second VFS path to the same directory inode.  AF_UNIX
/// must consequently route a pathname sent through the alias to the socket
/// bound through the source path, and reject a second bind through that alias.
/// This complements the private-overmount case above: namespace isolation
/// must not turn two aliases *within the same mount view* into different
/// socket names.
fn smoke_abi_socket_pathname_bind_mount_aliases_same_inode() -> TestResult {
    with_setup(|| {
        const SOURCE: &[u8] = b"/abi-unix-alias-source\0";
        const ALIAS: &[u8] = b"/abi-unix-alias-dest\0";
        const TMPFS: &[u8] = b"tmpfs\0";
        const MS_BIND: u64 = 1 << 12;

        if call(
            Syscall::Mount.raw(),
            SyscallArgs {
                arg0: c"none".as_ptr() as u64,
                arg1: SOURCE.as_ptr() as u64,
                arg2: TMPFS.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("could not mount the source directory for the AF_UNIX alias test");
        }
        if call(
            Syscall::Mount.raw(),
            SyscallArgs {
                arg0: SOURCE.as_ptr() as u64,
                arg1: ALIAS.as_ptr() as u64,
                arg3: MS_BIND,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("could not bind-mount the AF_UNIX alias directory");
        }

        let rx = open_unix(SOCK_DGRAM)?;
        let (source_addr, source_len) = unix_sockaddr(b"/abi-unix-alias-source/notify.sock");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, source_addr.as_ptr() as u64, source_len),
        ) != Some(0)
        {
            return Err("could not bind the source-path AF_UNIX socket");
        }

        let tx = open_unix(SOCK_DGRAM)?;
        let (alias_addr, alias_len) = unix_sockaddr(b"/abi-unix-alias-dest/notify.sock");
        let payload = b"alias";
        if call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: tx,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg3: 0,
                arg4: alias_addr.as_ptr() as u64,
                arg5: alias_len,
            },
        ) != Some(payload.len() as i64)
        {
            return Err("sendto through the bind-mount alias did not find the socket");
        }
        let mut received = [0u8; 16];
        if call(
            Syscall::SocketRecv.raw(),
            a3(rx, received.as_mut_ptr() as u64, received.len() as u64, 0),
        ) != Some(payload.len() as i64)
            || &received[..payload.len()] != payload
        {
            return Err("source-path socket did not receive datagram sent through its alias");
        }

        let duplicate = open_unix(SOCK_DGRAM)?;
        if call(
            Syscall::SocketBind.raw(),
            a2(duplicate, alias_addr.as_ptr() as u64, alias_len),
        ) != Some(EADDRINUSE)
        {
            return Err("bind through alias did not see source-path socket inode as occupied");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_pathname_bind_mount_aliases_same_inode
);

/// Linux keeps abstract AF_UNIX names in `struct net`, not in the mount
/// namespace. Two independent network namespaces may therefore bind the same
/// abstract DGRAM name; a global registry leaks traffic and spuriously returns
/// EADDRINUSE to the second service.
#[cfg(feature = "container")]
fn smoke_abi_socket_abstract_dgram_isolated_by_net_namespace() -> TestResult {
    with_setup(|| {
        const HOST_TASK: u64 = 0xC300;
        const PRIVATE_TASK: u64 = 0xC301;
        const CLONE_NEWNET: u64 = 0x4000_0000;

        crate::namespaces::__test_reset_all();
        let result = (|| {
            set_task(HOST_TASK);
            let host = open_unix(SOCK_DGRAM)?;
            let (addr, alen) = abstract_sockaddr(b"notify-netns-e2e");
            if call(
                Syscall::SocketBind.raw(),
                a2(host, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("host netns could not bind the abstract notify socket");
            }

            set_task(PRIVATE_TASK);
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
                return Err("private task could not unshare its network namespace");
            }
            let private = open_unix(SOCK_DGRAM)?;
            if call(
                Syscall::SocketBind.raw(),
                a2(private, addr.as_ptr() as u64, alen),
            ) != Some(0)
            {
                return Err("abstract socket collided across network namespaces");
            }

            let private_tx = open_unix(SOCK_DGRAM)?;
            let private_payload = b"private";
            if call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: private_tx,
                    arg1: private_payload.as_ptr() as u64,
                    arg2: private_payload.len() as u64,
                    arg3: 0,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                },
            ) != Some(private_payload.len() as i64)
            {
                return Err("private netns could not send to its abstract socket");
            }
            let mut private_buf = [0u8; 16];
            if call(
                Syscall::SocketRecv.raw(),
                a3(
                    private,
                    private_buf.as_mut_ptr() as u64,
                    private_buf.len() as u64,
                    0,
                ),
            ) != Some(private_payload.len() as i64)
                || &private_buf[..private_payload.len()] != private_payload
            {
                return Err("private netns did not receive its own abstract datagram");
            }

            set_task(HOST_TASK);
            let host_tx = open_unix(SOCK_DGRAM)?;
            let host_payload = b"host";
            if call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: host_tx,
                    arg1: host_payload.as_ptr() as u64,
                    arg2: host_payload.len() as u64,
                    arg3: 0,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                },
            ) != Some(host_payload.len() as i64)
            {
                return Err("host netns could not send to its abstract socket");
            }
            let mut host_buf = [0u8; 16];
            if call(
                Syscall::SocketRecv.raw(),
                a3(host, host_buf.as_mut_ptr() as u64, host_buf.len() as u64, 0),
            ) != Some(host_payload.len() as i64)
                || &host_buf[..host_payload.len()] != host_payload
            {
                return Err("host netns did not receive its own abstract datagram");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        crate::namespaces::__test_reset_all();
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_dgram_isolated_by_net_namespace
);

/// connect()/sendto to an unbound abstract name is ECONNREFUSED (-111),
/// never the bare -1 sentinel.
fn smoke_abi_socket_abstract_dgram_refused() -> TestResult {
    with_setup(|| {
        let tx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = abstract_sockaddr(b"narf-abstract-nobody");
        let payload = b"x";
        let send_args = SyscallArgs {
            arg0: tx,
            arg1: payload.as_ptr() as u64,
            arg2: payload.len() as u64,
            arg3: 0,
            arg4: addr.as_ptr() as u64,
            arg5: alen,
        };
        let r = call(Syscall::SocketSend.raw(), send_args).ok_or("send status")?;
        if r != -111 {
            return Err("sendto() to an unbound abstract name was not ECONNREFUSED (-111)");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_dgram_refused
);

/// A second bind to a live abstract name is EADDRINUSE (-98 via the
/// dispatcher's AddrInUse → bind maps the SockError through to the Linux
/// errno; assert the address is reported taken as -EADDRINUSE).
fn smoke_abi_socket_abstract_stream_inuse() -> TestResult {
    with_setup(|| {
        let a = open_unix(SOCK_STREAM)?;
        let (addr, alen) = abstract_sockaddr(b"narf-abstract-stream");
        if call(Syscall::SocketBind.raw(), a2(a, addr.as_ptr() as u64, alen))
            .ok_or("bind status")?
            != 0
        {
            return Err("first bind() to an abstract stream name failed");
        }
        // Second socket binding the SAME abstract name must fail with
        // -EADDRINUSE (Linux unix_bind → the address is in use).
        let b = open_unix(SOCK_STREAM)?;
        let r = call(Syscall::SocketBind.raw(), a2(b, addr.as_ptr() as u64, alen));
        if r != Some(EADDRINUSE) {
            return Err("second bind() to a live abstract name did not return -EADDRINUSE");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_abstract_stream_inuse);

// ─────── A socket's name lives as long as the socket, however it goes ───────
//
// Linux releases a bound unix name in `unix_release`, which runs when the last
// reference to the open file goes: close(2), dup2 over the descriptor,
// close_range, the exec close-on-exec sweep or exit. A connect to the name
// afterwards is ECONNREFUSED. A name that outlives its socket is worse than a
// refusal: connect() succeeds against a listener nobody will ever accept from,
// and the client waits forever (the CachyOS boot stalled this way on
// `plymouth update-root-fs` after plymouthd had exited without closing its
// "/org/freedesktop/plymouthd" listener).

/// Bind `fd` to the abstract stream `name` and listen on it.
fn listen_abstract(fd: u64, name: &[u8]) -> Result<(), &'static str> {
    let (addr, alen) = abstract_sockaddr(name);
    if call(
        Syscall::SocketBind.raw(),
        a2(fd, addr.as_ptr() as u64, alen),
    ) != Some(0)
    {
        return Err("bind() to an abstract stream name failed");
    }
    if call(Syscall::SocketListen.raw(), a2(fd, 8, 0)) != Some(0) {
        return Err("listen() on the abstract stream socket failed");
    }
    Ok(())
}

/// connect() a fresh stream socket to the abstract `name`; the raw result.
fn connect_abstract(name: &[u8]) -> Result<Option<i64>, &'static str> {
    let c = open_unix(SOCK_STREAM)?;
    let (addr, alen) = abstract_sockaddr(name);
    let r = call(
        Syscall::SocketConnect.raw(),
        a2(c, addr.as_ptr() as u64, alen),
    );
    let _ = call(Syscall::Close.raw(), a1(c, 0));
    Ok(r)
}

/// The released name refuses connections and can be bound again.
fn expect_abstract_released(name: &[u8], how: &'static str) -> Result<(), &'static str> {
    if connect_abstract(name)? != Some(-111) {
        return Err(how);
    }
    let again = open_unix(SOCK_STREAM)?;
    listen_abstract(again, name)
        .map_err(|_| "the released abstract name could not be bound again")?;
    let _ = call(Syscall::Close.raw(), a1(again, 0));
    Ok(())
}

/// Exit (the fd table dropped without close(2)) releases a listener's
/// abstract name.
fn smoke_abi_socket_abstract_listener_released_on_exit() -> TestResult {
    with_setup(|| {
        let name = b"narf-abstract-exit";
        let l = open_unix(SOCK_STREAM)?;
        listen_abstract(l, name)?;
        if connect_abstract(name)? != Some(0) {
            return Err("connect() to a live abstract listener failed");
        }
        crate::fd::detach(FAKE_TASK);
        expect_abstract_released(
            name,
            "connect() after the listener's owner exited was not ECONNREFUSED",
        )
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_listener_released_on_exit
);

/// dup2() over a listener's only descriptor closes the listener.
fn smoke_abi_socket_abstract_listener_released_by_dup2() -> TestResult {
    with_setup(|| {
        let name = b"narf-abstract-dup2";
        let l = open_unix(SOCK_STREAM)?;
        listen_abstract(l, name)?;
        let other = open_unix(SOCK_STREAM)?;
        if call(Syscall::Dup2.raw(), a2(other, l, 0)) != Some(l as i64) {
            return Err("dup2() onto the listener's descriptor failed");
        }
        expect_abstract_released(
            name,
            "connect() after dup2 replaced the listener was not ECONNREFUSED",
        )
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_listener_released_by_dup2
);

/// close_range() over a listener closes it.
fn smoke_abi_socket_abstract_listener_released_by_close_range() -> TestResult {
    with_setup(|| {
        let name = b"narf-abstract-close-range";
        let l = open_unix(SOCK_STREAM)?;
        listen_abstract(l, name)?;
        if call(Syscall::CloseRange.raw(), a3(l, l, 0, 0)) != Some(0) {
            return Err("close_range() over the listener failed");
        }
        expect_abstract_released(
            name,
            "connect() after close_range closed the listener was not ECONNREFUSED",
        )
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_listener_released_by_close_range
);

/// The exec close-on-exec sweep closes a SOCK_CLOEXEC listener.
fn smoke_abi_socket_abstract_listener_released_by_cloexec() -> TestResult {
    with_setup(|| {
        const SOCK_CLOEXEC: u64 = 0o2000000;
        let name = b"narf-abstract-cloexec";
        let l = open_unix(SOCK_STREAM | SOCK_CLOEXEC)?;
        listen_abstract(l, name)?;
        if crate::fd::close_cloexec(FAKE_TASK) == 0 {
            return Err("the close-on-exec sweep closed nothing");
        }
        expect_abstract_released(
            name,
            "connect() after exec closed the CLOEXEC listener was not ECONNREFUSED",
        )
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_listener_released_by_cloexec
);

/// A listener still open in another task (a forked child's inherited copy)
/// stays bound when the first owner exits.
fn smoke_abi_socket_abstract_listener_kept_by_other_owner() -> TestResult {
    with_setup(|| {
        const CHILD: u64 = FAKE_TASK - 1;
        let name = b"narf-abstract-shared";
        let l = open_unix(SOCK_STREAM)?;
        listen_abstract(l, name)?;
        crate::fd::fork(FAKE_TASK, CHILD);
        crate::fd::detach(FAKE_TASK);
        let live = connect_abstract(name)?;
        crate::fd::detach(CHILD);
        if live != Some(0) {
            return Err("a listener the child still holds stopped accepting connects");
        }
        expect_abstract_released(
            name,
            "connect() after the last owner exited was not ECONNREFUSED",
        )
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_abstract_listener_kept_by_other_owner
);

/// Autobind: bind with `addrlen == sizeof(sa_family_t)` (2) assigns a
/// fresh abstract name; getsockname reports a usable abstract address
/// (leading NUL, non-empty).
fn smoke_abi_socket_autobind() -> TestResult {
    with_setup(|| {
        let fd = open_unix(SOCK_DGRAM)?;
        // sockaddr with ONLY the family — addrlen 2 → autobind.
        let mut addr = [0u8; 128];
        addr[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
        if call(Syscall::SocketBind.raw(), a2(fd, addr.as_ptr() as u64, 2)).ok_or("bind status")?
            != 0
        {
            return Err("autobind bind() did not return 0");
        }
        // getsockname must report an abstract address: family + leading NUL.
        let mut out = [0u8; 128];
        let mut outlen = [0u8; 4];
        outlen[0..4].copy_from_slice(&(out.len() as u32).to_ne_bytes());
        let r = call(
            Syscall::SocketGetSockName.raw(),
            a2(fd, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        )
        .ok_or("getsockname status")?;
        if r != 0 {
            return Err("getsockname() on an autobound socket failed");
        }
        let reported = u32::from_ne_bytes(outlen);
        // family(2) + leading NUL(1) + at least one name byte.
        if reported < 4 {
            return Err("autobind produced no abstract name");
        }
        if out[2] != 0 {
            return Err("autobind name is not in the abstract namespace (no leading NUL)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_autobind);

// ─────────────────── SO_PASSCRED / SO_PEERCRED / SCM ───────────────────

/// SO_PEERCRED on a connected socketpair reports the peer's ucred (12
/// bytes: pid, uid, gid). The two ends share this process's identity.
fn smoke_abi_socket_so_peercred() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        )
        .ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let mut cred = [0u8; 12];
        let mut clen = (cred.len() as u32).to_ne_bytes();
        let r = call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: fd0,
                arg1: SOL_SOCKET,
                arg2: SO_PEERCRED,
                arg3: cred.as_mut_ptr() as u64,
                arg4: clen.as_mut_ptr() as u64,
                arg5: 0,
            },
        )
        .ok_or("getsockopt status")?;
        if r != 0 {
            return Err("getsockopt(SO_PEERCRED) did not succeed");
        }
        if u32::from_ne_bytes(clen) != 12 {
            return Err("SO_PEERCRED did not return a 12-byte ucred");
        }
        // The peer's pid must match this task's pid (both ends are ours).
        let my_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        let peer_pid = u32::from_ne_bytes([cred[0], cred[1], cred[2], cred[3]]);
        if peer_pid != my_pid {
            return Err("SO_PEERCRED pid did not match the connecting process pid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_so_peercred);

/// `sk_getsockopt(SO_PEERCRED)`: `if (len > sizeof(peercred)) len =
/// sizeof(peercred);`, so the longest `optlen` there is reads the 12-byte
/// ucred, and a short one the part that fits.
fn smoke_abi_socket_so_peercred_takes_any_optlen() -> TestResult {
    with_setup(|| {
        let (fd0, fd1) = socketpair_fds()?;
        let pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        for (optlen, want) in [(i32::MAX, 12u32), (12, 12), (4, 4), (0, 0)] {
            let mut cred = [0xAAu8; 16];
            let mut clen = optlen.to_ne_bytes();
            let r = call(
                Syscall::SocketGetSockOpt.raw(),
                a4(
                    fd0,
                    SOL_SOCKET,
                    SO_PEERCRED,
                    cred.as_mut_ptr() as u64,
                    clen.as_mut_ptr() as u64,
                ),
            );
            if r != Some(0) || u32::from_ne_bytes(clen) != want {
                return Err("SO_PEERCRED did not report min(optlen, 12) bytes");
            }
            if cred[want as usize..].iter().any(|&b| b != 0xAA) {
                return Err("SO_PEERCRED wrote past the length it reported");
            }
            if want >= 4 && cred[..4] != pid.to_ne_bytes() {
                return Err("SO_PEERCRED did not report the peer's pid");
            }
        }
        for fd in [fd0, fd1] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_so_peercred_takes_any_optlen
);

/// SO_PASSCRED round-trips through set/getsockopt.
fn smoke_abi_socket_so_passcred_roundtrip() -> TestResult {
    with_setup(|| {
        let fd = open_unix(SOCK_STREAM)?;
        let on = 1u32.to_ne_bytes();
        let r = call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: on.as_ptr() as u64,
                arg4: on.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("setsockopt status")?;
        if r != 0 {
            return Err("setsockopt(SO_PASSCRED, 1) did not succeed");
        }
        let mut out = [0u8; 4];
        let mut olen = (out.len() as u32).to_ne_bytes();
        call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: out.as_mut_ptr() as u64,
                arg4: olen.as_mut_ptr() as u64,
                arg5: 0,
            },
        )
        .ok_or("getsockopt status")?;
        let _ = &mut olen;
        if u32::from_ne_bytes(out) != 1 {
            return Err("getsockopt(SO_PASSCRED) did not read back 1");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_so_passcred_roundtrip);

/// SO_PASSCRED + recvmsg attaches an SCM_CREDENTIALS control message
/// naming the sender. Send over a socketpair, then recvmsg the other end
/// with SO_PASSCRED set and a control buffer.
fn smoke_abi_socket_recvmsg_scm_credentials() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        )
        .ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;

        // Enable SO_PASSCRED on the receiving end.
        let on = 1u32.to_ne_bytes();
        call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: fd1,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: on.as_ptr() as u64,
                arg4: on.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("setsockopt status")?;

        let payload = b"hi";
        if call(
            Syscall::SocketSend.raw(),
            a3(fd0, payload.as_ptr() as u64, payload.len() as u64, 0),
        )
        .ok_or("send status")?
            != payload.len() as i64
        {
            return Err("priming send failed");
        }

        // recvmsg with a control buffer for the SCM_CREDENTIALS cmsg.
        let mut dst = [0u8; 16];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 64];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes()); // iov
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes()); // iovlen
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes()); // ctrl
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes()); // ctrllen
        let n = call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd1, msg.as_ptr() as u64, 0),
        )
        .ok_or("recvmsg status")?;
        if n != payload.len() as i64 {
            return Err("recvmsg() did not return the sent byte count");
        }
        // msg_controllen (offset 40) is the bytes the kernel wrote.
        let ctrllen = u64::from_ne_bytes([
            msg[40], msg[41], msg[42], msg[43], msg[44], msg[45], msg[46], msg[47],
        ]) as usize;
        if ctrllen < 16 + 12 {
            return Err("recvmsg() did not attach an SCM_CREDENTIALS cmsg");
        }
        // cmsghdr { u64 len; i32 level; i32 type; } then struct ucred.
        let level = i32::from_le_bytes([ctrl[8], ctrl[9], ctrl[10], ctrl[11]]);
        let ctype = i32::from_le_bytes([ctrl[12], ctrl[13], ctrl[14], ctrl[15]]);
        if level != SOL_SOCKET as i32 || ctype != SCM_CREDENTIALS {
            return Err("recvmsg cmsg was not SOL_SOCKET/SCM_CREDENTIALS");
        }
        let cred_pid = u32::from_le_bytes([ctrl[16], ctrl[17], ctrl[18], ctrl[19]]);
        let my_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        if cred_pid != my_pid {
            return Err("SCM_CREDENTIALS pid did not name the sender");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_recvmsg_scm_credentials
);

/// Explicit SCM_CREDENTIALS may select any of the caller's real/effective/
/// saved IDs. The queued identity is the selected one, not an automatically
/// substituted current credential, and CMSG_LEN(12)=28 bytes is enough to
/// receive it without MSG_CTRUNC.
fn smoke_abi_socket_explicit_scm_credentials_saved_ids_exact_buffer() -> TestResult {
    with_setup(|| {
        let (tx, rx) = open_unix_pair(SOCK_DGRAM)?;
        enable_passcred(rx)?;

        // Establish distinct real/effective/saved IDs while the fixture still
        // holds CAP_SET{G,U}ID. Explicit SCM credentials may name any member of
        // each triplet.
        if call(Syscall::Setresgid.raw(), a2(4001, 4002, 4003)) != Some(0) {
            return Err("setresgid credential setup failed");
        }
        if call(Syscall::Setresuid.raw(), a2(1001, 1002, 1003)) != Some(0) {
            return Err("setresuid credential setup failed");
        }
        let pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid failed")? as u32;
        let ctrl = scm_credentials_control(pid, 1003, 4003);
        let mut smsg = [0u8; 56];
        smsg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        // Only CMSG_LEN is meaningful input; the trailing alignment bytes are
        // deliberately excluded.
        smsg[40..48].copy_from_slice(&28u64.to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, smsg.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("zero-length sendmsg with explicit credentials failed");
        }

        let mut rctrl = [0u8; 28];
        let mut rmsg = [0u8; 56];
        rmsg[32..40].copy_from_slice(&(rctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&(rctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(rx, rmsg.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("zero-length recvmsg did not dequeue explicit credentials");
        }
        if u64::from_ne_bytes(rmsg[40..48].try_into().unwrap()) != 28 {
            return Err("exact CMSG_LEN credential buffer was not fully used");
        }
        if u32::from_ne_bytes(rmsg[48..52].try_into().unwrap()) & 0x8 != 0 {
            return Err("exact CMSG_LEN credential buffer incorrectly set MSG_CTRUNC");
        }
        if u64::from_ne_bytes(rctrl[0..8].try_into().unwrap()) != 28
            || i32::from_ne_bytes(rctrl[8..12].try_into().unwrap()) != SOL_SOCKET as i32
            || i32::from_ne_bytes(rctrl[12..16].try_into().unwrap()) != SCM_CREDENTIALS
            || u32::from_ne_bytes(rctrl[16..20].try_into().unwrap()) != pid
            || u32::from_ne_bytes(rctrl[20..24].try_into().unwrap()) != 1003
            || u32::from_ne_bytes(rctrl[24..28].try_into().unwrap()) != 4003
        {
            return Err("explicit SCM_CREDENTIALS were altered or malformed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_explicit_scm_credentials_saved_ids_exact_buffer
);

/// Automatic SCM credentials use real IDs, while SO_PEERCRED snapshots the
/// effective IDs at connection creation.
fn smoke_abi_socket_automatic_scm_uses_real_ids_peercred_uses_effective() -> TestResult {
    with_setup(|| {
        if call(Syscall::Setresgid.raw(), a2(4101, 4102, 4103)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1101, 1102, 1103)) != Some(0)
        {
            return Err("divergent credential setup failed");
        }
        let (tx, rx) = open_unix_pair(SOCK_STREAM)?;
        enable_passcred(rx)?;

        let mut peer = [0u8; 12];
        let mut peer_len = 12u32.to_ne_bytes();
        if call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: rx,
                arg1: SOL_SOCKET,
                arg2: SO_PEERCRED,
                arg3: peer.as_mut_ptr() as u64,
                arg4: peer_len.as_mut_ptr() as u64,
                arg5: 0,
            },
        ) != Some(0)
        {
            return Err("getsockopt(SO_PEERCRED) failed");
        }
        if u32::from_ne_bytes(peer[4..8].try_into().unwrap()) != 1102
            || u32::from_ne_bytes(peer[8..12].try_into().unwrap()) != 4102
        {
            return Err("SO_PEERCRED did not snapshot effective IDs");
        }

        let payload = [0x5au8];
        if call(
            Syscall::SocketSend.raw(),
            a3(tx, payload.as_ptr() as u64, 1, 0),
        ) != Some(1)
        {
            return Err("automatic-credential stream send failed");
        }
        let mut byte = [0u8; 1];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(byte.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        let mut ctrl = [0u8; 32];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        if call(Syscall::SocketRecvMsg.raw(), a2(rx, msg.as_ptr() as u64, 0)) != Some(1) {
            return Err("automatic-credential stream receive failed");
        }
        if u32::from_ne_bytes(ctrl[20..24].try_into().unwrap()) != 1101
            || u32::from_ne_bytes(ctrl[24..28].try_into().unwrap()) != 4101
        {
            return Err("automatic SCM_CREDENTIALS did not report real IDs");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_automatic_scm_uses_real_ids_peercred_uses_effective
);

fn smoke_abi_socket_explicit_scm_credentials_rejects_bad_inputs() -> TestResult {
    with_setup(|| {
        let (tx, _rx) = open_unix_pair(SOCK_DGRAM)?;
        let pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid failed")? as u32;

        let malformed = scm_credentials_control(pid, 0, 0);
        let mut malformed_msg = [0u8; 56];
        malformed_msg[32..40].copy_from_slice(&(malformed.as_ptr() as u64).to_ne_bytes());
        malformed_msg[40..48].copy_from_slice(&27u64.to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, malformed_msg.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("malformed SCM_CREDENTIALS length was not EINVAL");
        }

        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let unauthorized = scm_credentials_control(pid, 1, 0);
        let mut unauthorized_msg = [0u8; 56];
        unauthorized_msg[32..40].copy_from_slice(&(unauthorized.as_ptr() as u64).to_ne_bytes());
        unauthorized_msg[40..48].copy_from_slice(&28u64.to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, unauthorized_msg.as_ptr() as u64, 0),
        ) != Some(EPERM)
        {
            return Err("unauthorized explicit uid was not EPERM");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_explicit_scm_credentials_rejects_bad_inputs
);

fn smoke_abi_socket_explicit_scm_credentials_missing_pid_is_esrch() -> TestResult {
    with_setup(|| {
        let (tx, _rx) = open_unix_pair(SOCK_DGRAM)?;
        let ctrl = scm_credentials_control(0x7fff_ff00, 0, 0);
        let mut msg = [0u8; 56];
        msg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&28u64.to_ne_bytes());
        if call(Syscall::SocketSendMsg.raw(), a2(tx, msg.as_ptr() as u64, 0)) != Some(ESRCH) {
            return Err("authorized nonexistent credential pid was not ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_explicit_scm_credentials_missing_pid_is_esrch
);

/// `accept()` inherits SO_PASSCRED from the listener (`sk_scm_recv_flags`).
fn smoke_abi_socket_accepted_unix_socket_inherits_passcred() -> TestResult {
    with_setup(|| {
        let listener = open_unix_stream()?;
        let (addr, addr_len) = unix_sockaddr(b"/abi-passcred-inherit");
        if call(
            Syscall::SocketBind.raw(),
            a2(listener, addr.as_ptr() as u64, addr_len),
        ) != Some(0)
            || call(Syscall::SocketListen.raw(), a1(listener, 4)) != Some(0)
        {
            return Err("listener setup failed");
        }
        enable_passcred(listener)?;
        let client = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(client, addr.as_ptr() as u64, addr_len),
        ) != Some(0)
        {
            return Err("client connect failed");
        }
        let accepted =
            call(Syscall::SocketAccept.raw(), a0(listener)).ok_or("accept failed")? as u64;
        let payload = [1u8];
        if call(
            Syscall::SocketSend.raw(),
            a3(client, payload.as_ptr() as u64, 1, 0),
        ) != Some(1)
        {
            return Err("client send failed");
        }
        let mut byte = [0u8; 1];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(byte.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        let mut ctrl = [0u8; 32];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(accepted, msg.as_ptr() as u64, 0),
        ) != Some(1)
            || i32::from_ne_bytes(ctrl[12..16].try_into().unwrap()) != SCM_CREDENTIALS
        {
            return Err("accepted socket did not inherit SO_PASSCRED");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_accepted_unix_socket_inherits_passcred
);

fn smoke_abi_socket_accept_preserves_seqpacket_type() -> TestResult {
    with_setup(|| {
        let listener = open_unix(SOCK_SEQPACKET)?;
        let (addr, addr_len) = unix_sockaddr(b"/abi-seqpacket-accept-type");
        if call(
            Syscall::SocketBind.raw(),
            a2(listener, addr.as_ptr() as u64, addr_len),
        ) != Some(0)
            || call(Syscall::SocketListen.raw(), a1(listener, 4)) != Some(0)
        {
            return Err("seqpacket listener setup failed");
        }
        let client = open_unix(SOCK_SEQPACKET)?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(client, addr.as_ptr() as u64, addr_len),
        ) != Some(0)
        {
            return Err("seqpacket connect failed");
        }
        let accepted = call(Syscall::SocketAccept.raw(), a0(listener))
            .ok_or("seqpacket accept failed")? as u64;
        let mut kind = [0u8; 4];
        let mut len = 4u32.to_ne_bytes();
        if call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: accepted,
                arg1: SOL_SOCKET,
                arg2: SO_TYPE,
                arg3: kind.as_mut_ptr() as u64,
                arg4: len.as_mut_ptr() as u64,
                arg5: 0,
            },
        ) != Some(0)
            || u32::from_ne_bytes(kind) != SOCK_SEQPACKET as u32
        {
            return Err("accepted seqpacket socket was mislabeled as stream");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_accept_preserves_seqpacket_type
);

/// The exact shape of PID 1's `$NOTIFY_SOCKET`: a bound PATH AF_UNIX/SOCK_DGRAM
/// socket with SO_PASSCRED, watched via LEVEL-TRIGGERED EPOLLIN
/// (`sd_event_add_io(..., EPOLLIN, manager_dispatch_notify_fd)`). A datagram
/// delivered from another socket — a service's `sd_notify(READY=1)` — must
/// (a) make `epoll_wait` report EPOLLIN (the wake systemd's event loop blocks
/// on) and (b) `recvmsg` with an SCM_CREDENTIALS cmsg naming the sender. If a
/// bound-dgram delivery does not surface EPOLLIN, PID 1 never reads READY=1 and
/// every Type=notify service (systemd-udevd, systemd-userdbd, dbus-broker,
/// logind, …) times out.
fn smoke_abi_socket_notify_path_dgram_epollin_deliver() -> TestResult {
    with_memfs("/run-notify", "run", &[], || {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"/run-notify/notify-test");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() to the notify path failed");
        }
        // SO_PASSCRED, exactly as PID 1 sets it.
        let on = 1u32.to_ne_bytes();
        call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: rx,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: on.as_ptr() as u64,
                arg4: on.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("setsockopt status")?;

        // Level-triggered EPOLLIN (NO EPOLLET) — how sd_event watches the fd.
        let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
        if epfd < 0 {
            return Err("epoll_create failed");
        }
        let mut interest = [0u8; 12];
        interest[..4].copy_from_slice(&1u32.to_ne_bytes()); // EPOLLIN
        interest[4..].copy_from_slice(&0x4E4F_5449_4659u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd as u64, 1, rx, interest.as_ptr() as u64),
        )
        .ok_or("epoll_ctl status")?
            != 0
        {
            return Err("epoll_ctl ADD EPOLLIN failed");
        }
        // Nothing delivered yet → epoll_wait(timeout 0) reports no events.
        let mut evt = [0u8; 12];
        if call(
            Syscall::EpollWait.raw(),
            a3(epfd as u64, evt.as_mut_ptr() as u64, 1, 0),
        )
        .ok_or("epoll_wait status")?
            != 0
        {
            return Err("empty notify socket must not report EPOLLIN");
        }

        // A service delivers sd_notify(READY=1) from its own datagram socket.
        let tx = open_unix(SOCK_DGRAM)?;
        let payload = b"READY=1\n";
        let sent = call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: tx,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: addr.as_ptr() as u64,
                arg5: alen,
                ..SyscallArgs::default()
            },
        )
        .ok_or("send status")?;
        if sent != payload.len() as i64 {
            return Err("sendto() to the notify path failed");
        }

        // epoll must now report EPOLLIN — the exact wake PID 1's sd_event needs.
        if call(
            Syscall::EpollWait.raw(),
            a3(epfd as u64, evt.as_mut_ptr() as u64, 1, 0),
        )
        .ok_or("epoll_wait status")?
            != 1
        {
            return Err("delivered notify datagram must report EPOLLIN to epoll");
        }

        // recvmsg it, with an SCM_CREDENTIALS cmsg naming the sender.
        let mut dst = [0u8; 16];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 64];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        let n = call(Syscall::SocketRecvMsg.raw(), a2(rx, msg.as_ptr() as u64, 0))
            .ok_or("recvmsg status")?;
        if n != payload.len() as i64 || &dst[..payload.len()] != payload {
            return Err("recvmsg did not return the READY=1 datagram");
        }
        let ctrllen = u64::from_ne_bytes([
            msg[40], msg[41], msg[42], msg[43], msg[44], msg[45], msg[46], msg[47],
        ]) as usize;
        if ctrllen < 16 + 12 {
            return Err("notify recvmsg did not attach SCM_CREDENTIALS");
        }
        let ctype = i32::from_le_bytes([ctrl[12], ctrl[13], ctrl[14], ctrl[15]]);
        if ctype != SCM_CREDENTIALS {
            return Err("notify cmsg was not SCM_CREDENTIALS");
        }
        let cred_pid = u32::from_le_bytes([ctrl[16], ctrl[17], ctrl[18], ctrl[19]]);
        let my_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        if cred_pid != my_pid {
            return Err("notify SCM_CREDENTIALS pid did not name the sender");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_notify_path_dgram_epollin_deliver
);

/// The WAKE channel for a delivered AF_UNIX datagram — the half every
/// timeout-0 epoll scan in this file cannot see. A service's
/// `sd_notify(READY=1)` sendto must (1) bump the readiness GENERATION, the
/// only thing that breaks PID 1 out of an infinite-timeout `epoll_wait`
/// re-park (a fresh scan finds the datagram whether or not anyone was
/// notified, so scan-only tests stay green across a lost wake), and
/// (2) make the re-executed scan report the fd readable. Mirrors
/// `smoke_abi_socket_connected_pair_send_wakes_parked_epoll`, which pins the
/// same two halves for connected STREAM pairs; named SOCK_DGRAM endpoints
/// take a different send path (`dispatch_unix_dgram_with_fds`) with its own
/// notify call, so a regression there is invisible to the stream test.
/// Covers both address families sd_notify uses: a PATHNAME bind
/// (/run/systemd/notify) and an ABSTRACT bind (@/org/freedesktop/systemd1/
/// notify).
fn smoke_abi_dgram_send_wakes_parked_reader() -> TestResult {
    with_setup(|| {
        for abstract_ns in [false, true] {
            let rx = open_unix(SOCK_DGRAM)?;
            let (addr, alen) = if abstract_ns {
                abstract_sockaddr(b"narf-dgram-wake")
            } else {
                unix_sockaddr(b"/abi-dgram-wake.sock")
            };
            if call(
                Syscall::SocketBind.raw(),
                a2(rx, addr.as_ptr() as u64, alen),
            )
            .ok_or("bind status")?
                != 0
            {
                return Err(if abstract_ns {
                    "bind() of the abstract dgram receiver failed"
                } else {
                    "bind() of the pathname dgram receiver failed"
                });
            }
            let epfd = add_level_epollin(rx)?;

            // Negative half: an idle bound dgram socket must not report
            // ready, or a parked PID 1 degenerates into a recv/EAGAIN spin.
            if epoll_ready_now(epfd)? != 0 {
                return Err("idle dgram socket reported epoll-ready before any send");
            }

            let before = narf_net::readiness::generation();
            let tx = open_unix(SOCK_DGRAM)?;
            let payload = b"READY=1\n";
            let sent = call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: tx,
                    arg1: payload.as_ptr() as u64,
                    arg2: payload.len() as u64,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                    ..SyscallArgs::default()
                },
            )
            .ok_or("sendto status")?;
            if sent != payload.len() as i64 {
                return Err("sendto() of the notify datagram failed");
            }

            // Half 1: the wake channel. Without this bump a reader parked in
            // `epoll_wait(-1)`/`poll(-1)` never re-runs its readiness scan and
            // the READY=1 sits queued forever (Type=notify start job hangs).
            if narf_net::readiness::generation() <= before {
                return Err(if abstract_ns {
                    "abstract dgram sendto published no readiness wake for a parked reader"
                } else {
                    "pathname dgram sendto published no readiness wake for a parked reader"
                });
            }
            // Half 2: the scan a woken waiter re-executes must see the datagram.
            if epoll_ready_now(epfd)? != 1 {
                return Err("delivered dgram did not make the receiver epoll-readable");
            }
            // And the recv the woken reader issues must return the bytes.
            let mut rbuf = [0u8; 16];
            let got = call(
                Syscall::SocketRecv.raw(),
                a3(rx, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
            )
            .ok_or("recv status")?;
            if got != payload.len() as i64 || &rbuf[..payload.len()] != payload {
                return Err("woken reader did not receive the READY=1 bytes");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_dgram_send_wakes_parked_reader
);

/// Same two halves for the AF_INET SOCK_DGRAM (UDP loopback) sibling path.
/// `dispatch_inet_dgram`'s Send enqueues into the destination inbox and
/// fires the `dgram_readiness` wait-queue, but — unlike the AF_UNIX dgram path —
/// never calls `narf_net::readiness::notify`, so a reader parked in an
/// infinite-timeout `epoll_wait`/`poll` on a bound UDP socket is never woken
/// by a loopback datagram (the epoll park backstop re-checks the park
/// condition without re-running the readiness scan). Delivery itself works —
/// only the wake channel is missing.
fn smoke_abi_inet_dgram_send_wakes_parked_reader() -> TestResult {
    with_setup(|| {
        // sockaddr_in: family(u16 LE) + port(u16 BE) + addr(u32 BE) + pad.
        fn inet_sockaddr(ip: [u8; 4], port: u16) -> ([u8; 16], u64) {
            let mut buf = [0u8; 16];
            buf[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            buf[2..4].copy_from_slice(&port.to_be_bytes());
            buf[4..8].copy_from_slice(&ip);
            (buf, 16)
        }
        let rx = match call(Syscall::SocketOpen.raw(), a2(AF_INET, SOCK_DGRAM, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_INET, SOCK_DGRAM) failed"),
        };
        let (raddr, ralen) = inet_sockaddr([127, 0, 0, 1], 47311);
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, raddr.as_ptr() as u64, ralen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() of the UDP receiver failed");
        }
        let epfd = add_level_epollin(rx)?;
        if epoll_ready_now(epfd)? != 0 {
            return Err("idle UDP socket reported epoll-ready before any send");
        }

        // Bound explicitly so the source port is fixed (sendto would also
        // autobind an unbound sender, as Linux's `inet_send_prepare` does).
        let tx = match call(Syscall::SocketOpen.raw(), a2(AF_INET, SOCK_DGRAM, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_INET, SOCK_DGRAM) for sender failed"),
        };
        let (taddr, talen) = inet_sockaddr([127, 0, 0, 1], 47312);
        if call(
            Syscall::SocketBind.raw(),
            a2(tx, taddr.as_ptr() as u64, talen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind() of the UDP sender failed");
        }

        let before = narf_net::readiness::generation();
        let payload = b"udp-wake";
        let sent = call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: tx,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: raddr.as_ptr() as u64,
                arg5: ralen,
                ..SyscallArgs::default()
            },
        )
        .ok_or("sendto status")?;
        if sent != payload.len() as i64 {
            return Err("UDP loopback sendto failed");
        }

        // Delivery half (works today): the scan sees the datagram.
        if epoll_ready_now(epfd)? != 1 {
            return Err("delivered UDP datagram did not make the receiver epoll-readable");
        }
        // Wake half: the generation bump that un-parks an infinite-timeout
        // waiter. This is the missing notify in `dispatch_inet_dgram`.
        if narf_net::readiness::generation() <= before {
            return Err("UDP loopback sendto published no readiness wake for a parked reader");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_inet_dgram_send_wakes_parked_reader
);

/// Regression for #1995 (inet ghost-connect window, the AF_INET analog of
/// #1103): `connect()` clones the listener `Arc` from the socket registry,
/// and if the listener's last fd closed in between, `unregister()` removed
/// the name but left the state `InetListener` with `listening: true` — so
/// the in-flight connect enqueued into a dead listener and returned
/// success, with nobody left to ever accept it.
///
/// The interleaving is staged deterministically with the `kernel-test`
/// seam in `dispatch_inet_stream` Connect: the armed hook runs the
/// listener's last-close teardown (`unregister()`) after the lookup
/// cloned the `Arc` and before the enqueue-time state check. Pre-fix
/// the connect returns success (the test fails); post-fix the state
/// check refuses it with -ECONNREFUSED. The seam is disarmed on every
/// path out of the connect call, so a failure here cannot poison later
/// cases. The tail of the test re-binds the released address/port and
/// runs a normal connect/accept, proving the fix did not break the
/// live path.
///
/// `listen_ip` is the address the listener binds; the client always
/// connects to 127.0.0.1, which reaches an INADDR_ANY listener through
/// the registry's wildcard fallback — so the loopback case exercises
/// the exact-key lookup and the INADDR_ANY case the fallback lookup.
#[cfg(feature = "kernel-test")]
fn inet_ghost_connect_case(listen_ip: [u8; 4], port: u16) -> Result<(), &'static str> {
    // sockaddr_in: family(u16 LE) + port(u16 BE) + addr(u32 BE) + pad.
    fn inet_sockaddr(ip: [u8; 4], port: u16) -> ([u8; 16], u64) {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[4..8].copy_from_slice(&ip);
        (buf, 16)
    }
    let srv = open_inet_stream()?;
    let (addr, alen) = inet_sockaddr(listen_ip, port);
    match call(
        Syscall::SocketBind.raw(),
        a2(srv, addr.as_ptr() as u64, alen),
    ) {
        Some(0) => {}
        _ => return Err("server bind failed"),
    }
    match call(Syscall::SocketListen.raw(), a1(srv, 16)) {
        Some(0) => {}
        _ => return Err("server listen failed"),
    }
    let cli = open_inet_stream()?;
    let (caddr, calen) = inet_sockaddr([127, 0, 0, 1], port);
    crate::socket::SocketFile::__test_arm_inet_connect_pre_enqueue_hook(
        crate::socket::SocketFile::__test_unregister_inet_listener,
    );
    let r = call(
        Syscall::SocketConnect.raw(),
        a2(cli, caddr.as_ptr() as u64, calen),
    );
    crate::socket::SocketFile::__test_disarm_inet_connect_pre_enqueue_hook();
    match r {
        Some(ECONNREFUSED) => {}
        _ => {
            return Err("connect racing the listener's last close succeeded into a dead listener");
        }
    }
    // The address/port was released: a fresh listener can bind it and
    // serve a normal connect/accept.
    let srv2 = open_inet_stream()?;
    let (addr2, alen2) = inet_sockaddr(listen_ip, port);
    match call(
        Syscall::SocketBind.raw(),
        a2(srv2, addr2.as_ptr() as u64, alen2),
    ) {
        Some(0) => {}
        _ => return Err("fresh listener bind failed after the ghost connect"),
    }
    match call(Syscall::SocketListen.raw(), a1(srv2, 16)) {
        Some(0) => {}
        _ => return Err("fresh listener listen failed after the ghost connect"),
    }
    let cli2 = open_inet_stream()?;
    match call(
        Syscall::SocketConnect.raw(),
        a2(cli2, caddr.as_ptr() as u64, calen),
    ) {
        Some(0) => {}
        _ => return Err("normal connect to the fresh listener failed"),
    }
    let conn = match call(Syscall::SocketAccept.raw(), a0(srv2)) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("fresh listener accept did not return a connection fd"),
    };
    let _ = call(Syscall::Close.raw(), a0(cli));
    let _ = call(Syscall::Close.raw(), a0(cli2));
    let _ = call(Syscall::Close.raw(), a0(conn));
    let _ = call(Syscall::Close.raw(), a0(srv));
    let _ = call(Syscall::Close.raw(), a0(srv2));
    Ok(())
}

/// #1995, loopback listener half: the listener binds 127.0.0.1.
#[cfg(feature = "kernel-test")]
fn smoke_abi_socket_inet_connect_racing_listener_close_refused() -> TestResult {
    with_setup(|| inet_ghost_connect_case([127, 0, 0, 1], 47341))
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_inet_connect_racing_listener_close_refused
);

/// #1995, INADDR_ANY listener half: the listener binds 0.0.0.0 and the
/// client still connects to 127.0.0.1, via the wildcard fallback.
#[cfg(feature = "kernel-test")]
fn smoke_abi_socket_inet_any_connect_racing_listener_close_refused() -> TestResult {
    with_setup(|| inet_ghost_connect_case([0, 0, 0, 0], 47342))
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_inet_any_connect_racing_listener_close_refused
);

/// Regression for #2001 (inet6 ghost-connect window, the AF_INET6 analog of
/// #1995): the #2000 fix retires `Inet6Listener` state in `unregister()`
/// the same way it retires `InetListener` — same `listening` flag, same
/// enqueue guard in `dispatch_inet6_stream` Connect (exact-key lookup
/// with the `::` wildcard fallback) — but the #2000 regression test
/// stages only the AF_INET cases: no AF_INET6 stream-connect scaffolding
/// existed in this group to build an in6 case on. This case is the mirror
/// of `inet_ghost_connect_case`, over AF_INET6: the listener binds ::1
/// (or ::) and the client always connects to ::1.
///
/// The interleaving is staged deterministically with the `kernel-test`
/// seam in `dispatch_inet6_stream` Connect: the armed hook runs the
/// listener's last-close teardown (`unregister()`) after the lookup
/// cloned the `Arc` and before the enqueue-time state check. Pre-fix
/// the connect returns success (the test fails); post-fix the state
/// check refuses it with -ECONNREFUSED. The seam is disarmed on every
/// path out of the connect call, so a failure here cannot poison later
/// cases. The tail of the test re-binds the released address/port and
/// runs a normal connect/accept, proving the fix did not break the
/// live path.
///
/// `listen_ip` is the address the listener binds; the client always
/// connects to ::1, which reaches a `::` listener through the
/// registry's wildcard fallback — so the loopback case exercises the
/// exact-key lookup and the `::` case the fallback lookup.
#[cfg(feature = "kernel-test")]
fn inet6_ghost_connect_case(listen_ip: [u8; 16], port: u16) -> Result<(), &'static str> {
    // sockaddr_in6: family(u16 LE) + port(u16 BE) + flowinfo(u32) +
    // addr(16 bytes) + scope_id(u32). Same layout as the file-level
    // `sockaddr_in6` helper and as Linux `sockaddr_in6`.
    fn inet6_sockaddr(ip: [u8; 16], port: u16) -> ([u8; 28], u64) {
        let mut buf = [0u8; 28];
        buf[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[8..24].copy_from_slice(&ip);
        (buf, 28)
    }
    let srv = open_inet6_stream()?;
    let (addr, alen) = inet6_sockaddr(listen_ip, port);
    match call(
        Syscall::SocketBind.raw(),
        a2(srv, addr.as_ptr() as u64, alen),
    ) {
        Some(0) => {}
        _ => return Err("server bind failed"),
    }
    match call(Syscall::SocketListen.raw(), a1(srv, 16)) {
        Some(0) => {}
        _ => return Err("server listen failed"),
    }
    let cli = open_inet6_stream()?;
    let (caddr, calen) = inet6_sockaddr(IN6ADDR_LOOPBACK, port);
    crate::socket::SocketFile::__test_arm_inet6_connect_pre_enqueue_hook(
        crate::socket::SocketFile::__test_unregister_inet_listener,
    );
    let r = call(
        Syscall::SocketConnect.raw(),
        a2(cli, caddr.as_ptr() as u64, calen),
    );
    crate::socket::SocketFile::__test_disarm_inet6_connect_pre_enqueue_hook();
    match r {
        Some(ECONNREFUSED) => {}
        _ => {
            return Err("connect racing the listener's last close succeeded into a dead listener");
        }
    }
    // The address/port was released: a fresh listener can bind it and
    // serve a normal connect/accept.
    let srv2 = open_inet6_stream()?;
    let (addr2, alen2) = inet6_sockaddr(listen_ip, port);
    match call(
        Syscall::SocketBind.raw(),
        a2(srv2, addr2.as_ptr() as u64, alen2),
    ) {
        Some(0) => {}
        _ => return Err("fresh listener bind failed after the ghost connect"),
    }
    match call(Syscall::SocketListen.raw(), a1(srv2, 16)) {
        Some(0) => {}
        _ => return Err("fresh listener listen failed after the ghost connect"),
    }
    let cli2 = open_inet6_stream()?;
    match call(
        Syscall::SocketConnect.raw(),
        a2(cli2, caddr.as_ptr() as u64, calen),
    ) {
        Some(0) => {}
        _ => return Err("normal connect to the fresh listener failed"),
    }
    let conn = match call(Syscall::SocketAccept.raw(), a0(srv2)) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("fresh listener accept did not return a connection fd"),
    };
    let _ = call(Syscall::Close.raw(), a0(cli));
    let _ = call(Syscall::Close.raw(), a0(cli2));
    let _ = call(Syscall::Close.raw(), a0(conn));
    let _ = call(Syscall::Close.raw(), a0(srv));
    let _ = call(Syscall::Close.raw(), a0(srv2));
    Ok(())
}

/// #2001, loopback listener half: the listener binds ::1.
#[cfg(feature = "kernel-test")]
fn smoke_abi_socket_inet6_connect_racing_listener_close_refused() -> TestResult {
    with_setup(|| inet6_ghost_connect_case(IN6ADDR_LOOPBACK, 47343))
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_inet6_connect_racing_listener_close_refused
);

/// #2001, `::` listener half: the listener binds :: and the client still
/// connects to ::1, via the wildcard fallback.
#[cfg(feature = "kernel-test")]
fn smoke_abi_socket_inet6_any_connect_racing_listener_close_refused() -> TestResult {
    with_setup(|| inet6_ghost_connect_case([0u8; 16], 47344))
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_inet6_any_connect_racing_listener_close_refused
);

/// SCM_RIGHTS: sendmsg an fd over one socketpair half, recvmsg the other
/// half, and confirm a NEW fd (different number, usable) was installed.
fn smoke_abi_socket_scm_rights_fd_passing() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        )
        .ok_or("pair status")?
            != 0
        {
            return Err("socketpair setup failed");
        }
        let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;

        // Queue ordinary stream bytes before the fd-bearing message. Rights
        // must remain attached to the latter's first byte rather than being
        // stolen by the first receive.
        let prefix = b"plain";
        if call(
            Syscall::SocketSend.raw(),
            a3(fd0, prefix.as_ptr() as u64, prefix.len() as u64, 0),
        ) != Some(prefix.len() as i64)
        {
            return Err("ordinary prefix send failed");
        }

        // The fd we pass: an independent nonblocking socket.
        // systemd hands dbus-broker its activation listener in exactly this
        // shape. SCM_RIGHTS duplicates the open file description, so Linux
        // preserves O_NONBLOCK on the descriptor installed by recvmsg.
        let passed_fd = call(
            Syscall::SocketOpen.raw(),
            a2(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0),
        )
        .ok_or("nonblocking socket status")? as i32;
        if passed_fd < 0 {
            return Err("nonblocking socket setup failed");
        }

        // sendmsg with an SCM_RIGHTS cmsg carrying `passed_fd`.
        let payload = b"fd";
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        // cmsghdr(16) + one int fd(4), padded to 8 → 24 bytes of control.
        let mut ctrl = [0u8; 24];
        let cmsg_len = (16 + 4) as u64;
        ctrl[0..8].copy_from_slice(&cmsg_len.to_le_bytes());
        ctrl[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
        ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        ctrl[16..20].copy_from_slice(&passed_fd.to_le_bytes());
        let mut smsg = [0u8; 56];
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&(24u64).to_le_bytes());
        let sent = call(
            Syscall::SocketSendMsg.raw(),
            a2(fd0, smsg.as_ptr() as u64, 0),
        )
        .ok_or("sendmsg status")?;
        if sent != payload.len() as i64 {
            return Err("sendmsg(SCM_RIGHTS) did not return the payload byte count");
        }

        let mut prefix_out = [0u8; 5];
        if call(
            Syscall::SocketRecv.raw(),
            a3(
                fd1,
                prefix_out.as_mut_ptr() as u64,
                prefix_out.len() as u64,
                0,
            ),
        ) != Some(prefix.len() as i64)
            || &prefix_out != prefix
        {
            return Err("ordinary prefix receive failed");
        }

        // recvmsg the other half with a control buffer.
        let mut dst = [0u8; 16];
        let mut riov = [0u8; 16];
        riov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut rctrl = [0u8; 64];
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&(rctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&(rctrl.len() as u64).to_ne_bytes());
        let n = call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd1, rmsg.as_ptr() as u64, 0),
        )
        .ok_or("recvmsg status")?;
        if n != payload.len() as i64 {
            return Err("recvmsg() did not return the sent byte count");
        }
        let ctrllen = u64::from_ne_bytes([
            rmsg[40], rmsg[41], rmsg[42], rmsg[43], rmsg[44], rmsg[45], rmsg[46], rmsg[47],
        ]) as usize;
        if ctrllen < 16 + 4 {
            return Err("recvmsg() did not attach an SCM_RIGHTS cmsg");
        }
        let level = i32::from_le_bytes([rctrl[8], rctrl[9], rctrl[10], rctrl[11]]);
        let ctype = i32::from_le_bytes([rctrl[12], rctrl[13], rctrl[14], rctrl[15]]);
        if level != SOL_SOCKET as i32 || ctype != SCM_RIGHTS {
            return Err("recvmsg cmsg was not SOL_SOCKET/SCM_RIGHTS");
        }
        let new_fd = i32::from_le_bytes([rctrl[16], rctrl[17], rctrl[18], rctrl[19]]);
        if new_fd < 0 {
            return Err("SCM_RIGHTS did not install a valid fd");
        }
        // The received fd is a distinct number, and closeable.
        if new_fd as u64 == fd1 {
            return Err("SCM_RIGHTS installed fd collided with the receiving fd");
        }
        let installed_status = fd::with_table(FAKE_TASK, |table| {
            table.get(new_fd as u32).map(|entry| entry.status_flags)
        })
        .flatten()
        .ok_or("received SCM_RIGHTS fd was absent from the fd table")?;
        if installed_status & O_NONBLOCK as u32 == 0 {
            return Err("SCM_RIGHTS receiver fd lost its O_NONBLOCK status");
        }
        let received_status = call(Syscall::Fcntl.raw(), a2(new_fd as u64, F_GETFL, 0))
            .ok_or("F_GETFL on received SCM_RIGHTS fd failed")?;
        if received_status & O_NONBLOCK == 0 {
            return Err("SCM_RIGHTS did not preserve O_NONBLOCK");
        }
        let _ = call(Syscall::Close.raw(), a0(new_fd as u64));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_scm_rights_fd_passing);

/// Send 8 KiB chunks into `fd`'s stream ring until it reports EAGAIN, asserting
/// the non-blocking full-ring contract along the way: every return is either a
/// positive accepted-byte count or EAGAIN — NEVER a bogus 0 for a non-empty
/// buffer. The pre-fix full-ring path returned ok(0), which correct clients
/// (sd-bus/dbus-broker) mis-handle as no-progress or a broken stream. Returns
/// the total bytes the ring accepted before it filled.
fn fill_stream_ring_until_eagain(fd: u64) -> Result<i64, &'static str> {
    let chunk = alloc::vec![0x5au8; 8192];
    let mut total: i64 = 0;
    for _ in 0..256 {
        let r = call(
            Syscall::SocketSend.raw(),
            a3(fd, chunk.as_ptr() as u64, chunk.len() as u64, 0),
        )
        .ok_or("fill send status")?;
        if r == EAGAIN {
            return Ok(total);
        }
        if r <= 0 {
            return Err("full-ring send returned a non-positive value other than EAGAIN");
        }
        total += r;
    }
    Err("stream ring never reported EAGAIN under continuous sending")
}

/// A non-blocking `send()` on a FULL AF_UNIX stream ring reports EAGAIN and
/// recovers once the peer drains — it must never return a bogus 0-byte
/// "success". Returning 0 for a non-empty buffer is not a value Linux send(2)
/// ever produces; it made correct clients busy-loop or treat the stream as
/// broken (a candidate for logind's "Connection reset by peer" when it asks
/// systemd to StartTransientUnit the session scope over the system bus).
fn smoke_abi_socket_send_full_ring_reports_eagain() -> TestResult {
    with_setup(|| {
        let (fd0, fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let accepted = fill_stream_ring_until_eagain(fd0)?;
        if accepted <= 0 {
            return Err("ring accepted no bytes before EAGAIN");
        }
        // Drain one chunk on the peer; the sender must then make progress.
        let mut sink = alloc::vec![0u8; 8192];
        let got = call(
            Syscall::SocketRecv.raw(),
            a3(fd1, sink.as_mut_ptr() as u64, sink.len() as u64, 0),
        )
        .ok_or("drain recv status")?;
        if got <= 0 {
            return Err("draining the peer returned no bytes");
        }
        let resumed = call(
            Syscall::SocketSend.raw(),
            a3(fd0, sink.as_ptr() as u64, 1, 0),
        )
        .ok_or("post-drain send status")?;
        if resumed <= 0 {
            return Err("send did not resume after the peer freed ring space");
        }
        let _ = call(Syscall::Close.raw(), a0(fd0));
        let _ = call(Syscall::Close.raw(), a0(fd1));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_send_full_ring_reports_eagain
);

/// The non-fd `sendmsg()` path shares the full-ring contract: EAGAIN, not 0.
fn smoke_abi_socket_sendmsg_full_ring_reports_eagain() -> TestResult {
    with_setup(|| {
        let (fd0, _fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        fill_stream_ring_until_eagain(fd0)?;
        let payload = b"x";
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let mut smsg = [0u8; 56];
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        let r = call(
            Syscall::SocketSendMsg.raw(),
            a2(fd0, smsg.as_ptr() as u64, 0),
        )
        .ok_or("full-ring sendmsg status")?;
        if r != EAGAIN {
            return Err("sendmsg on a full ring did not report EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sendmsg_full_ring_reports_eagain
);

/// A non-blocking `sendmmsg()` whose first message cannot make progress must
/// return EAGAIN, not a successful zero-message count.  The nested sendmsg
/// handler cannot itself rewind the outer syscall; sendmmsg owns that decision.
fn smoke_abi_socket_sendmmsg_full_ring_reports_eagain() -> TestResult {
    with_setup(|| {
        let (fd0, _fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        fill_stream_ring_until_eagain(fd0)?;

        let payload = b"x";
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let mut mmsg = [0u8; 64];
        mmsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        mmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());

        let r = call(
            Syscall::Sendmmsg.raw(),
            a3(fd0, mmsg.as_mut_ptr() as u64, 1, 0),
        )
        .ok_or("full-ring sendmmsg status")?;
        if r != EAGAIN {
            return Err("sendmmsg on a full non-blocking ring did not report EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sendmmsg_full_ring_reports_eagain
);

fn smoke_abi_socket_sendmmsg_exact_errors() -> TestResult {
    with_setup(|| {
        // Native-only flag validation and descriptor resolution occur even for
        // a zero-length batch, before the mmsghdr pointer is considered.
        if call(
            Syscall::Sendmmsg.raw(),
            a3(BAD_FD, BAD_USER_PTR, 0, MSG_CMSG_COMPAT),
        ) != Some(EINVAL)
        {
            return Err("sendmmsg compat flag did not precede fd lookup");
        }
        if call(Syscall::Sendmmsg.raw(), a3(BAD_FD, BAD_USER_PTR, 0, 0)) != Some(EBADF) {
            return Err("sendmmsg vlen=0 on a bad fd did not return EBADF");
        }
        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let non_socket = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        if call(Syscall::Sendmmsg.raw(), a3(non_socket, BAD_USER_PTR, 0, 0)) != Some(ENOTSOCK_ERR) {
            return Err("sendmmsg vlen=0 on a pipe did not return ENOTSOCK");
        }

        let (tx, _rx) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        if call(Syscall::Sendmmsg.raw(), a3(tx, BAD_USER_PTR, 0, 0)) != Some(0) {
            return Err("sendmmsg valid fd/vlen=0 touched the message vector");
        }
        if call(Syscall::Sendmmsg.raw(), a3(tx, BAD_USER_PTR, 1, 0)) != Some(EFAULT) {
            return Err("sendmmsg discarded its first-message EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sendmmsg_exact_errors);

fn smoke_abi_socket_recvmmsg_exact_errors() -> TestResult {
    with_setup(|| {
        // Native-only flag validation and timeout resolution occur before
        // descriptor lookup, and descriptor lookup occurs before touching the
        // message vector.
        if call(
            Syscall::Recvmmsg.raw(),
            a4(BAD_FD, BAD_USER_PTR, 0, MSG_CMSG_COMPAT, BAD_USER_PTR),
        ) != Some(EINVAL)
        {
            return Err("recvmmsg compat flag did not precede timeout and fd lookup");
        }

        // A faulting timeout returns -EFAULT before descriptor resolution.
        if call(
            Syscall::Recvmmsg.raw(),
            a4(BAD_FD, BAD_USER_PTR, 0, 0, BAD_USER_PTR),
        ) != Some(EFAULT)
        {
            return Err("recvmmsg faulting timeout did not return EFAULT before fd lookup");
        }

        // An invalid timespec (tv_nsec < 0 or >= 1e9, or tv_sec < 0) returns -EINVAL before fd lookup.
        let bad_nsec: [i64; 2] = [0, 1_000_000_000];
        if call(
            Syscall::Recvmmsg.raw(),
            a4(BAD_FD, BAD_USER_PTR, 0, 0, bad_nsec.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("recvmmsg invalid tv_nsec did not return EINVAL before fd lookup");
        }
        let bad_sec: [i64; 2] = [-1, 0];
        if call(
            Syscall::Recvmmsg.raw(),
            a4(BAD_FD, BAD_USER_PTR, 0, 0, bad_sec.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("recvmmsg negative tv_sec did not return EINVAL before fd lookup");
        }

        // Descriptor lookup occurs after timeout checks: bad fd -> EBADF, non-socket -> ENOTSOCK.
        if call(Syscall::Recvmmsg.raw(), a4(BAD_FD, BAD_USER_PTR, 0, 0, 0)) != Some(EBADF) {
            return Err("recvmmsg vlen=0 on a bad fd did not return EBADF");
        }

        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let non_socket = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        if call(
            Syscall::Recvmmsg.raw(),
            a4(non_socket, BAD_USER_PTR, 0, 0, 0),
        ) != Some(ENOTSOCK_ERR)
        {
            return Err("recvmmsg vlen=0 on a pipe did not return ENOTSOCK");
        }

        // On a valid non-blocking socket:
        let (_tx, rx) = make_pair(SOCK_DGRAM | SOCK_NONBLOCK)?;
        // vlen=0 returns 0 without touching mmsg_ptr:
        if call(Syscall::Recvmmsg.raw(), a4(rx, BAD_USER_PTR, 0, 0, 0)) != Some(0) {
            return Err("recvmmsg vlen=0 on a valid socket touched mmsg_ptr");
        }

        // vlen=1 with bad mmsg_ptr returns EFAULT:
        if call(Syscall::Recvmmsg.raw(), a4(rx, BAD_USER_PTR, 1, 0, 0)) != Some(EFAULT) {
            return Err("recvmmsg with bad mmsg_ptr did not return EFAULT");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_recvmmsg_exact_errors);

fn smoke_abi_socket_recvmmsg_batched_roundtrip() -> TestResult {
    with_setup(|| {
        let (tx, rx) = make_pair(SOCK_DGRAM | SOCK_NONBLOCK)?;
        let first = b"first datagram";
        let second = b"second datagram payload";

        // Send two datagrams via sendmmsg
        let mut send_iov = [0u8; 32];
        send_iov[0..8].copy_from_slice(&(first.as_ptr() as u64).to_ne_bytes());
        send_iov[8..16].copy_from_slice(&(first.len() as u64).to_ne_bytes());
        send_iov[16..24].copy_from_slice(&(second.as_ptr() as u64).to_ne_bytes());
        send_iov[24..32].copy_from_slice(&(second.len() as u64).to_ne_bytes());

        let mut send_batch = [0u8; 128];
        send_batch[16..24].copy_from_slice(&(send_iov.as_ptr() as u64).to_ne_bytes());
        send_batch[24..32].copy_from_slice(&1u64.to_ne_bytes());
        send_batch[64 + 16..64 + 24]
            .copy_from_slice(&(send_iov.as_ptr() as u64 + 16).to_ne_bytes());
        send_batch[64 + 24..64 + 32].copy_from_slice(&1u64.to_ne_bytes());

        if call(
            Syscall::Sendmmsg.raw(),
            a3(tx, send_batch.as_mut_ptr() as u64, 2, 0),
        ) != Some(2)
        {
            return Err("sendmmsg failed to send 2 datagrams");
        }

        // Now receive both datagrams via recvmmsg
        let mut recv_buf1 = [0u8; 32];
        let mut recv_buf2 = [0u8; 32];
        let mut recv_iov = [0u8; 32];
        recv_iov[0..8].copy_from_slice(&(recv_buf1.as_mut_ptr() as u64).to_ne_bytes());
        recv_iov[8..16].copy_from_slice(&(recv_buf1.len() as u64).to_ne_bytes());
        recv_iov[16..24].copy_from_slice(&(recv_buf2.as_mut_ptr() as u64).to_ne_bytes());
        recv_iov[24..32].copy_from_slice(&(recv_buf2.len() as u64).to_ne_bytes());

        let mut recv_batch = [0u8; 128];
        recv_batch[16..24].copy_from_slice(&(recv_iov.as_ptr() as u64).to_ne_bytes());
        recv_batch[24..32].copy_from_slice(&1u64.to_ne_bytes());
        recv_batch[64 + 16..64 + 24]
            .copy_from_slice(&(recv_iov.as_ptr() as u64 + 16).to_ne_bytes());
        recv_batch[64 + 24..64 + 32].copy_from_slice(&1u64.to_ne_bytes());

        if call(
            Syscall::Recvmmsg.raw(),
            a4(rx, recv_batch.as_mut_ptr() as u64, 2, 0, 0),
        ) != Some(2)
        {
            return Err("recvmmsg failed to receive 2 datagrams");
        }

        let first_len = u32::from_ne_bytes(recv_batch[56..60].try_into().unwrap());
        let second_len = u32::from_ne_bytes(recv_batch[64 + 56..64 + 60].try_into().unwrap());
        if first_len as usize != first.len() || &recv_buf1[..first.len()] != first {
            return Err("recvmmsg first message payload or msg_len mismatch");
        }
        if second_len as usize != second.len() || &recv_buf2[..second.len()] != second {
            return Err("recvmmsg second message payload or msg_len mismatch");
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_recvmmsg_batched_roundtrip
);

/// `do_recvmmsg`: an error after a message was received does not take that away.
/// It is what the next receive returns, or `SO_ERROR`, and it takes no message.
fn smoke_abi_socket_recvmmsg_keeps_a_later_error() -> TestResult {
    const SO_ERROR: u64 = 4;
    with_setup(|| {
        let (tx, rx) = make_pair(SOCK_DGRAM | SOCK_NONBLOCK)?;
        let mut buf = [0u8; 1];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        // The second message has more iovecs than UIO_MAXIOV.
        let mut batch = [0u8; 128];
        for (at, iovlen) in [(0, 1u64), (64, 1025)] {
            batch[at + 16..at + 24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            batch[at + 24..at + 32].copy_from_slice(&iovlen.to_ne_bytes());
        }
        let batch = batch.as_mut_ptr() as u64;
        let receive = |vlen: u64| call(Syscall::Recvmmsg.raw(), a4(rx, batch, vlen, 0, 0));
        for round in 0..3 {
            for byte in [b"a", b"b"] {
                if call(
                    Syscall::SocketSend.raw(),
                    a3(tx, byte.as_ptr() as u64, 1, 0),
                ) != Some(1)
                {
                    return Err("a datagram was not sent");
                }
            }
            if receive(2) != Some(1) {
                return Err("recvmmsg did not stop at a bad message");
            }
            let kept = match round {
                0 => receive(1),
                1 => call(Syscall::SocketRecvMsg.raw(), a2(rx, batch, 0)),
                _ => Some(-i64::from(sockopt_get_int(rx, SOL_SOCKET, SO_ERROR)?)),
            };
            if kept != Some(EMSGSIZE_ERR) {
                return Err("the error after a received message was lost");
            }
            if receive(1) != Some(1) || receive(1) != Some(EAGAIN) {
                return Err("the message after an error is not received once");
            }
        }
        sockopt_close(&[tx, rx]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_recvmmsg_keeps_a_later_error
);

fn smoke_abi_socket_sendmmsg_partial_prefix() -> TestResult {
    with_setup(|| {
        let (tx, rx) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let first = b"first";
        let mut iov = [0u8; 32];
        iov[0..8].copy_from_slice(&(first.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(first.len() as u64).to_ne_bytes());
        iov[16..24].copy_from_slice(&BAD_USER_PTR.to_ne_bytes());
        iov[24..32].copy_from_slice(&1u64.to_ne_bytes());

        let mut batch = [0u8; 128];
        batch[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        batch[24..32].copy_from_slice(&1u64.to_ne_bytes());
        batch[64 + 16..64 + 24].copy_from_slice(&(iov.as_ptr() as u64 + 16).to_ne_bytes());
        batch[64 + 24..64 + 32].copy_from_slice(&1u64.to_ne_bytes());

        if call(
            Syscall::Sendmmsg.raw(),
            a3(tx, batch.as_mut_ptr() as u64, 2, 0),
        ) != Some(1)
        {
            return Err("sendmmsg did not return its transmitted prefix");
        }
        let first_len = u32::from_ne_bytes(batch[56..60].try_into().unwrap());
        if first_len as usize != first.len() {
            return Err("sendmmsg did not write the first message length");
        }
        if batch[64 + 56..64 + 60] != [0u8; 4] {
            return Err("sendmmsg wrote msg_len for the failing message");
        }
        let mut received = [0u8; 16];
        if call(
            Syscall::SocketRecv.raw(),
            a3(
                rx,
                received.as_mut_ptr() as u64,
                received.len() as u64,
                MSG_DONTWAIT,
            ),
        ) != Some(first.len() as i64)
            || &received[..first.len()] != first
        {
            return Err("sendmmsg partial batch did not publish exactly its prefix");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sendmmsg_partial_prefix
);

/// An fd-passing `sendmsg()` (SCM_RIGHTS) on a FULL ring must report EAGAIN and
/// must NOT swallow the descriptor: after the peer drains, the retried send
/// delivers the fd intact. The pre-fix path returned Ok(0) here AND dropped the
/// fd batch on the floor — precisely the shape that breaks the logind→systemd
/// scope-creation handshake and any AF_UNIX fd-passing under back-pressure.
fn smoke_abi_socket_sendmsg_fd_full_ring_eagain_preserves_fd() -> TestResult {
    with_setup(|| {
        let (fd0, fd1) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        fill_stream_ring_until_eagain(fd0)?;

        // Build an fd-passing sendmsg: one payload byte + one SCM_RIGHTS fd.
        let passed_fd = call(
            Syscall::SocketOpen.raw(),
            a2(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0),
        )
        .ok_or("passed fd status")? as i32;
        if passed_fd < 0 {
            return Err("passed-fd socket setup failed");
        }
        let payload = b"x";
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 24];
        ctrl[0..8].copy_from_slice(&((16 + 4) as u64).to_le_bytes());
        ctrl[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
        ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        ctrl[16..20].copy_from_slice(&passed_fd.to_le_bytes());
        let mut smsg = [0u8; 56];
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&24u64.to_le_bytes());

        // Full ring: the fd-passing sendmsg must report EAGAIN, not 0.
        let blocked = call(
            Syscall::SocketSendMsg.raw(),
            a2(fd0, smsg.as_ptr() as u64, 0),
        )
        .ok_or("full-ring fd sendmsg status")?;
        if blocked != EAGAIN {
            return Err("fd-passing sendmsg on a full ring did not report EAGAIN");
        }

        // Drain the peer completely so the ring has room again.
        let mut sink = alloc::vec![0u8; 8192];
        for _ in 0..256 {
            let got = call(
                Syscall::SocketRecv.raw(),
                a3(fd1, sink.as_mut_ptr() as u64, sink.len() as u64, 0),
            )
            .ok_or("drain recv status")?;
            if got == EAGAIN || got == 0 {
                break;
            }
            if got < 0 {
                return Err("drain recv error");
            }
        }

        // Retry the SAME message — now it succeeds and still carries the fd.
        let sent = call(
            Syscall::SocketSendMsg.raw(),
            a2(fd0, smsg.as_ptr() as u64, 0),
        )
        .ok_or("retry fd sendmsg status")?;
        if sent != payload.len() as i64 {
            return Err("fd sendmsg did not succeed after the ring drained");
        }

        // recvmsg on the peer must install a fresh, distinct fd — proving the
        // descriptor was NOT dropped by the EAGAIN'd first attempt.
        let mut dst = [0u8; 16];
        let mut riov = [0u8; 16];
        riov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut rctrl = [0u8; 64];
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&(rctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&(rctrl.len() as u64).to_ne_bytes());
        let n = call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd1, rmsg.as_ptr() as u64, 0),
        )
        .ok_or("recvmsg status")?;
        if n != payload.len() as i64 {
            return Err("recvmsg did not return the retried payload byte count");
        }
        let ctrllen = u64::from_ne_bytes([
            rmsg[40], rmsg[41], rmsg[42], rmsg[43], rmsg[44], rmsg[45], rmsg[46], rmsg[47],
        ]) as usize;
        if ctrllen < 16 + 4 {
            return Err("SCM_RIGHTS fd was lost across the EAGAIN/retry");
        }
        let ctype = i32::from_le_bytes([rctrl[12], rctrl[13], rctrl[14], rctrl[15]]);
        if ctype != SCM_RIGHTS {
            return Err("received cmsg was not SCM_RIGHTS after retry");
        }
        let new_fd = i32::from_le_bytes([rctrl[16], rctrl[17], rctrl[18], rctrl[19]]);
        if new_fd < 0 || new_fd as u64 == fd1 {
            return Err("SCM_RIGHTS did not install a valid distinct fd after retry");
        }
        let _ = call(Syscall::Close.raw(), a0(new_fd as u64));
        let _ = call(Syscall::Close.raw(), a0(passed_fd as u64));
        let _ = call(Syscall::Close.raw(), a0(fd0));
        let _ = call(Syscall::Close.raw(), a0(fd1));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sendmsg_fd_full_ring_eagain_preserves_fd
);

/// AF_UNIX datagrams carry SCM_RIGHTS too. This exercises the complete syscall
/// path used by sd_notify FDSTORE: sendmsg parses the control record, the
/// datagram queue preserves it with the payload, recvmsg installs a fresh
/// receiver fd, and the returned cmsghdr names that new fd.
fn smoke_abi_socket_dgram_scm_rights_fd_passing() -> TestResult {
    with_setup(|| {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = abstract_sockaddr(b"narf-dgram-scm-rights");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("AF_UNIX datagram receiver bind failed");
        }
        // PID 1 enables SO_PASSCRED on its notify socket: the received
        // credentials identify which service sent READY=/FDSTORE=.
        let on = 1u32.to_ne_bytes();
        if call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: rx,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: on.as_ptr() as u64,
                arg4: on.len() as u64,
                arg5: 0,
            },
        ) != Some(0)
        {
            return Err("enabling SO_PASSCRED on datagram receiver failed");
        }
        let tx = open_unix(SOCK_DGRAM)?;

        // Supply a real, independently open descriptor as SCM_RIGHTS data.
        let mut pair = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, pair.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("passed-fd socketpair setup failed");
        }
        let passed_fd = i32::from_ne_bytes([pair[0], pair[1], pair[2], pair[3]]);

        let payload = b"FDSTORE=1";
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 24];
        ctrl[0..8].copy_from_slice(&(20u64).to_ne_bytes()); // cmsghdr + one fd
        ctrl[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
        ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        ctrl[16..20].copy_from_slice(&passed_fd.to_ne_bytes());
        let mut smsg = [0u8; 56];
        smsg[0..8].copy_from_slice(&(addr.as_ptr() as u64).to_ne_bytes());
        smsg[8..16].copy_from_slice(&alen.to_ne_bytes());
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, smsg.as_ptr() as u64, 0),
        ) != Some(payload.len() as i64)
        {
            return Err("dgram sendmsg(SCM_RIGHTS) did not send its payload");
        }

        let mut dst = [0u8; 32];
        let mut riov = [0u8; 16];
        riov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut rctrl = [0u8; 64];
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&(rctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&(rctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(rx, rmsg.as_ptr() as u64, 0),
        ) != Some(payload.len() as i64)
            || &dst[..payload.len()] != payload
        {
            return Err("dgram recvmsg did not receive the FDSTORE datagram");
        }
        let ctrllen = u64::from_ne_bytes(rmsg[40..48].try_into().unwrap()) as usize;
        if ctrllen < 56 {
            return Err("dgram recvmsg did not return rights and credentials");
        }
        // Linux's common SCM receive path emits credentials before rights.
        let cred_level = i32::from_ne_bytes(rctrl[8..12].try_into().unwrap());
        let cred_type = i32::from_ne_bytes(rctrl[12..16].try_into().unwrap());
        let cred_pid = u32::from_ne_bytes(rctrl[16..20].try_into().unwrap());
        let sender_pid = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid")? as u32;
        if cred_level != SOL_SOCKET as i32 || cred_type != SCM_CREDENTIALS || cred_pid != sender_pid
        {
            return Err("dgram SCM_CREDENTIALS did not name the sender");
        }
        // Credentials consume CMSG_SPACE(12)=32 bytes; the rights record follows.
        let level = i32::from_ne_bytes(rctrl[40..44].try_into().unwrap());
        let ctype = i32::from_ne_bytes(rctrl[44..48].try_into().unwrap());
        if level != SOL_SOCKET as i32 || ctype != SCM_RIGHTS {
            return Err("dgram recvmsg returned the wrong ancillary record");
        }
        let received_fd = i32::from_ne_bytes(rctrl[48..52].try_into().unwrap());
        if received_fd < 0 || received_fd as u64 == rx {
            return Err("dgram recvmsg did not install a distinct receiver fd");
        }
        if call(Syscall::Close.raw(), a0(received_fd as u64)) != Some(0) {
            return Err("dgram SCM_RIGHTS fd was not usable by the receiver");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_scm_rights_fd_passing
);

/// A faulting receive control buffer must not leak the descriptor slot that
/// SCM_RIGHTS tentatively allocated before copying the integer to userspace.
fn smoke_abi_socket_recvmsg_bad_control_rolls_back_rights_fd() -> TestResult {
    with_setup(|| {
        let (tx, rx) = open_unix_pair(SOCK_DGRAM)?;
        let (passed_fd, hole_fd) = open_unix_pair(SOCK_STREAM)?;
        if call(Syscall::Close.raw(), a0(hole_fd)) != Some(0) {
            return Err("failed to prepare receiver fd-table hole");
        }

        let payload = [0x33u8];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        let mut control = [0u8; 24];
        control[0..8].copy_from_slice(&20u64.to_ne_bytes());
        control[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
        control[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        control[16..20].copy_from_slice(&(passed_fd as i32).to_ne_bytes());
        let mut smsg = [0u8; 56];
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, smsg.as_ptr() as u64, 0),
        ) != Some(1)
        {
            return Err("SCM_RIGHTS setup send failed");
        }

        let mut byte = [0u8; 1];
        let mut riov = [0u8; 16];
        riov[0..8].copy_from_slice(&(byte.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&BAD_USER_PTR.to_ne_bytes());
        rmsg[40..48].copy_from_slice(&24u64.to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(rx, rmsg.as_mut_ptr() as u64, 0),
        ) != Some(1)
        {
            return Err("recvmsg with bad control pointer lost the payload");
        }
        let replacement = open_unix_stream()?;
        if replacement != hole_fd {
            return Err("bad control pointer leaked the installed SCM_RIGHTS fd slot");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_recvmsg_bad_control_rolls_back_rights_fd
);

/// A CONNECTED AF_UNIX `SOCK_DGRAM` socketpair must carry SCM_RIGHTS on a
/// `sendmsg` that supplies NO destination address — it delivers over the
/// pair's crossed rings, not the address registry.
///
/// This is the exact shape of systemd's `netns_storage_socket`: for a
/// `PrivateNetwork=` service the executor `unshare(CLONE_NEWNET)`s, opens
/// `/proc/self/ns/net`, and `sendmsg`s that fd (SCM_RIGHTS, no `msg_name`)
/// over a `SOCK_DGRAM` socketpair to stash the netns for reuse. The datagram
/// SCM_RIGHTS send used to route through the address-registry dispatcher,
/// which has no destination for a connected pair and returned -ENOTCONN — so
/// the executor exited EXIT_NETWORK and every locale1/PrivateNetwork service
/// (and, transitively, the KDE greeter's `kwin_wayland --locale1`) failed to
/// start. A connected pair must instead take the connected packet sender.
fn smoke_abi_socket_dgram_socketpair_scm_rights_no_addr() -> TestResult {
    with_setup(|| {
        // The transport: a connected SOCK_DGRAM socketpair (sv[0]=tx, sv[1]=rx).
        let mut sp = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_DGRAM, 0, sp.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("socketpair(AF_UNIX, SOCK_DGRAM) setup failed");
        }
        let tx = i32::from_ne_bytes([sp[0], sp[1], sp[2], sp[3]]) as u64;
        let rx = i32::from_ne_bytes([sp[4], sp[5], sp[6], sp[7]]) as u64;

        // A real, independent descriptor to pass as SCM_RIGHTS data.
        let mut pass = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, pass.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("passed-fd socketpair setup failed");
        }
        let passed_fd = i32::from_ne_bytes([pass[0], pass[1], pass[2], pass[3]]);

        // sendmsg with an SCM_RIGHTS cmsg and NO destination address
        // (msg_name = NULL, msg_namelen = 0) — the connected-pair case.
        let payload = b"NETNS";
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 24];
        ctrl[0..8].copy_from_slice(&(20u64).to_ne_bytes()); // cmsghdr + one fd
        ctrl[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
        ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        ctrl[16..20].copy_from_slice(&passed_fd.to_ne_bytes());
        let mut smsg = [0u8; 56];
        // msg_name (0) + msg_namelen (0) left zero: a connected send.
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, smsg.as_ptr() as u64, 0),
        ) != Some(payload.len() as i64)
        {
            return Err("connected-socketpair dgram sendmsg(SCM_RIGHTS, no addr) failed");
        }

        // recvmsg the datagram + its rights on the other half.
        let mut dst = [0u8; 32];
        let mut riov = [0u8; 16];
        riov[0..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..16].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut rctrl = [0u8; 64];
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&(rctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&(rctrl.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(rx, rmsg.as_ptr() as u64, 0),
        ) != Some(payload.len() as i64)
            || &dst[..payload.len()] != payload
        {
            return Err("connected-socketpair dgram recvmsg lost the datagram");
        }
        let level = i32::from_ne_bytes(rctrl[8..12].try_into().unwrap());
        let ctype = i32::from_ne_bytes(rctrl[12..16].try_into().unwrap());
        if level != SOL_SOCKET as i32 || ctype != SCM_RIGHTS {
            return Err("connected-socketpair dgram recvmsg lost the SCM_RIGHTS record");
        }
        let received_fd = i32::from_ne_bytes(rctrl[16..20].try_into().unwrap());
        if received_fd < 0 || received_fd as u64 == rx || received_fd as u64 == tx {
            return Err("connected-socketpair dgram recvmsg did not install a distinct fd");
        }
        if call(Syscall::Close.raw(), a0(received_fd as u64)) != Some(0) {
            return Err("passed fd was not usable by the receiver");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_socketpair_scm_rights_no_addr
);

/// Companion to the SCM_RIGHTS case: a plain (no ancillary) datagram on a
/// connected `SOCK_DGRAM` socketpair with no destination address must also
/// deliver over the crossed rings rather than answering -ENOTCONN. Pins that
/// the connected-datagram send path is reached for the ordinary case too, not
/// only when a control message forces the fd-passing branch.
fn smoke_abi_socket_dgram_socketpair_plain_no_addr() -> TestResult {
    with_setup(|| {
        let mut sp = [0u8; 8];
        if call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_DGRAM, 0, sp.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("socketpair(AF_UNIX, SOCK_DGRAM) setup failed");
        }
        let tx = i32::from_ne_bytes([sp[0], sp[1], sp[2], sp[3]]) as u64;
        let rx = i32::from_ne_bytes([sp[4], sp[5], sp[6], sp[7]]) as u64;
        let msg = b"READY=1";
        // send(2) with no address on the connected pair.
        if call(
            Syscall::SocketSend.raw(),
            a3(tx, msg.as_ptr() as u64, msg.len() as u64, 0),
        ) != Some(msg.len() as i64)
        {
            return Err("connected-socketpair dgram send(no addr) failed");
        }
        let mut dst = [0u8; 16];
        match call(
            Syscall::SocketRecv.raw(),
            a3(rx, dst.as_mut_ptr() as u64, dst.len() as u64, 0),
        ) {
            Some(n) if n == msg.len() as i64 && &dst[..msg.len()] == msg => Ok(()),
            _ => Err("connected-socketpair dgram recv did not get the datagram"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dgram_socketpair_plain_no_addr
);

/// Closing a duplicated listener fd must not unbind the listener while the
/// original fd remains open (dbus-broker receives its listener this way).
fn smoke_abi_socket_dup_listener_close_keeps_binding() -> TestResult {
    with_setup(|| {
        let listener = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-dup-listener");
        if call(
            Syscall::SocketBind.raw(),
            a2(listener, addr.as_ptr() as u64, alen),
        ) != Some(0)
            || call(Syscall::SocketListen.raw(), a1(listener, 16)) != Some(0)
        {
            return Err("listener setup failed");
        }
        let duplicate =
            call(Syscall::Fcntl.raw(), a2(listener, F_DUPFD_CLOEXEC, 20)).ok_or("fcntl status")?;
        if duplicate < 0 || call(Syscall::Close.raw(), a0(duplicate as u64)) != Some(0) {
            return Err("listener duplicate/close failed");
        }
        let client = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(client, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("closing duplicate unbound the live listener");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_dup_listener_close_keeps_binding
);

// ───────────────────────────── AF_NETLINK ─────────────────────────────
//
// systemd-udevd / systemd-networkd open AF_NETLINK sockets: NETLINK_ROUTE
// (protocol 0) for the RTM_GETLINK / RTM_GETADDR interface+address dump, and
// NETLINK_KOBJECT_UEVENT (protocol 15) to monitor device hotplug uevents.

const AF_NETLINK: u64 = 16;
const SOCK_RAW: u64 = 3;
const NETLINK_ROUTE: u64 = 0;
const NETLINK_KOBJECT_UEVENT: u64 = 15;
const SOL_NETLINK: u64 = 270;
const NETLINK_ADD_MEMBERSHIP: u64 = 1;
const NETLINK_PKTINFO: u64 = 3;
const NETLINK_EXT_ACK: u64 = 11;
const NETLINK_LIST_MEMBERSHIPS: u64 = 9;
const SIOCINQ: u64 = 0x541B;
/// rtnetlink message types (rtnetlink.h).
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;
const RTM_NEWQDISC: u16 = 36;
const RTM_GETQDISC: u16 = 38;
const RTM_GETTFILTER: u16 = 46;
/// netlink control message types (netlink.h).
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const NLMSG_HDRLEN: usize = 16;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
/// `NLM_F_REQUEST | NLM_F_DUMP` — the flags a dump request carries.
const NLM_F_REQUEST_DUMP: u16 = 0x01 | (0x100 | 0x200);

/// Open an `AF_NETLINK` socket of the given protocol, returning its fd.
fn open_netlink(protocol: u64) -> Result<u64, &'static str> {
    match call(
        Syscall::SocketOpen.raw(),
        a2(AF_NETLINK, SOCK_RAW, protocol),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_NETLINK) did not return a valid fd"),
    }
}

/// Build a `sockaddr_nl`: family(u16) pad(u16) pid(u32) groups(u32) = 12 bytes.
fn netlink_sockaddr(groups: u32) -> ([u8; 12], u64) {
    let mut buf = [0u8; 12];
    buf[0..2].copy_from_slice(&(AF_NETLINK as u16).to_le_bytes());
    buf[8..12].copy_from_slice(&groups.to_le_bytes());
    (buf, 12)
}

fn netlink_sockaddr_port(portid: u32) -> ([u8; 12], u64) {
    let mut buf = [0u8; 12];
    buf[0..2].copy_from_slice(&(AF_NETLINK as u16).to_le_bytes());
    buf[4..8].copy_from_slice(&portid.to_ne_bytes());
    (buf, 12)
}

/// Build a `struct nlmsghdr` dump request: len(16) type flags(REQUEST|DUMP)
/// seq pid. It has no family header, so `rtnetlink_rcv_msg` ignores it
/// (`nlmsg_len(nlh) < sizeof(struct rtgenmsg)` returns 0); rtnetlink tests use
/// `rtnl_dump_request`, which carries the one-byte `struct rtgenmsg`.
fn nlmsg_request(msg_type: u16, seq: u32) -> [u8; NLMSG_HDRLEN] {
    let mut b = [0u8; NLMSG_HDRLEN];
    b[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32).to_le_bytes());
    b[4..6].copy_from_slice(&msg_type.to_le_bytes());
    b[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_le_bytes());
    b[8..12].copy_from_slice(&seq.to_le_bytes());
    // pid = 0 (unbound); the kernel echoes it back.
    b
}

/// Read the `nlmsg_type` field (offset 4) of a framed netlink message.
fn nlmsg_type_of(msg: &[u8]) -> u16 {
    u16::from_le_bytes([msg[4], msg[5]])
}

/// sendto(fd, buf, len, 0, NULL, 0).
fn netlink_send(fd: u64, buf: &[u8]) -> Option<i64> {
    let mut args = a3(fd, buf.as_ptr() as u64, buf.len() as u64, 0);
    args.arg4 = 0;
    args.arg5 = 0;
    call(Syscall::SocketSend.raw(), args)
}

/// recvfrom(fd, buf, len, MSG_DONTWAIT, NULL, NULL).
fn netlink_recv(fd: u64, buf: &mut [u8]) -> Option<i64> {
    netlink_recv_flags(fd, buf, MSG_DONTWAIT)
}

/// The messages of the next datagram, and none when nothing waits.
fn netlink_messages(fd: u64) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, &'static str> {
    let mut buf = alloc::vec![0u8; 8192];
    match netlink_recv(fd, &mut buf) {
        Some(EAGAIN) => Ok(alloc::vec::Vec::new()),
        Some(n) if n >= NLMSG_HDRLEN as i64 => {
            let messages = narf_net::netlink_dump::messages(&buf[..n as usize]);
            Ok(messages.map(<[u8]>::to_vec).collect())
        }
        _ => Err("a netlink socket gave no whole message"),
    }
}

fn netlink_recv_flags(fd: u64, buf: &mut [u8], flags: u64) -> Option<i64> {
    call(
        Syscall::SocketRecv.raw(),
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, flags),
    )
}

fn netlink_inq(fd: u64) -> Result<u32, &'static str> {
    let mut bytes = 0u32;
    let result = call(
        Syscall::Ioctl.raw(),
        a2(fd, SIOCINQ, (&mut bytes as *mut u32) as u64),
    )
    .ok_or("ioctl status")?;
    if result != 0 {
        return Err("SIOCINQ did not return success");
    }
    Ok(bytes)
}

fn netlink_set_u32(fd: u64, option: u64, value: u32) -> Result<(), &'static str> {
    let value = value.to_ne_bytes();
    let result = call(
        Syscall::SocketSetSockOpt.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: SOL_NETLINK,
            arg2: option,
            arg3: value.as_ptr() as u64,
            arg4: value.len() as u64,
            arg5: 0,
        },
    )
    .ok_or("setsockopt status")?;
    if result != 0 {
        return Err("SOL_NETLINK setsockopt failed");
    }
    Ok(())
}

fn smoke_abi_netlink_route_socket_bind() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let (addr, alen) = netlink_sockaddr(0);
        let r = call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?;
        if r != 0 {
            return Err("bind(NETLINK_ROUTE) did not return 0");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_socket_bind);

fn smoke_abi_netlink_route_siocinq() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETLINK, 40);
        if netlink_send(fd, &req).ok_or("route send")? != req.len() as i64 {
            return Err("RTM_GETLINK send failed");
        }
        let queued = netlink_inq(fd)?;
        if queued < NLMSG_HDRLEN as u32 {
            return Err("SIOCINQ did not report the queued route datagram");
        }
        let mut reply = alloc::vec![0u8; 8192];
        let received = netlink_recv(fd, &mut reply).ok_or("route recv")?;
        if received != queued as i64 {
            return Err("SIOCINQ route size disagreed with recv length");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_siocinq);

fn smoke_abi_netlink_route_msg_peek() -> TestResult {
    with_setup(|| {
        const MSG_PEEK: u64 = 0x02;
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETLINK, 41);
        if netlink_send(fd, &req).ok_or("route send")? != req.len() as i64 {
            return Err("RTM_GETLINK send failed");
        }
        let queued = netlink_inq(fd)?;
        let mut peeked = alloc::vec![0u8; 8192];
        let peek_n =
            netlink_recv_flags(fd, &mut peeked, MSG_DONTWAIT | MSG_PEEK).ok_or("peek recv")?;
        if peek_n != queued as i64 || netlink_inq(fd)? != queued {
            return Err("MSG_PEEK consumed or resized the queued netlink datagram");
        }
        let mut consumed = alloc::vec![0u8; 8192];
        let recv_n = netlink_recv(fd, &mut consumed).ok_or("consume recv")?;
        if recv_n != peek_n || consumed[..recv_n as usize] != peeked[..peek_n as usize] {
            return Err("MSG_PEEK bytes differed from the consumed netlink datagram");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_msg_peek);

fn smoke_abi_netlink_route_msg_trunc() -> TestResult {
    with_setup(|| {
        const MSG_TRUNC: u64 = 0x20;
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETLINK, 42);

        if netlink_send(fd, &req).ok_or("first route send")? != req.len() as i64 {
            return Err("first RTM_GETLINK send failed");
        }
        let mut short = [0xA5u8; 8];
        let copied = netlink_recv_flags(fd, &mut short, MSG_DONTWAIT).ok_or("short normal recv")?;
        if copied != short.len() as i64 {
            return Err("short netlink recv did not return copied length");
        }

        if netlink_send(fd, &req).ok_or("second route send")? != req.len() as i64 {
            return Err("second RTM_GETLINK send failed");
        }
        let full = netlink_inq(fd)?;
        let mut truncated = [0x5Au8; 8];
        let returned = netlink_recv_flags(fd, &mut truncated, MSG_DONTWAIT | MSG_TRUNC)
            .ok_or("MSG_TRUNC recv")?;
        if returned != full as i64 || returned <= truncated.len() as i64 {
            return Err("MSG_TRUNC did not return the full netlink datagram length");
        }
        if truncated == [0x5A; 8] {
            return Err("MSG_TRUNC did not copy the available prefix");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_msg_trunc);

/// Every unicast rtnetlink reply must carry `nlmsg_pid == <bound port id>`.
/// sd-netlink's `parse_message_one` silently drops any non-broadcast message
/// whose `nlmsg_pid` differs from the socket's own port; the real kernel stamps
/// a unicast reply's `nlmsg_pid` with the recipient's port (`netlink_ack` /
/// `__nlmsg_put`). With a zero `nlmsg_pid`, systemd's `loopback_setup` never
/// sees the ack for its RTM_NEWADDR/RTM_SETLINK requests, so `n_messages` never
/// reaches zero and it spins in `ppoll` forever — wedging PID 1 boot right after
/// the "Welcome to …" banner. This covers dump entries, NLMSG_DONE, and the
/// NLMSG_ERROR ack path (the exact loopback_setup request shape).
fn smoke_abi_netlink_reply_pid_matches_bound_port() -> TestResult {
    with_setup(|| {
        const AF_INET_ADDR: u8 = 2;
        const IFA_LOCAL: u16 = 2;

        let fd = open_netlink(NETLINK_ROUTE)?;

        // A dump: RTM_GETLINK → one or more RTM_NEWLINK + a terminating
        // NLMSG_DONE. The send allocates the socket's port id.
        let req = rtnl_dump_request(RTM_GETLINK, 77);
        if netlink_send(fd, &req).ok_or("dump send")? != req.len() as i64 {
            return Err("RTM_GETLINK send failed");
        }

        let mut local = [0u8; 12];
        let mut local_len = (local.len() as u32).to_ne_bytes();
        if call(
            Syscall::SocketGetSockName.raw(),
            a2(fd, local.as_mut_ptr() as u64, local_len.as_mut_ptr() as u64),
        )
        .ok_or("getsockname status")?
            != 0
        {
            return Err("netlink getsockname failed");
        }
        let portid = u32::from_ne_bytes(local[4..8].try_into().unwrap());
        if portid == 0 {
            return Err("netlink port id was not allocated");
        }

        // Every message in the dump must be stamped with our port id.
        drain_dump_to_done(fd, |reply| {
            let msg_pid = u32::from_ne_bytes(reply[12..16].try_into().unwrap());
            if msg_pid != portid {
                return Err("dump reply nlmsg_pid did not match the bound port id");
            }
            Ok(())
        })?;

        // The NLMSG_ERROR ack path: RTM_NEWADDR(127.0.0.1/8 on lo) with
        // NLM_F_ACK — the exact request systemd's loopback_setup enqueues. It
        // fails with EEXIST (Linux creates the loopback addresses itself),
        // and the error ack must carry our port id so the caller's wait loop
        // can complete.
        let mut add = [0u8; 32];
        add[0..4].copy_from_slice(&32u32.to_le_bytes());
        add[4..6].copy_from_slice(&RTM_NEWADDR.to_le_bytes());
        add[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_le_bytes());
        add[8..12].copy_from_slice(&88u32.to_le_bytes());
        // struct ifaddrmsg: family, prefixlen, flags, scope, index(u32).
        add[16] = AF_INET_ADDR;
        add[17] = 8;
        add[20..24].copy_from_slice(&1u32.to_ne_bytes());
        // rtattr IFA_LOCAL = 127.0.0.1 (len includes the 4-byte header).
        add[24..26].copy_from_slice(&8u16.to_le_bytes());
        add[26..28].copy_from_slice(&IFA_LOCAL.to_le_bytes());
        add[28..32].copy_from_slice(&[127, 0, 0, 1]);

        if netlink_send(fd, &add).ok_or("newaddr send")? != add.len() as i64 {
            return Err("RTM_NEWADDR send failed");
        }
        let mut ack = [0u8; 512];
        let an = netlink_recv(fd, &mut ack).ok_or("ack recv")?;
        if an < NLMSG_HDRLEN as i64 {
            return Err("ack recv returned a short message");
        }
        if nlmsg_type_of(&ack) != NLMSG_ERROR {
            return Err("RTM_NEWADDR ack was not NLMSG_ERROR");
        }
        if i32::from_ne_bytes(ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()) != -17 {
            return Err("RTM_NEWADDR of the built-in loopback address was not EEXIST");
        }
        let ack_pid = u32::from_ne_bytes(ack[12..16].try_into().unwrap());
        if ack_pid != portid {
            return Err("NLMSG_ERROR ack nlmsg_pid did not match the bound port id");
        }

        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_reply_pid_matches_bound_port
);

/// sd-netlink enables NETLINK_PKTINFO without SO_PASSCRED and supplies exactly
/// CMSG_SPACE(sizeof(struct nl_pktinfo)) = 24 bytes. Kernel credentials must
/// not be inserted unconditionally ahead of packet info: doing so exhausts
/// this buffer, erases the multicast group, and makes systemd-resolved discard
/// every sequence-zero RTM_NEWLINK/RTM_NEWADDR notification as stray unicast.
fn smoke_abi_netlink_pktinfo_without_passcred_fits_systemd_buffer() -> TestResult {
    with_setup(|| {
        const RTNLGRP_LINK: u32 = 1;
        const IFF_DEBUG: u32 = 4;
        const MSG_CTRUNC: u32 = 0x8;

        let monitor = open_netlink(NETLINK_ROUTE)?;
        for (option, value) in [(NETLINK_ADD_MEMBERSHIP, RTNLGRP_LINK), (NETLINK_PKTINFO, 1)] {
            let value = value.to_ne_bytes();
            if call(
                Syscall::SocketSetSockOpt.raw(),
                SyscallArgs {
                    arg0: monitor,
                    arg1: SOL_NETLINK,
                    arg2: option,
                    arg3: value.as_ptr() as u64,
                    arg4: value.len() as u64,
                    arg5: 0,
                },
            ) != Some(0)
            {
                return Err("could not configure rtnetlink monitor");
            }
        }

        narf_net::iface::register_loopback_iface();
        let sender = open_netlink(NETLINK_ROUTE)?;
        let mut set_link = [0u8; 32];
        set_link[0..4].copy_from_slice(&32u32.to_ne_bytes());
        set_link[4..6].copy_from_slice(&RTM_SETLINK.to_ne_bytes());
        set_link[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        set_link[8..12].copy_from_slice(&92u32.to_ne_bytes());
        set_link[20..24].copy_from_slice(&1i32.to_ne_bytes()); // lo
        set_link[28..32].copy_from_slice(&IFF_DEBUG.to_ne_bytes());
        // `lo` is up: a request for that alone changes nothing to tell of.
        for flags in [IFF_DEBUG, 0] {
            set_link[24..28].copy_from_slice(&flags.to_ne_bytes());
            if netlink_send(sender, &set_link) != Some(set_link.len() as i64) {
                return Err("RTM_SETLINK did not send");
            }
        }

        let mut name = [0u8; 12];
        let mut payload = [0u8; 512];
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(payload.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        // This is the exact buffer size in systemd's socket_recv_message().
        let mut control = [0u8; 24];
        let mut msg = [0u8; 56];
        msg[..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(control.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());

        let n = call(
            Syscall::SocketRecvMsg.raw(),
            a2(monitor, msg.as_mut_ptr() as u64, 0),
        )
        .ok_or("rtnetlink monitor recvmsg status")?;
        if n < NLMSG_HDRLEN as i64 || nlmsg_type_of(&payload) != RTM_NEWLINK {
            return Err("rtnetlink monitor did not receive RTM_NEWLINK");
        }
        if u32::from_ne_bytes(payload[8..12].try_into().unwrap()) != 0
            || u32::from_ne_bytes(payload[12..16].try_into().unwrap()) != 0
        {
            return Err("multicast notification was not kernel-originated sequence zero");
        }
        if u32::from_ne_bytes(name[8..12].try_into().unwrap()) != 1 {
            return Err("sockaddr_nl did not carry the link-group mask");
        }
        if u32::from_ne_bytes(msg[48..52].try_into().unwrap()) & MSG_CTRUNC != 0 {
            return Err("24-byte nl_pktinfo buffer was spuriously truncated");
        }
        if u64::from_ne_bytes(msg[40..48].try_into().unwrap()) != 24
            || u64::from_ne_bytes(control[..8].try_into().unwrap()) != 20
            || i32::from_ne_bytes(control[8..12].try_into().unwrap()) != SOL_NETLINK as i32
            || i32::from_ne_bytes(control[12..16].try_into().unwrap()) != NETLINK_PKTINFO as i32
            || u32::from_ne_bytes(control[16..20].try_into().unwrap()) != RTNLGRP_LINK
        {
            return Err("recvmsg did not return the requested NETLINK_PKTINFO record");
        }

        let _ = call(Syscall::Close.raw(), a0(sender));
        let _ = call(Syscall::Close.raw(), a0(monitor));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_pktinfo_without_passcred_fits_systemd_buffer
);

/// systemd PID 1 creates a route socket during early boot and sends this
/// RTM_SETLINK request for synthetic loopback. The kernel grants only this
/// socket a loopback-bound handle; ordinary sockets remain covered by the
/// preceding EPERM regression test.
fn smoke_abi_netlink_pid1_can_start_loopback() -> TestResult {
    with_setup(|| {
        const AF_INET: u8 = 2;
        const AF_INET6: u8 = 10;
        const IFA_LOCAL: u16 = 2;
        const EEXIST: i32 = -17;

        crate::handlers::register_task_to_pid(FAKE_TASK, 1);
        let fd = open_netlink(NETLINK_ROUTE)?;

        // struct ifinfomsg: family/pad/type/index/flags/change. This is the
        // sd_rtnl_message_link_set_flags(IFF_UP, IFF_UP) request emitted by
        // systemd's loopback_setup().
        let mut set_link = [0u8; 32];
        set_link[0..4].copy_from_slice(&32u32.to_ne_bytes());
        set_link[4..6].copy_from_slice(&RTM_SETLINK.to_ne_bytes());
        set_link[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        set_link[8..12].copy_from_slice(&89u32.to_ne_bytes());
        set_link[20..24].copy_from_slice(&1i32.to_ne_bytes());
        set_link[24..28].copy_from_slice(&1u32.to_ne_bytes()); // IFF_UP
        set_link[28..32].copy_from_slice(&1u32.to_ne_bytes()); // IFF_UP mask

        if netlink_send(fd, &set_link).ok_or("setlink send")? != set_link.len() as i64 {
            return Err("PID 1 RTM_SETLINK send failed");
        }
        let mut ack = [0u8; 512];
        let received = netlink_recv(fd, &mut ack).ok_or("setlink recv")?;
        if received < (NLMSG_HDRLEN + 4) as i64 || nlmsg_type_of(&ack) != NLMSG_ERROR {
            return Err("PID 1 RTM_SETLINK did not receive an NLMSG_ERROR ack");
        }
        if i32::from_ne_bytes(ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()) != 0 {
            return Err("PID 1 RTM_SETLINK loopback ack was not successful");
        }

        // Linux creates the two loopback addresses before userspace starts.
        // systemd intentionally re-adds them and treats EEXIST as success, so
        // model their built-in state rather than granting a one-off bypass.
        let mut add_v4 = [0u8; 32];
        add_v4[0..4].copy_from_slice(&32u32.to_ne_bytes());
        add_v4[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
        add_v4[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        add_v4[8..12].copy_from_slice(&90u32.to_ne_bytes());
        add_v4[16] = AF_INET;
        add_v4[17] = 8;
        add_v4[20..24].copy_from_slice(&1u32.to_ne_bytes());
        add_v4[24..26].copy_from_slice(&8u16.to_ne_bytes());
        add_v4[26..28].copy_from_slice(&IFA_LOCAL.to_ne_bytes());
        add_v4[28..32].copy_from_slice(&[127, 0, 0, 1]);

        if netlink_send(fd, &add_v4).ok_or("ipv4 add send")? != add_v4.len() as i64 {
            return Err("PID 1 RTM_NEWADDR IPv4 send failed");
        }
        let received = netlink_recv(fd, &mut ack).ok_or("ipv4 add recv")?;
        if received < (NLMSG_HDRLEN + 4) as i64
            || i32::from_ne_bytes(ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()) != EEXIST
        {
            return Err("PID 1 RTM_NEWADDR IPv4 did not report built-in loopback state");
        }

        let mut add_v6 = [0u8; 44];
        add_v6[0..4].copy_from_slice(&44u32.to_ne_bytes());
        add_v6[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
        add_v6[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        add_v6[8..12].copy_from_slice(&91u32.to_ne_bytes());
        add_v6[16] = AF_INET6;
        add_v6[17] = 128;
        add_v6[20..24].copy_from_slice(&1u32.to_ne_bytes());
        add_v6[24..26].copy_from_slice(&20u16.to_ne_bytes());
        add_v6[26..28].copy_from_slice(&IFA_LOCAL.to_ne_bytes());
        add_v6[43] = 1;

        if netlink_send(fd, &add_v6).ok_or("ipv6 add send")? != add_v6.len() as i64 {
            return Err("PID 1 RTM_NEWADDR IPv6 send failed");
        }
        let received = netlink_recv(fd, &mut ack).ok_or("ipv6 add recv")?;
        if received < (NLMSG_HDRLEN + 4) as i64
            || i32::from_ne_bytes(ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()) != EEXIST
        {
            return Err("PID 1 RTM_NEWADDR IPv6 did not report built-in loopback state");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_pid1_can_start_loopback
);

/// rtnetlink changes follow Linux `rtnetlink_rcv_msg`: every non-GET request
/// needs `netlink_net_capable(skb, CAP_NET_ADMIN)` — CAP_NET_ADMIN over the
/// socket's network namespace held by BOTH the socket's opener (its f_cred)
/// and the sending task — and then reaches any device of that namespace.
/// NARF used to refuse every caller without an explicitly delegated
/// per-interface handle, so NetworkManager (root, CAP_NET_ADMIN) could never
/// bring an interface up: "do-change-link: Operation not permitted".
fn smoke_abi_netlink_route_mutation_needs_cap_net_admin() -> TestResult {
    with_setup(|| {
        const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
        const FULL: u64 = crate::handlers::CAP_FULL_SET;
        let set_link_up = |seq: u32| {
            let mut m = [0u8; 32];
            m[0..4].copy_from_slice(&32u32.to_ne_bytes());
            m[4..6].copy_from_slice(&RTM_SETLINK.to_ne_bytes());
            m[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
            m[8..12].copy_from_slice(&seq.to_ne_bytes());
            m[20..24].copy_from_slice(&1i32.to_ne_bytes()); // lo
            m[24..28].copy_from_slice(&1u32.to_ne_bytes()); // IFF_UP
            m[28..32].copy_from_slice(&1u32.to_ne_bytes()); // change IFF_UP
            m
        };
        let ack_errno = |fd: u64, req: &[u8]| -> Result<i32, &'static str> {
            if netlink_send(fd, req).ok_or("send")? != req.len() as i64 {
                return Err("RTM_SETLINK send failed");
            }
            let mut ack = [0u8; 512];
            let n = netlink_recv(fd, &mut ack).ok_or("recv")?;
            if n < (NLMSG_HDRLEN + 4) as i64 || nlmsg_type_of(&ack) != NLMSG_ERROR {
                return Err("RTM_SETLINK did not get an NLMSG_ERROR ack");
            }
            Ok(i32::from_ne_bytes(
                ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap(),
            ))
        };
        let caps = |effective: u64| crate::handlers::__test_set_caps(FAKE_TASK, effective, FULL);
        let restore = crate::handlers::__test_caps_reset;

        let result = (|| {
            // Root (any task, not just PID 1) on an ordinary socket.
            caps(FULL);
            let fd = open_netlink(NETLINK_ROUTE)?;
            if ack_errno(fd, &set_link_up(301))? != 0 {
                return Err("a CAP_NET_ADMIN task could not set a link up");
            }
            // The sender loses CAP_NET_ADMIN: refused.
            caps(FULL & !CAP_NET_ADMIN_BIT);
            if ack_errno(fd, &set_link_up(302))? != EPERM as i32 {
                return Err("a sender without CAP_NET_ADMIN changed a link");
            }
            let _ = call(Syscall::Close.raw(), a0(fd));

            // Opened without CAP_NET_ADMIN, sent with it: still refused (the
            // opener's credential is half of the check).
            let fd = open_netlink(NETLINK_ROUTE)?;
            caps(FULL);
            if ack_errno(fd, &set_link_up(303))? != EPERM as i32 {
                return Err("a socket opened without CAP_NET_ADMIN changed a link");
            }
            let _ = call(Syscall::Close.raw(), a0(fd));

            // `dev_ioctl` SIOCSIFFLAGS: ns_capable(CAP_NET_ADMIN) for the
            // caller, checked before the device lookup.
            const SIOCSIFFLAGS: u64 = 0x8914;
            // Boot registers `lo` with the stack (`install_net_stack`); the
            // kernel-test boot does not run that path, so do it here.
            narf_net::iface::register_loopback_iface();
            let sock = call(Syscall::SocketOpen.raw(), a2(2, 2, 0)).ok_or("socket status")? as u64;
            let set_flags = |dev: &str| {
                let mut ifreq = [0u8; 40];
                ifreq[..dev.len()].copy_from_slice(dev.as_bytes());
                ifreq[16..18].copy_from_slice(&1i16.to_ne_bytes()); // IFF_UP
                call(
                    Syscall::Ioctl.raw(),
                    a2(sock, SIOCSIFFLAGS, ifreq.as_mut_ptr() as u64),
                )
            };
            caps(FULL);
            let root_lo = set_flags("lo");
            let root_missing = set_flags("nosuchdev0");
            caps(FULL & !CAP_NET_ADMIN_BIT);
            let user_lo = set_flags("lo");
            let user_missing = set_flags("nosuchdev0");
            let _ = call(Syscall::Close.raw(), a0(sock));
            if root_lo != Some(0) {
                return Err("a CAP_NET_ADMIN caller could not SIOCSIFFLAGS lo up");
            }
            if root_missing != Some(ENODEV) {
                return Err("SIOCSIFFLAGS on a missing device must be ENODEV");
            }
            if user_lo != Some(EPERM) || user_missing != Some(EPERM) {
                return Err("SIOCSIFFLAGS without CAP_NET_ADMIN must be EPERM, before the lookup");
            }
            Ok(())
        })();
        restore();
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_mutation_needs_cap_net_admin
);

/// A dump is one message per object plus the terminator, so this is a runaway
/// guard — not an expected message count.
const MAX_DUMP_MESSAGES: usize = 4096;

/// Drain a netlink dump to its terminating `NLMSG_DONE`, running `check` on
/// every message that precedes it. Returns how many that was.
///
/// A dump is as long as the thing it dumps — one RTM_NEWLINK per interface —
/// so a fixed message bound is not a property of the kernel: it is an
/// assertion about how many interfaces happen to exist when the case runs.
/// These drains were bounded at 16, 32 and 64 messages and reported "did not
/// terminate with NLMSG_DONE" when the bound ran out, so
/// `smoke_abi_netlink_route_getlink_dump` passed or failed depending on how
/// many netdevs the rest of the suite had registered first — and the
/// kernel-test registry's order comes from a linker section, so adding four
/// unrelated cases anywhere in the tree was enough to flip it.
///
/// The bound is now a safety valve, and the failure this assertion exists for
/// — the reply queue ending without its terminator — is reported as itself.
/// Both answers are the ones a caller actually cares about: `ip link` reads
/// until DONE and has no message budget either.
fn drain_dump_to_done(
    fd: u64,
    mut check: impl FnMut(&[u8]) -> Result<(), &'static str>,
) -> Result<usize, &'static str> {
    let mut seen = 0;
    while seen < MAX_DUMP_MESSAGES {
        let messages = netlink_messages(fd)?;
        if messages.is_empty() {
            // The recv is MSG_DONTWAIT, so -EAGAIN means that the queue is
            // empty: the dump ended without its terminator.
            return Err("the dump's reply queue ran dry before NLMSG_DONE");
        }
        for msg in messages {
            if nlmsg_type_of(&msg) == NLMSG_DONE {
                return Ok(seen);
            }
            check(&msg)?;
            seen += 1;
        }
    }
    Err("dump did not terminate with NLMSG_DONE")
}

/// The messages of a netlink dump before its `NLMSG_DONE`.
fn dumped_messages(fd: u64) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, &'static str> {
    let mut messages = alloc::vec::Vec::new();
    drain_dump_to_done(fd, |msg| {
        messages.push(msg.to_vec());
        Ok(())
    })?;
    Ok(messages)
}

/// Every RTM_NEWLINK of a link dump: `(ifindex, ifi_type, ifi_flags, name)`.
fn rtnl_links(
    fd: u64,
) -> Result<alloc::vec::Vec<(i32, u16, u32, alloc::string::String)>, &'static str> {
    const IFLA_IFNAME: u16 = 3;
    let req = rtnl_dump_request(RTM_GETLINK, 401);
    if netlink_send(fd, &req).ok_or("dump send")? != req.len() as i64 {
        return Err("RTM_GETLINK send failed");
    }
    let mut links = alloc::vec::Vec::new();
    drain_dump_to_done(fd, |msg| {
        let n = msg.len();
        if nlmsg_type_of(msg) != RTM_NEWLINK {
            return Err("unexpected message in a link dump");
        }
        let ifi_type = u16::from_ne_bytes([msg[18], msg[19]]);
        let index = i32::from_ne_bytes(msg[20..24].try_into().unwrap());
        let flags = u32::from_ne_bytes(msg[24..28].try_into().unwrap());
        let mut name = alloc::string::String::new();
        let mut at = 32;
        while at + 4 <= n {
            let len = u16::from_ne_bytes([msg[at], msg[at + 1]]) as usize;
            let kind = u16::from_ne_bytes([msg[at + 2], msg[at + 3]]);
            if len < 4 || at + len > n {
                break;
            }
            if kind == IFLA_IFNAME {
                let raw = &msg[at + 4..at + len];
                let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                name = alloc::string::String::from_utf8_lossy(&raw[..end]).into_owned();
            }
            at += (len + 3) & !3;
        }
        links.push((index, ifi_type, flags, name));
        Ok(())
    })?;
    Ok(links)
}

/// The link list is Linux's: one `lo` (ifindex 1, ARPHRD_LOOPBACK, up with
/// carrier), no second loopback under another name, and every device's
/// ifindex the same in RTM_GETLINK and SIOCGIFINDEX. NARF listed `lo` twice
/// (once as Ethernet) plus its frame-ring loopback `lo0`, and derived each
/// ifindex from list position differently in each interface.
fn smoke_abi_netlink_link_list_matches_linux() -> TestResult {
    with_setup(|| {
        const ARPHRD_LOOPBACK: u16 = 772;
        const IFF_UP: u32 = 0x1;
        const IFF_LOOPBACK: u32 = 0x8;
        const IFF_RUNNING: u32 = 0x40;
        const IFF_LOWER_UP: u32 = 0x1_0000;
        const SIOCGIFINDEX: u64 = 0x8933;
        // Boot registers `lo` with the stack (`install_net_stack`); the
        // kernel-test boot does not run that path, so do it here.
        narf_net::iface::register_loopback_iface();
        let fd = open_netlink(NETLINK_ROUTE)?;
        let links = rtnl_links(fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        let links = links?;
        let loopbacks: alloc::vec::Vec<_> = links
            .iter()
            .filter(|(_, ty, flags, _)| *ty == ARPHRD_LOOPBACK || flags & IFF_LOOPBACK != 0)
            .collect();
        if loopbacks.len() != 1 {
            return Err("the link list must hold exactly one loopback device");
        }
        let (index, _, flags, name) = loopbacks[0];
        if *index != 1 || name != "lo" {
            return Err("the loopback device must be `lo` at ifindex 1");
        }
        if flags & (IFF_UP | IFF_RUNNING | IFF_LOWER_UP) != IFF_UP | IFF_RUNNING | IFF_LOWER_UP {
            return Err("`lo` must report IFF_UP | IFF_RUNNING | IFF_LOWER_UP");
        }
        if links.iter().filter(|(_, _, _, n)| n == "lo").count() != 1 {
            return Err("`lo` is listed more than once");
        }
        let sock = call(Syscall::SocketOpen.raw(), a2(2, 2, 0)).ok_or("socket status")? as u64;
        for (index, _, _, name) in &links {
            let mut ifreq = [0u8; 40];
            ifreq[..name.len()].copy_from_slice(name.as_bytes());
            let rc = call(
                Syscall::Ioctl.raw(),
                a2(sock, SIOCGIFINDEX, ifreq.as_mut_ptr() as u64),
            );
            let got = i32::from_ne_bytes(ifreq[16..20].try_into().unwrap());
            if rc != Some(0) || got != *index {
                let _ = call(Syscall::Close.raw(), a0(sock));
                return Err("SIOCGIFINDEX disagrees with RTM_GETLINK about a device's ifindex");
            }
        }
        let _ = call(Syscall::Close.raw(), a0(sock));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_link_list_matches_linux
);

/// `ioctl(SIOCETHTOOL)` is Linux `dev_ethtool`: NetworkManager reads each
/// device's driver (ETHTOOL_GDRVINFO) and link (ETHTOOL_GLINK) with it, and
/// reported `driver '(null)'` for every NARF device because the ioctl was
/// unknown. `lo` has no driver info (-EOPNOTSUPP) and an always-on link; an
/// unknown device is -ENODEV; both queries are on `__dev_ethtool`'s "anyone"
/// list, every command off it needs CAP_NET_ADMIN (-EPERM).
fn smoke_abi_siocethtool_drvinfo_and_link() -> TestResult {
    with_setup(|| {
        const SIOCETHTOOL: u64 = 0x8946;
        const ETHTOOL_GDRVINFO: u32 = 0x03;
        const ETHTOOL_GLINK: u32 = 0x0a;
        const ETHTOOL_GREGS: u32 = 0x04;
        const ETHTOOL_GCOALESCE: u32 = 0x0e;
        const ETHTOOL_SCOALESCE: u32 = 0x0f;
        const ETHTOOL_PERQUEUE: u32 = 0x4b;
        let sock = call(Syscall::SocketOpen.raw(), a2(2, 2, 0)).ok_or("socket status")? as u64;
        let ethtool = |dev: &str, cmd: &mut [u8]| {
            let mut ifreq = [0u8; 40];
            ifreq[..dev.len()].copy_from_slice(dev.as_bytes());
            ifreq[16..24].copy_from_slice(&(cmd.as_mut_ptr() as u64).to_ne_bytes());
            call(
                Syscall::Ioctl.raw(),
                a2(sock, SIOCETHTOOL, ifreq.as_mut_ptr() as u64),
            )
        };
        let result = (|| {
            let mut link = [0u8; 8];
            link[..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
            if ethtool("lo", &mut link) != Some(0)
                || u32::from_ne_bytes(link[4..8].try_into().unwrap()) != 1
            {
                return Err("ETHTOOL_GLINK on lo must succeed and report the link up");
            }
            let mut info = [0u8; 196];
            info[..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
            if ethtool("lo", &mut info) != Some(EOPNOTSUPP) {
                return Err("ETHTOOL_GDRVINFO on lo must be EOPNOTSUPP");
            }
            if ethtool("nosuchdev0", &mut link) != Some(ENODEV) {
                return Err("SIOCETHTOOL on a missing device must be ENODEV");
            }
            // `dev_ioctl` cuts the name at an alias colon.
            link[..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
            if ethtool("lo:1", &mut link) != Some(0) {
                return Err("SIOCETHTOOL on an alias name must reach the device");
            }
            // Without CAP_NET_ADMIN: the "anyone" queries still work, the
            // rest are EPERM — after the device lookup, which stays ENODEV.
            crate::handlers::__test_set_caps(
                FAKE_TASK,
                crate::handlers::CAP_FULL_SET & !(1 << 12),
                crate::handlers::CAP_FULL_SET,
            );
            let unprivileged = (|| {
                link[..4].copy_from_slice(&ETHTOOL_GLINK.to_ne_bytes());
                if ethtool("lo", &mut link) != Some(0) {
                    return Err("ETHTOOL_GLINK needs no CAP_NET_ADMIN");
                }
                info[..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
                if ethtool("lo", &mut info) != Some(EOPNOTSUPP) {
                    return Err("ETHTOOL_GDRVINFO needs no CAP_NET_ADMIN");
                }
                let mut regs = [0u8; 12];
                regs[..4].copy_from_slice(&ETHTOOL_GREGS.to_ne_bytes());
                if ethtool("lo", &mut regs) != Some(EPERM) {
                    return Err("ETHTOOL_GREGS without CAP_NET_ADMIN must be EPERM");
                }
                if ethtool("nosuchdev0", &mut regs) != Some(ENODEV) {
                    return Err("the device lookup precedes the capability check");
                }
                // ETHTOOL_PERQUEUE is judged by its sub-command.
                let mut perqueue = [0u8; 16];
                perqueue[..4].copy_from_slice(&ETHTOOL_PERQUEUE.to_ne_bytes());
                perqueue[4..8].copy_from_slice(&ETHTOOL_GCOALESCE.to_ne_bytes());
                if ethtool("lo", &mut perqueue) != Some(EOPNOTSUPP) {
                    return Err("PERQUEUE(GCOALESCE) needs no CAP_NET_ADMIN");
                }
                perqueue[4..8].copy_from_slice(&ETHTOOL_SCOALESCE.to_ne_bytes());
                if ethtool("lo", &mut perqueue) != Some(EPERM) {
                    return Err("PERQUEUE(SCOALESCE) without CAP_NET_ADMIN must be EPERM");
                }
                Ok(())
            })();
            crate::handlers::__test_caps_reset();
            unprivileged
        })();
        let _ = call(Syscall::Close.raw(), a0(sock));
        result
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_siocethtool_drvinfo_and_link);

fn smoke_abi_netlink_address_and_options_roundtrip() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("netlink bind failed");
        }

        // Join group 2 via the Linux SOL_NETLINK membership API.
        let group = 2u32.to_ne_bytes();
        let r = call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_ADD_MEMBERSHIP,
                arg3: group.as_ptr() as u64,
                arg4: group.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("membership status")?;
        if r != 0 {
            return Err("NETLINK_ADD_MEMBERSHIP failed");
        }

        let mut local = [0u8; 12];
        let mut local_len = (local.len() as u32).to_ne_bytes();
        if call(
            Syscall::SocketGetSockName.raw(),
            a2(fd, local.as_mut_ptr() as u64, local_len.as_mut_ptr() as u64),
        )
        .ok_or("getsockname status")?
            != 0
        {
            return Err("netlink getsockname failed");
        }
        let portid = u32::from_ne_bytes(local[4..8].try_into().unwrap());
        let groups = u32::from_ne_bytes(local[8..12].try_into().unwrap());
        if portid == 0 || groups != 0b10 {
            return Err("netlink local port ID/groups did not round-trip");
        }

        let enabled = 1u32.to_ne_bytes();
        call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_EXT_ACK,
                arg3: enabled.as_ptr() as u64,
                arg4: enabled.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("set NETLINK_EXT_ACK")?;
        let mut out = [0u8; 4];
        let mut out_len = 4u32.to_ne_bytes();
        call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_EXT_ACK,
                arg3: out.as_mut_ptr() as u64,
                arg4: out_len.as_mut_ptr() as u64,
                arg5: 0,
            },
        )
        .ok_or("get NETLINK_EXT_ACK")?;
        if u32::from_ne_bytes(out) != 1 {
            return Err("NETLINK_EXT_ACK did not round-trip");
        }

        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_address_and_options_roundtrip
);

fn smoke_abi_netlink_uevent_socket_bind() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        // group 1 = the kernel uevent broadcast group.
        let (addr, alen) = netlink_sockaddr(1);
        let r = call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?;
        if r != 0 {
            return Err("bind(NETLINK_KOBJECT_UEVENT) did not return 0");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_uevent_socket_bind);

// sd-netlink's netlink_socket_get_multicast_groups() probes the required
// bitmap length with getsockopt(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, NULL,
// &len) where *len starts at 0. It runs on EVERY sd_netlink_open() (loopback
// setup, udev, rtnetlink). NARF's getsockopt handler previously rejected the
// NULL/zero-length probe with -1, which libc maps to EPERM — the exact cause
// of systemd PID 1's "Failed to open netlink, ignoring: Operation not
// permitted". This test reproduces the probe and asserts it now succeeds and
// reports the required length, and that the follow-up bitmap read agrees.
fn smoke_abi_netlink_list_memberships_length_probe() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;

        // A fresh socket has joined no groups: the NULL-optval, *optlen=0
        // probe must succeed (return 0) and report a required length of 0.
        let mut probe_len = 0u32.to_ne_bytes();
        let r = call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_LIST_MEMBERSHIPS,
                arg3: 0, // optval == NULL, the sd-netlink probe form
                arg4: probe_len.as_mut_ptr() as u64,
                arg5: 0,
            },
        )
        .ok_or("list-memberships probe status")?;
        if r != 0 {
            return Err("NETLINK_LIST_MEMBERSHIPS NULL probe did not return 0 (was EPERM)");
        }
        if u32::from_ne_bytes(probe_len) != 0 {
            return Err("empty NETLINK_LIST_MEMBERSHIPS probe reported nonzero length");
        }

        // Join group 33: rtnetlink has more than 32 groups, so the bitmap has
        // two words (8 bytes).
        let group = 33u32.to_ne_bytes();
        if call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_ADD_MEMBERSHIP,
                arg3: group.as_ptr() as u64,
                arg4: group.len() as u64,
                arg5: 0,
            },
        )
        .ok_or("add-membership status")?
            != 0
        {
            return Err("NETLINK_ADD_MEMBERSHIP failed");
        }

        // The NULL-optval probe now reports the required 8-byte length.
        let mut probe_len = 0u32.to_ne_bytes();
        let r = call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_LIST_MEMBERSHIPS,
                arg3: 0,
                arg4: probe_len.as_mut_ptr() as u64,
                arg5: 0,
            },
        )
        .ok_or("list-memberships probe#2 status")?;
        if r != 0 {
            return Err("NETLINK_LIST_MEMBERSHIPS probe after join did not return 0");
        }
        if u32::from_ne_bytes(probe_len) != 8 {
            return Err("NETLINK_LIST_MEMBERSHIPS probe reported the wrong required length");
        }

        // A follow-up read of the reported length returns the bitmap with the
        // group-33 bit set in the second word, and updates optlen to 8.
        let mut bitmap = [0u8; 8];
        let mut read_len = (bitmap.len() as u32).to_ne_bytes();
        let r = call(
            Syscall::SocketGetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_NETLINK,
                arg2: NETLINK_LIST_MEMBERSHIPS,
                arg3: bitmap.as_mut_ptr() as u64,
                arg4: read_len.as_mut_ptr() as u64,
                arg5: 0,
            },
        )
        .ok_or("list-memberships read status")?;
        if r != 0 {
            return Err("NETLINK_LIST_MEMBERSHIPS bitmap read did not return 0");
        }
        if u32::from_ne_bytes(read_len) != 8 {
            return Err("NETLINK_LIST_MEMBERSHIPS read did not update optlen to 8");
        }
        // group 33 → word 1 (bytes 4..8), bit (33-1) % 32 == 0.
        if u32::from_ne_bytes(bitmap[4..8].try_into().unwrap()) != 1
            || u32::from_ne_bytes(bitmap[0..4].try_into().unwrap()) != 0
        {
            return Err("NETLINK_LIST_MEMBERSHIPS bitmap did not report group 33");
        }

        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_list_memberships_length_probe
);

fn smoke_abi_netlink_route_getlink_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETLINK, 42);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETLINK) did not echo the request length");
        }
        // First reply must be a well-formed RTM_NEWLINK naming `lo`.
        let links = dumped_messages(fd)?;
        let buf = links.first().ok_or("a link dump has no message")?;
        let n = buf.len();
        if nlmsg_type_of(buf) != RTM_NEWLINK {
            return Err("first dump message was not RTM_NEWLINK");
        }
        // The nlmsg_len field must match the message.
        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len.next_multiple_of(4) != n {
            return Err("RTM_NEWLINK nlmsg_len disagrees with the message");
        }
        // The loopback link carries an IFLA_IFNAME rtattr with "lo".
        if !window_contains(&buf[..n], b"lo\0") {
            return Err("RTM_NEWLINK dump did not contain the `lo` interface name");
        }
        if !window_contains(&buf[..n], b"noqueue\0") {
            return Err("RTM_NEWLINK dump did not contain the qdisc");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_getlink_dump);

fn smoke_abi_netlink_route_getaddr_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETADDR, 7);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETADDR) did not echo the request length");
        }
        // Terminates with NLMSG_DONE.
        let addresses = dumped_messages(fd)?;
        let buf = addresses.first().ok_or("an address dump has no message")?;
        if nlmsg_type_of(buf) != RTM_NEWADDR {
            return Err("first addr-dump message was not RTM_NEWADDR");
        }
        // ifaddrmsg.ifa_family (offset 16) must be AF_INET (2).
        if buf[NLMSG_HDRLEN] != AF_INET as u8 {
            return Err("RTM_NEWADDR ifa_family was not AF_INET");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_getaddr_dump);

// iproute2 `ip addr` sends its RTM_GETADDR dump as the 24-byte request followed
// by 128 zero bytes (a trailing nlmsg_len == 0 header). Linux `netlink_rcv_skb`
// stops at that header and `netlink_sendmsg` returns the full length; NARF
// failed the send with EINVAL ("Cannot send dump request: Invalid argument").
fn smoke_abi_netlink_route_zero_padded_dump_is_answered() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let mut req = [0u8; 152];
        let body = 8; // struct ifaddrmsg, AF_UNSPEC
        req[..NLMSG_HDRLEN].copy_from_slice(&nlmsg_request(RTM_GETADDR, 11));
        req[0..4].copy_from_slice(&((NLMSG_HDRLEN + body) as u32).to_le_bytes());
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send of a zero-padded RTM_GETADDR dump did not return its full length");
        }
        drain_dump_to_done(fd, |buf| {
            let seq = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
            if seq != 11 {
                return Err("padding was answered as a second request");
            }
            Ok(())
        })?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_zero_padded_dump_is_answered
);

// NEGATIVE: a header whose nlmsg_len is below NLMSG_HDRLEN or past the end is
// not an error on Linux: the walk stops, nothing is answered, and send returns
// the full length (request content never fails netlink_sendmsg).
fn smoke_abi_netlink_route_malformed_length_is_skipped() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        for bad_len in [4u32, 1024] {
            let mut req = nlmsg_request(RTM_GETLINK, 12);
            req[0..4].copy_from_slice(&bad_len.to_le_bytes());
            if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
                return Err("send of a malformed nlmsg_len did not return its full length");
            }
            let mut buf = [0u8; 512];
            if netlink_recv(fd, &mut buf) != Some(EAGAIN) {
                return Err("a malformed nlmsg_len was answered instead of skipped");
            }
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_malformed_length_is_skipped
);

fn smoke_abi_netlink_route_getaddr_family_filter() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let mut req = [0u8; 24];
        req[0..4].copy_from_slice(&24u32.to_ne_bytes());
        req[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
        req[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
        req[8..12].copy_from_slice(&15u32.to_ne_bytes());
        req[16] = 10; // AF_INET6; synthetic loopback publishes ::1/128.
        if netlink_send(fd, &req).ok_or("filtered addr send")? != req.len() as i64 {
            return Err("filtered RTM_GETADDR send failed");
        }
        let replies = dumped_messages(fd)?;
        let reply = replies.first().ok_or("an IPv6 address dump is empty")?;
        if nlmsg_type_of(reply) != RTM_NEWADDR || reply.len() < 44 {
            return Err("IPv6-filtered address dump did not return loopback ::1");
        }
        if reply[NLMSG_HDRLEN] != 10
            || reply[NLMSG_HDRLEN + 1] != 128
            || reply[NLMSG_HDRLEN + 3] != 254 // RT_SCOPE_HOST
            || reply[43] != 1
        {
            return Err("IPv6-filtered address dump did not describe ::1/128");
        }
        if replies.iter().any(|reply| reply[NLMSG_HDRLEN] != 10) {
            return Err("IPv6-filtered address dump has an address of another family");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_getaddr_family_filter
);

fn smoke_abi_netlink_route_getroute_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETROUTE, 9);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETROUTE) did not echo the request length");
        }
        let routes = dumped_messages(fd)?;
        let buf = routes.first().ok_or("a route dump has no message")?;
        if nlmsg_type_of(buf) != RTM_NEWROUTE {
            return Err("first route-dump message was not RTM_NEWROUTE");
        }
        if buf[NLMSG_HDRLEN] != AF_INET as u8 {
            return Err("RTM_NEWROUTE rtm_family was not AF_INET");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_getroute_dump);

fn smoke_abi_netlink_route_point_lookup() -> TestResult {
    with_setup(|| {
        fn discard(_: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
            Ok(())
        }

        let iface = "abi-rtnl-route0";
        narf_net::iface::register(iface, [0x02, 0, 0, 0, 5, 1], discard);
        narf_net::route::route_add(narf_net::route::Route {
            net_ns_id: 0,
            dst: narf_net::route::Ipv4Net {
                addr: narf_net::ipv4::Ipv4Addr([198, 19, 7, 0]),
                prefix_len: 24,
            },
            gateway: Some(narf_net::ipv4::Ipv4Addr([192, 0, 2, 1]).into()),
            iface: alloc::string::String::from(iface),
            src_hint: None,
            metric: 0,
            scope: narf_net::route::Scope::Universe,
            table: narf_net::route::TABLE_MAIN,
            protocol: narf_net::route::RTPROT_KERNEL,
        });

        let fd = open_netlink(NETLINK_ROUTE)?;
        let mut req = [0u8; 36];
        req[0..4].copy_from_slice(&36u32.to_ne_bytes());
        req[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
        req[6..8].copy_from_slice(&1u16.to_ne_bytes());
        req[8..12].copy_from_slice(&14u32.to_ne_bytes());
        req[16] = AF_INET as u8;
        req[17] = 32;
        req[20] = narf_net::route::TABLE_MAIN as u8;
        // RTA_DST { len=8, type=1, address=198.19.7.42 }.
        req[28..30].copy_from_slice(&8u16.to_ne_bytes());
        req[30..32].copy_from_slice(&1u16.to_ne_bytes());
        req[32..36].copy_from_slice(&[198, 19, 7, 42]);
        if netlink_send(fd, &req).ok_or("route point send")? != req.len() as i64 {
            return Err("RTM_GETROUTE point send failed");
        }
        let mut reply = [0u8; 512];
        let n = netlink_recv(fd, &mut reply).ok_or("route point recv")?;
        if n < (NLMSG_HDRLEN + 12) as i64 || nlmsg_type_of(&reply) != RTM_NEWROUTE {
            return Err("RTM_GETROUTE point lookup did not return RTM_NEWROUTE");
        }
        let flags = u16::from_ne_bytes([reply[6], reply[7]]);
        // `rt_fill_info`: the cloned output route, rtm_dst_len 32, RTA_DST
        // the queried address, through the longest-prefix route's gateway.
        if flags & 2 != 0 || reply[NLMSG_HDRLEN + 1] != 32 {
            return Err("route point reply was multipart or not the cloned /32 route");
        }
        if !window_contains(&reply[..n as usize], &[198, 19, 7, 42]) {
            return Err("route point reply omitted the queried destination");
        }
        if !window_contains(&reply[..n as usize], &[192, 0, 2, 1]) {
            return Err("route point reply omitted the selected gateway");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        narf_net::route::route_delete(
            narf_net::route::Ipv4Net {
                addr: narf_net::ipv4::Ipv4Addr([198, 19, 7, 0]),
                prefix_len: 24,
            },
            iface,
            narf_net::route::TABLE_MAIN,
        );
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_point_lookup);

fn smoke_abi_netlink_route_getneigh_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETNEIGH, 10);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETNEIGH) did not echo the request length");
        }
        // An empty neighbor cache is valid; it must still complete rather
        // than leaving Linux tooling blocked forever.
        drain_dump_to_done(fd, |_| Ok(()))?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_getneigh_dump);

fn smoke_abi_netlink_route_getrule_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETRULE, 11);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETRULE) did not echo the request length");
        }
        // Those of IPv4, then those of IPv6.
        let priorities = [0u32, 32_766, 32_767, 0, 32_766];
        let rules = dumped_messages(fd)?;
        if rules.len() != priorities.len()
            || rules.iter().any(|rule| nlmsg_type_of(rule) != RTM_NEWRULE)
        {
            return Err("RTM_GETRULE did not return the default RTM_NEWRULE entries");
        }
        for (rule, expected_priority) in rules.iter().zip(priorities) {
            if !window_contains(rule, &expected_priority.to_ne_bytes()) {
                return Err("RTM_NEWRULE priority was missing");
            }
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_getrule_dump);

fn smoke_abi_netlink_route_getqdisc_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        // `tc_dump_qdisc` parses a full struct tcmsg (a shorter request is
        // DONE(-EINVAL)), so send one.
        let req = rtnl_request(RTM_GETQDISC, NLM_F_REQUEST_DUMP, 12, &[0u8; 20]);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETQDISC) did not echo the request length");
        }
        let qdiscs = dumped_messages(fd)?;
        let first = qdiscs.first().ok_or("a qdisc dump has no message")?;
        if nlmsg_type_of(first) != RTM_NEWQDISC {
            return Err("RTM_GETQDISC did not return RTM_NEWQDISC");
        }
        if !window_contains(first, b"noqueue\0") {
            return Err("RTM_NEWQDISC did not identify noqueue");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_route_getqdisc_dump);

fn smoke_abi_netlink_empty_collection_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETTFILTER, 13);
        if netlink_send(fd, &req).ok_or("send status")? != req.len() as i64 {
            return Err("send(RTM_GETTFILTER) did not echo request length");
        }
        let mut buf = [0u8; 64];
        let n = netlink_recv(fd, &mut buf).ok_or("recv status")?;
        if n < NLMSG_HDRLEN as i64 || nlmsg_type_of(&buf) != NLMSG_DONE {
            return Err("empty RTM_GETTFILTER dump did not return NLMSG_DONE");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_empty_collection_dump
);

// ── rtnetlink dump validation parity (strict + legacy) ──────────────────
//
// Linux delivers a dumpit's validation error INSIDE the dump: `netlink_dump`
// / `netlink_dump_done` (net/netlink/af_netlink.c) write the dumpit's
// negative return as the i32 payload of the terminating NLMSG_DONE, flagged
// NLM_F_MULTI | cb->answer_flags (+ NLM_F_ACK_TLVS and NLMSGERR_ATTR_MSG under
// NETLINK_EXT_ACK). Only a request with no registered dumpit fails before the
// dump starts, as NLMSG_ERROR(-EOPNOTSUPP) from `rtnetlink_rcv_msg`. A dump
// that starts is never ACKed (`__netlink_dump_start` returns -EINTR, which
// `netlink_rcv_skb` skips).

const NETLINK_GET_STRICT_CHK: u64 = 12;
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const NLM_F_ACK_TLVS: u16 = 0x200;
const RTM_GETTCLASS: u16 = 42;
const RTM_GETACTION: u16 = 50;
const RTM_GETADDRLABEL: u16 = 74;
const RTM_GETMDB: u16 = 86;
const RTM_GETNEXTHOP: u16 = 106;
const RTNL_AF_UNSPEC: u8 = 0;
const RTNL_AF_INET: u8 = 2;
const RTNL_AF_BRIDGE: u8 = 7;
const RTNL_AF_INET6: u8 = 10;
const RTNL_AF_PACKET: u8 = 17;

/// A framed rtnetlink request: `nlmsg_len = 16 + body.len()`, zero-padded to
/// NLMSG_ALIGN.
fn rtnl_request(msg_type: u16, flags: u16, seq: u32, body: &[u8]) -> alloc::vec::Vec<u8> {
    let len = NLMSG_HDRLEN + body.len();
    let mut m = alloc::vec::Vec::with_capacity((len + 3) & !3);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&msg_type.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(body);
    m.resize((len + 3) & !3, 0);
    m
}

/// A legacy dump request carrying only `struct rtgenmsg { AF_UNSPEC }` —
/// the smallest request `rtnetlink_rcv_msg` accepts.
fn rtnl_dump_request(msg_type: u16, seq: u32) -> alloc::vec::Vec<u8> {
    rtnl_request(msg_type, NLM_F_REQUEST_DUMP, seq, &[RTNL_AF_UNSPEC])
}

/// Append one `struct nlattr` (aligned) to a request body.
fn push_nlattr(body: &mut alloc::vec::Vec<u8>, kind: u16, payload: &[u8]) {
    body.resize((body.len() + 3) & !3, 0);
    body.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize((body.len() + 3) & !3, 0);
}

fn nl_flags_of(msg: &[u8]) -> u16 {
    u16::from_ne_bytes([msg[6], msg[7]])
}

fn nl_seq_of(msg: &[u8]) -> u32 {
    u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]])
}

/// The i32 at the start of the payload: NLMSG_DONE's dump status or
/// `nlmsgerr.error`.
fn nl_status_of(msg: &[u8]) -> i64 {
    i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]]) as i64
}

/// Send `req` and drain every queued reply until the queue is empty.
fn rtnl_exchange(
    fd: u64,
    req: &[u8],
) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, &'static str> {
    if netlink_send(fd, req).ok_or("rtnl send status")? != req.len() as i64 {
        return Err("rtnetlink send did not consume the request");
    }
    let mut replies = alloc::vec::Vec::new();
    for _ in 0..256 {
        let messages = netlink_messages(fd)?;
        if messages.is_empty() {
            return Ok(replies);
        }
        if messages.iter().any(|reply| reply.len() < NLMSG_HDRLEN + 4) {
            return Err("rtnetlink recv returned a malformed reply");
        }
        replies.extend(messages);
    }
    Err("rtnetlink reply stream did not drain")
}

/// The replies must be a dump: zero or more entries then exactly one final
/// NLMSG_DONE. Returns (entries, done).
fn split_dump(
    replies: &[alloc::vec::Vec<u8>],
) -> Result<(&[alloc::vec::Vec<u8>], &alloc::vec::Vec<u8>), &'static str> {
    let Some((done, entries)) = replies.split_last() else {
        return Err("dump produced no replies");
    };
    if nlmsg_type_of(done) != NLMSG_DONE {
        return Err("dump did not end with NLMSG_DONE");
    }
    if entries
        .iter()
        .any(|m| matches!(nlmsg_type_of(m), NLMSG_DONE | NLMSG_ERROR))
    {
        return Err("dump carried an NLMSG_ERROR/extra NLMSG_DONE before its end");
    }
    if nl_flags_of(done) & NLM_F_MULTI == 0 {
        return Err("NLMSG_DONE lacked NLM_F_MULTI");
    }
    Ok((entries, done))
}

/// The dump's status: the NLMSG_DONE payload errno (0 = success).
fn dump_status(fd: u64, req: &[u8]) -> Result<i64, &'static str> {
    let replies = rtnl_exchange(fd, req)?;
    let (entries, done) = split_dump(&replies)?;
    if nl_status_of(done) != 0 && !entries.is_empty() {
        return Err("a failed dump validation still emitted entries");
    }
    Ok(nl_status_of(done))
}

fn open_route(strict: bool) -> Result<u64, &'static str> {
    let fd = open_netlink(NETLINK_ROUTE)?;
    if strict {
        netlink_set_u32(fd, NETLINK_GET_STRICT_CHK, 1)?;
    }
    Ok(fd)
}

fn close_fd(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

/// `struct ifinfomsg` with the given family, type, index, flags.
fn ifinfomsg_body(family: u8, ifi_type: u16, index: i32, flags: u32) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![family, 0];
    b.extend_from_slice(&ifi_type.to_ne_bytes());
    b.extend_from_slice(&index.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b
}

/// NEGATIVE: `rtnetlink_rcv_msg` returns 0 for a message without even a
/// one-byte `struct rtgenmsg` — no dump, only the NLM_F_ACK acknowledgement.
fn smoke_abi_netlink_route_header_only_request_is_ignored() -> TestResult {
    with_setup(|| {
        let fd = open_route(false)?;
        let bare = nlmsg_request(RTM_GETLINK, 300);
        if !rtnl_exchange(fd, &bare)?.is_empty() {
            return Err("a header-only RTM_GETLINK dump was answered");
        }
        let mut acked = bare;
        acked[6..8].copy_from_slice(&(NLM_F_REQUEST_DUMP | NLM_F_ACK).to_ne_bytes());
        let replies = rtnl_exchange(fd, &acked)?;
        if replies.len() != 1
            || nlmsg_type_of(&replies[0]) != NLMSG_ERROR
            || nl_status_of(&replies[0]) != 0
        {
            return Err("a header-only request with NLM_F_ACK did not get exactly an ACK");
        }
        // POSITIVE: the one-byte rtgenmsg form is a valid legacy dump.
        let replies = rtnl_exchange(fd, &rtnl_dump_request(RTM_GETLINK, 301))?;
        let (entries, done) = split_dump(&replies)?;
        if entries.is_empty() || nl_status_of(done) != 0 {
            return Err("a one-byte rtgenmsg RTM_GETLINK dump was not answered");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_header_only_request_is_ignored
);

/// NEGATIVE: `netlink_rcv_skb` only handles requests. A message without
/// NLM_F_REQUEST is skipped (ACKed with 0 only on NLM_F_ACK), in strict mode
/// too; it is not an -EINVAL error.
fn smoke_abi_netlink_route_non_request_is_skipped() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        let body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        let not_request = rtnl_request(RTM_GETLINK, 0x300, 302, &body);
        if !rtnl_exchange(fd, &not_request)?.is_empty() {
            return Err("a message without NLM_F_REQUEST was answered");
        }
        let with_ack = rtnl_request(RTM_GETLINK, 0x300 | NLM_F_ACK, 303, &body);
        let replies = rtnl_exchange(fd, &with_ack)?;
        if replies.len() != 1
            || nlmsg_type_of(&replies[0]) != NLMSG_ERROR
            || nl_status_of(&replies[0]) != 0
        {
            return Err("a non-request with NLM_F_ACK did not get exactly a zero ACK");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_non_request_is_skipped
);

/// A dump that starts is never ACKed, even with NLM_F_ACK; a successful doit
/// is answered by its reply followed by the ACK.
fn smoke_abi_netlink_route_dump_is_not_acked() -> TestResult {
    with_setup(|| {
        let fd = open_route(false)?;
        let body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        let dump = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP | NLM_F_ACK, 304, &body);
        let replies = rtnl_exchange(fd, &dump)?;
        let (entries, done) = split_dump(&replies)?;
        if entries.is_empty() || nl_status_of(done) != 0 {
            return Err("RTM_GETLINK dump with NLM_F_ACK was not a plain dump");
        }
        // Doit: RTM_GETLINK for ifindex 1 (lo) with NLM_F_ACK.
        let get = rtnl_request(
            RTM_GETLINK,
            NLM_F_REQUEST | NLM_F_ACK,
            305,
            &ifinfomsg_body(RTNL_AF_UNSPEC, 0, 1, 0),
        );
        let replies = rtnl_exchange(fd, &get)?;
        if replies.len() != 2
            || nlmsg_type_of(&replies[0]) != RTM_NEWLINK
            || nlmsg_type_of(&replies[1]) != NLMSG_ERROR
            || nl_status_of(&replies[1]) != 0
        {
            return Err("RTM_GETLINK doit was not RTM_NEWLINK followed by its ACK");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_dump_is_not_acked
);

/// `rtnl_valid_dump_ifinfo_req` (strict) + `rtnl_dump_ifinfo`: every
/// rejection is -EINVAL in NLMSG_DONE, never an NLMSG_ERROR.
fn smoke_abi_netlink_route_strict_link_dump_validation() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        // Short header (rtgenmsg only).
        if dump_status(fd, &rtnl_dump_request(RTM_GETLINK, 310))? != EINVAL {
            return Err("strict short ifinfomsg link dump was not DONE(-EINVAL)");
        }
        // Nonzero ifi_type / ifi_flags.
        for body in [
            ifinfomsg_body(RTNL_AF_UNSPEC, 1, 0, 0),
            ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 1),
        ] {
            let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 311, &body);
            if dump_status(fd, &req)? != EINVAL {
                return Err("strict link dump with header values was not DONE(-EINVAL)");
            }
        }
        // Nonzero ifi_index: filtering by index is not supported.
        let req = rtnl_request(
            RTM_GETLINK,
            NLM_F_REQUEST_DUMP,
            312,
            &ifinfomsg_body(RTNL_AF_UNSPEC, 0, 1, 0),
        );
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict link dump with ifi_index was not DONE(-EINVAL)");
        }
        // IFLA_MTU passes ifla_policy but is not a dump attribute.
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 4, &1500u32.to_ne_bytes());
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 313, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict link dump with IFLA_MTU was not DONE(-EINVAL)");
        }
        // An attribute type above IFLA_MAX (NL_VALIDATE_MAXTYPE).
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 200, &[0; 4]);
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 314, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict link dump with type > IFLA_MAX was not DONE(-EINVAL)");
        }
        // IFLA_EXT_MASK shorter than its NLA_U32 policy: -ERANGE.
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 29, &[1, 0]);
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 315, &body);
        if dump_status(fd, &req)? != ERANGE {
            return Err("strict link dump with a 2-byte IFLA_EXT_MASK was not DONE(-ERANGE)");
        }
        // IFLA_TARGET_NETNSID naming an unassigned netns id.
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 46, &7i32.to_ne_bytes());
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 316, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict link dump with an unknown netnsid was not DONE(-EINVAL)");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_link_dump_validation
);

/// POSITIVE: a clean strict link dump with IFLA_EXT_MASK succeeds for ANY
/// family — `rtnetlink_rcv_msg` falls back to the PF_UNSPEC dumpit and
/// `rtnl_dump_ifinfo` never checks the family.
fn smoke_abi_netlink_route_strict_link_dump_accepts_any_family() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        for family in [RTNL_AF_UNSPEC, RTNL_AF_INET, RTNL_AF_PACKET] {
            let mut body = ifinfomsg_body(family, 0, 0, 0);
            push_nlattr(&mut body, 29, &1u32.to_ne_bytes()); // IFLA_EXT_MASK
            let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 320, &body);
            let replies = rtnl_exchange(fd, &req)?;
            let (entries, done) = split_dump(&replies)?;
            if nl_status_of(done) != 0
                || entries.is_empty()
                || entries.iter().any(|m| nlmsg_type_of(m) != RTM_NEWLINK)
            {
                return Err("strict link dump rejected a valid request for some family");
            }
        }
        // IFLA_MASTER filters (no NARF device has a master) and marks the
        // dump filtered; the NLMSG_DONE still succeeds.
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 10, &1u32.to_ne_bytes());
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 321, &body);
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if !entries.is_empty() || nl_status_of(done) != 0 {
            return Err("IFLA_MASTER link dump was not an empty successful dump");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_link_dump_accepts_any_family
);

/// Legacy (non-strict) link dumps stay lenient: the rtgenmsg hack, header
/// values, a nonzero ifi_index, and unknown attributes are all ignored.
fn smoke_abi_netlink_route_legacy_link_dump_is_lenient() -> TestResult {
    with_setup(|| {
        let fd = open_route(false)?;
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 1, 99, 1);
        push_nlattr(&mut body, 4, &1500u32.to_ne_bytes());
        push_nlattr(&mut body, 200, &[0; 4]);
        for req in [
            rtnl_dump_request(RTM_GETLINK, 322),
            rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 323, &body),
        ] {
            let replies = rtnl_exchange(fd, &req)?;
            let (entries, done) = split_dump(&replies)?;
            if entries.is_empty() || nl_status_of(done) != 0 {
                return Err("legacy link dump rejected a lenient request");
            }
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_legacy_link_dump_is_lenient
);

/// NETLINK_EXT_ACK: the failing dump's NLMSG_DONE carries NLM_F_ACK_TLVS and
/// the Linux extack message; a successful dump's NLMSG_DONE carries neither.
fn smoke_abi_netlink_route_strict_dump_error_extack() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        netlink_set_u32(fd, NETLINK_EXT_ACK, 1)?;
        let replies = rtnl_exchange(fd, &rtnl_dump_request(RTM_GETLINK, 330))?;
        let (_, done) = split_dump(&replies)?;
        if nl_status_of(done) != EINVAL || nl_flags_of(done) & NLM_F_ACK_TLVS == 0 {
            return Err("failed link dump DONE lacked -EINVAL + NLM_F_ACK_TLVS");
        }
        if !window_contains(done, b"Invalid header for link dump\0") {
            return Err("failed link dump DONE lacked the Linux extack message");
        }
        let body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST_DUMP, 331, &body);
        let replies = rtnl_exchange(fd, &req)?;
        let (_, done) = split_dump(&replies)?;
        if nl_status_of(done) != 0 || nl_flags_of(done) & NLM_F_ACK_TLVS != 0 {
            return Err("successful link dump DONE carried an error or extack TLVs");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_dump_error_extack
);

/// `struct ifaddrmsg`.
fn ifaddrmsg_body(
    family: u8,
    prefixlen: u8,
    flags: u8,
    scope: u8,
    index: u32,
) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![family, prefixlen, flags, scope];
    b.extend_from_slice(&index.to_ne_bytes());
    b
}

/// `inet_valid_dump_ifaddr_req` / `inet6_valid_dump_ifaddr_req`.
fn smoke_abi_netlink_route_strict_addr_dump_validation() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        if dump_status(fd, &rtnl_dump_request(RTM_GETADDR, 340))? != EINVAL {
            return Err("strict short ifaddrmsg dump was not DONE(-EINVAL)");
        }
        for family in [RTNL_AF_UNSPEC, RTNL_AF_INET, RTNL_AF_INET6] {
            for body in [
                ifaddrmsg_body(family, 8, 0, 0, 0),
                ifaddrmsg_body(family, 0, 1, 0, 0),
                ifaddrmsg_body(family, 0, 0, 254, 0),
            ] {
                let req = rtnl_request(RTM_GETADDR, NLM_F_REQUEST_DUMP, 341, &body);
                if dump_status(fd, &req)? != EINVAL {
                    return Err(
                        "strict addr dump with prefixlen/flags/scope was not DONE(-EINVAL)",
                    );
                }
            }
            // Only IFA_TARGET_NETNSID is a dump attribute.
            let mut body = ifaddrmsg_body(family, 0, 0, 0, 0);
            push_nlattr(&mut body, 2, &[127, 0, 0, 1]); // IFA_LOCAL (IPv4 policy: U32)
            let req = rtnl_request(RTM_GETADDR, NLM_F_REQUEST_DUMP, 342, &body);
            let want = if family == RTNL_AF_INET6 {
                ERANGE
            } else {
                EINVAL
            };
            // ifa_ipv6_policy[IFA_LOCAL] needs 16 bytes, so the IPv6 parse
            // fails policy (-ERANGE) before the attribute loop.
            if dump_status(fd, &req)? != want {
                return Err("strict addr dump with IFA_LOCAL had the wrong DONE errno");
            }
            let mut body = ifaddrmsg_body(family, 0, 0, 0, 0);
            push_nlattr(&mut body, 10, &3i32.to_ne_bytes()); // IFA_TARGET_NETNSID
            let req = rtnl_request(RTM_GETADDR, NLM_F_REQUEST_DUMP, 343, &body);
            if dump_status(fd, &req)? != EINVAL {
                return Err("strict addr dump with an unknown netnsid was not DONE(-EINVAL)");
            }
            // A missing device: -ENODEV, still inside the dump.
            let req = rtnl_request(
                RTM_GETADDR,
                NLM_F_REQUEST_DUMP,
                344,
                &ifaddrmsg_body(family, 0, 0, 0, 0x0FFF_FFFF),
            );
            if dump_status(fd, &req)? != ENODEV {
                return Err("strict addr dump of a missing ifindex was not DONE(-ENODEV)");
            }
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_addr_dump_validation
);

/// POSITIVE: a strict ifa_index selects that device's addresses and marks
/// every entry and the NLMSG_DONE (cb->answer_flags) NLM_F_DUMP_FILTERED.
fn smoke_abi_netlink_route_strict_addr_dump_index_filter() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        let req = rtnl_request(
            RTM_GETADDR,
            NLM_F_REQUEST_DUMP,
            345,
            &ifaddrmsg_body(RTNL_AF_UNSPEC, 0, 0, 0, 1),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if nl_status_of(done) != 0 || nl_flags_of(done) & NLM_F_DUMP_FILTERED == 0 {
            return Err("filtered addr dump DONE was not 0 + NLM_F_DUMP_FILTERED");
        }
        let mut families = (false, false);
        for m in entries {
            let index = u32::from_ne_bytes(m[20..24].try_into().unwrap());
            if nlmsg_type_of(m) != RTM_NEWADDR
                || index != 1
                || nl_flags_of(m) & NLM_F_DUMP_FILTERED == 0
            {
                return Err("filtered addr dump entry was off-device or unmarked");
            }
            match m[NLMSG_HDRLEN] {
                RTNL_AF_INET => families.0 = true,
                RTNL_AF_INET6 => families.1 = true,
                _ => return Err("filtered addr dump entry had a bad family"),
            }
        }
        if families != (true, true) {
            return Err("AF_UNSPEC addr dump did not cover both IPv4 and IPv6 of lo");
        }
        // A clean unfiltered strict dump is not marked filtered.
        let req = rtnl_request(
            RTM_GETADDR,
            NLM_F_REQUEST_DUMP,
            346,
            &ifaddrmsg_body(RTNL_AF_INET, 0, 0, 0, 0),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if entries.is_empty()
            || nl_flags_of(done) & NLM_F_DUMP_FILTERED != 0
            || entries
                .iter()
                .any(|m| nl_flags_of(m) & NLM_F_DUMP_FILTERED != 0)
        {
            return Err("unfiltered strict addr dump was marked filtered");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_addr_dump_index_filter
);

/// Legacy address dumps ignore the ifaddrmsg header (`inet_dump_addr` reads
/// ifa_index only under strict checking), and a family with no RTM_GETADDR
/// dumpit falls back to `rtnl_dump_all` (every address family).
fn smoke_abi_netlink_route_legacy_addr_dump_ignores_header() -> TestResult {
    with_setup(|| {
        let fd = open_route(false)?;
        let req = rtnl_request(
            RTM_GETADDR,
            NLM_F_REQUEST_DUMP,
            347,
            &ifaddrmsg_body(RTNL_AF_INET, 8, 1, 254, 0x0FFF_FFFF),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if nl_status_of(done) != 0 || !entries.iter().any(|m| window_contains(m, &[127, 0, 0, 1])) {
            return Err("legacy addr dump honoured a bogus ifa_index / header");
        }
        let req = rtnl_request(
            RTM_GETADDR,
            NLM_F_REQUEST_DUMP,
            348,
            &ifaddrmsg_body(RTNL_AF_PACKET, 0, 0, 0, 0),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        let v4 = entries.iter().any(|m| m[NLMSG_HDRLEN] == RTNL_AF_INET);
        let v6 = entries.iter().any(|m| m[NLMSG_HDRLEN] == RTNL_AF_INET6);
        if nl_status_of(done) != 0 || !v4 || !v6 {
            return Err("AF_PACKET addr dump did not fall back to rtnl_dump_all");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_legacy_addr_dump_ignores_header
);

/// `struct rtmsg`.
fn rtmsg_body(family: u8, dst_len: u8, table: u8, flags: u32) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![family, dst_len, 0, 0, table, 0, 0, 0];
    b.extend_from_slice(&flags.to_ne_bytes());
    b
}

/// `ip_valid_fib_dump_req` + `inet_dump_fib` / `inet6_dump_fib`.
fn smoke_abi_netlink_route_strict_route_dump_validation() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        if dump_status(fd, &rtnl_dump_request(RTM_GETROUTE, 350))? != EINVAL {
            return Err("strict short rtmsg dump was not DONE(-EINVAL)");
        }
        for body in [
            rtmsg_body(RTNL_AF_INET, 8, 0, 0),
            rtmsg_body(RTNL_AF_INET, 0, 0, 0x100), // RTM_F_NOTIFY is not a dump flag
        ] {
            let req = rtnl_request(RTM_GETROUTE, NLM_F_REQUEST_DUMP, 351, &body);
            if dump_status(fd, &req)? != EINVAL {
                return Err("strict route dump with bad header was not DONE(-EINVAL)");
            }
        }
        let mut body = rtmsg_body(RTNL_AF_INET, 0, 0, 0);
        push_nlattr(&mut body, 6, &1u32.to_ne_bytes()); // RTA_PRIORITY
        let req = rtnl_request(RTM_GETROUTE, NLM_F_REQUEST_DUMP, 352, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict route dump with RTA_PRIORITY was not DONE(-EINVAL)");
        }
        let mut body = rtmsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 4, &0x0FFF_FFFFu32.to_ne_bytes()); // RTA_OIF
        let req = rtnl_request(RTM_GETROUTE, NLM_F_REQUEST_DUMP, 353, &body);
        if dump_status(fd, &req)? != ENODEV {
            return Err("strict route dump with a missing RTA_OIF was not DONE(-ENODEV)");
        }
        // A missing table is -ENOENT only for the table's own family.
        for (family, want) in [
            (RTNL_AF_INET, ENOENT),
            (RTNL_AF_INET6, ENOENT),
            (RTNL_AF_UNSPEC, 0),
        ] {
            let req = rtnl_request(
                RTM_GETROUTE,
                NLM_F_REQUEST_DUMP,
                354,
                &rtmsg_body(family, 0, 77, 0),
            );
            if dump_status(fd, &req)? != want {
                return Err("strict route dump of a missing table had the wrong DONE errno");
            }
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_route_dump_validation
);

/// POSITIVE: strict route dumps mark every entry NLM_F_DUMP_FILTERED
/// (`dump_exceptions` is off), and the NLMSG_DONE only when a filter is set.
/// Legacy dumps ignore rtm_table.
fn smoke_abi_netlink_route_route_dump_filter_flags() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        let req = rtnl_request(
            RTM_GETROUTE,
            NLM_F_REQUEST_DUMP,
            355,
            &rtmsg_body(RTNL_AF_INET, 0, 0, 0),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if entries.is_empty()
            || nl_status_of(done) != 0
            || nl_flags_of(done) & NLM_F_DUMP_FILTERED != 0
            || entries
                .iter()
                .any(|m| nl_flags_of(m) & NLM_F_DUMP_FILTERED == 0)
        {
            return Err("strict unfiltered route dump flags differ from Linux");
        }
        let req = rtnl_request(
            RTM_GETROUTE,
            NLM_F_REQUEST_DUMP,
            356,
            &rtmsg_body(RTNL_AF_INET, 0, 255, 0),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if entries.is_empty()
            || nl_flags_of(done) & NLM_F_DUMP_FILTERED == 0
            || entries.iter().any(|m| m[NLMSG_HDRLEN + 4] != 255)
        {
            return Err("strict local-table route dump was not filtered to table 255");
        }
        close_fd(fd);

        let fd = open_route(false)?;
        let req = rtnl_request(
            RTM_GETROUTE,
            NLM_F_REQUEST_DUMP,
            357,
            &rtmsg_body(RTNL_AF_INET, 0, 254, 0),
        );
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, _) = split_dump(&replies)?;
        if !entries.iter().any(|m| m[NLMSG_HDRLEN + 4] == 255) {
            return Err("legacy route dump filtered by rtm_table");
        }
        if entries
            .iter()
            .any(|m| nl_flags_of(m) & NLM_F_DUMP_FILTERED != 0)
        {
            return Err("legacy route dump entries were marked filtered");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_route_dump_filter_flags
);

/// `struct ndmsg`.
fn ndmsg_body(family: u8, ifindex: i32, state: u16, flags: u8) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![family, 0, 0, 0];
    b.extend_from_slice(&ifindex.to_ne_bytes());
    b.extend_from_slice(&state.to_ne_bytes());
    b.push(flags);
    b.push(0);
    b
}

/// `neigh_valid_dump_req` (strict).
fn smoke_abi_netlink_route_strict_neigh_dump_validation() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        if dump_status(fd, &rtnl_dump_request(RTM_GETNEIGH, 360))? != EINVAL {
            return Err("strict short ndmsg dump was not DONE(-EINVAL)");
        }
        for body in [
            ndmsg_body(RTNL_AF_INET, 1, 0, 0),    // ndm_ifindex
            ndmsg_body(RTNL_AF_INET, 0, 0x02, 0), // ndm_state
            ndmsg_body(RTNL_AF_INET, 0, 0, 0x80), // ndm_flags other than NTF_PROXY
        ] {
            let req = rtnl_request(RTM_GETNEIGH, NLM_F_REQUEST_DUMP, 361, &body);
            if dump_status(fd, &req)? != EINVAL {
                return Err("strict neigh dump with header values was not DONE(-EINVAL)");
            }
        }
        let mut body = ndmsg_body(RTNL_AF_INET, 0, 0, 0);
        push_nlattr(&mut body, 1, &[10, 0, 0, 1]); // NDA_DST
        let req = rtnl_request(RTM_GETNEIGH, NLM_F_REQUEST_DUMP, 362, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict neigh dump with NDA_DST was not DONE(-EINVAL)");
        }
        // POSITIVE: NDA_IFINDEX is the dump's device filter; NTF_PROXY is
        // an allowed flag (proxy table).
        let mut body = ndmsg_body(RTNL_AF_INET, 0, 0, 0);
        push_nlattr(&mut body, 8, &1u32.to_ne_bytes());
        for req in [
            rtnl_request(RTM_GETNEIGH, NLM_F_REQUEST_DUMP, 363, &body),
            rtnl_request(
                RTM_GETNEIGH,
                NLM_F_REQUEST_DUMP,
                364,
                &ndmsg_body(RTNL_AF_INET6, 0, 0, 0x08),
            ),
        ] {
            if dump_status(fd, &req)? != 0 {
                return Err("strict neigh dump rejected a valid request");
            }
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_neigh_dump_validation
);

/// `fib_valid_dumprule_req` (strict) and `fib_nl_dumprule`'s family lookup
/// (-EAFNOSUPPORT in either mode).
fn smoke_abi_netlink_route_rule_dump_validation() -> TestResult {
    with_setup(|| {
        let rule = |family: u8, table: u8| {
            let mut b = alloc::vec![family, 0, 0, 0, table, 0, 0, 0];
            b.extend_from_slice(&0u32.to_ne_bytes());
            b
        };
        let fd = open_route(true)?;
        if dump_status(fd, &rtnl_dump_request(RTM_GETRULE, 370))? != EINVAL {
            return Err("strict short fib_rule_hdr dump was not DONE(-EINVAL)");
        }
        let req = rtnl_request(
            RTM_GETRULE,
            NLM_F_REQUEST_DUMP,
            371,
            &rule(RTNL_AF_INET, 254),
        );
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict rule dump with a table was not DONE(-EINVAL)");
        }
        let mut body = rule(RTNL_AF_INET, 0);
        push_nlattr(&mut body, 6, &0u32.to_ne_bytes()); // FRA_PRIORITY
        let req = rtnl_request(RTM_GETRULE, NLM_F_REQUEST_DUMP, 372, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict rule dump with attributes was not DONE(-EINVAL)");
        }
        let req = rtnl_request(RTM_GETRULE, NLM_F_REQUEST_DUMP, 373, &rule(RTNL_AF_INET, 0));
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if entries.len() != 3 || nl_status_of(done) != 0 {
            return Err("strict IPv4 rule dump did not return the three default rules");
        }
        let req = rtnl_request(
            RTM_GETRULE,
            NLM_F_REQUEST_DUMP,
            374,
            &rule(RTNL_AF_PACKET, 0),
        );
        if dump_status(fd, &req)? != EAFNOSUPPORT {
            return Err("strict rule dump of a family without rules was not -EAFNOSUPPORT");
        }
        close_fd(fd);
        let fd = open_route(false)?;
        let req = rtnl_request(RTM_GETRULE, NLM_F_REQUEST_DUMP, 375, &[RTNL_AF_PACKET]);
        if dump_status(fd, &req)? != EAFNOSUPPORT {
            return Err("legacy rule dump of a family without rules was not -EAFNOSUPPORT");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_rule_dump_validation
);

/// Traffic-control dumps have no strict validator: `tc_dump_qdisc` fails a
/// short tcmsg (liberal `nlmsg_parse` → -EINVAL) and policy violations
/// (-ERANGE), and dumps the device tcm_ifindex alone when there is one;
/// `tc_dump_tfilter` and `tc_dump_tclass` treat a short tcmsg as empty;
/// `tc_dump_action` needs a tcamsg.
fn smoke_abi_netlink_route_tc_dump_validation() -> TestResult {
    with_setup(|| {
        let tcmsg = |ifindex: i32| {
            let mut b = alloc::vec![0u8, 0, 0, 0];
            b.extend_from_slice(&ifindex.to_ne_bytes());
            b.extend_from_slice(&[0u8; 12]);
            b
        };
        let fd = open_route(false)?;
        if dump_status(fd, &rtnl_dump_request(RTM_GETQDISC, 380))? != EINVAL {
            return Err("short tcmsg qdisc dump was not DONE(-EINVAL)");
        }
        let mut body = tcmsg(0);
        push_nlattr(&mut body, 10, &[1, 0, 0, 0]); // TCA_DUMP_INVISIBLE is a flag
        let req = rtnl_request(RTM_GETQDISC, NLM_F_REQUEST_DUMP, 381, &body);
        if dump_status(fd, &req)? != ERANGE {
            return Err("qdisc dump with a non-empty flag attribute was not DONE(-ERANGE)");
        }
        let req = rtnl_request(RTM_GETQDISC, NLM_F_REQUEST_DUMP, 382, &tcmsg(0x0FFF_FFFF));
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if !entries.is_empty() || nl_status_of(done) != 0 {
            return Err("qdisc dump of a device that is not there was not empty");
        }
        let req = rtnl_request(RTM_GETQDISC, NLM_F_REQUEST_DUMP, 387, &tcmsg(1));
        let replies = rtnl_exchange(fd, &req)?;
        let (entries, done) = split_dump(&replies)?;
        if entries.is_empty()
            || nl_status_of(done) != 0
            || entries.iter().any(|m| m[20..24] != 1i32.to_ne_bytes())
        {
            return Err("qdisc dump of lo did not hold the qdiscs of lo alone");
        }
        if dump_status(fd, &rtnl_dump_request(RTM_GETTFILTER, 383))? != 0 {
            return Err("short tcmsg filter dump was not an empty dump");
        }
        if dump_status(fd, &rtnl_dump_request(RTM_GETACTION, 384))? != EINVAL {
            return Err("short tcamsg action dump was not DONE(-EINVAL)");
        }
        let req = rtnl_request(RTM_GETACTION, NLM_F_REQUEST_DUMP, 385, &[0, 0, 0, 0]);
        if dump_status(fd, &req)? != 0 {
            return Err("tcamsg action dump was not an empty dump");
        }
        let req = rtnl_request(RTM_GETTCLASS, NLM_F_REQUEST_DUMP, 386, &tcmsg(1));
        if dump_status(fd, &req)? != 0 {
            return Err("class dump was not an empty dump");
        }
        if dump_status(fd, &rtnl_dump_request(RTM_GETTCLASS, 388))? != 0 {
            return Err("short tcmsg class dump was not an empty dump");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_tc_dump_validation
);

/// Families without a dumpit fail before the dump starts:
/// RTM_GETADDRLABEL is registered only for PF_INET6 and RTM_GETMDB only for
/// PF_BRIDGE, so any other family is NLMSG_ERROR(-EOPNOTSUPP). With the
/// right family the strict validators run inside the dump.
fn smoke_abi_netlink_route_family_only_dumps() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        for (msg_type, family) in [
            (RTM_GETADDRLABEL, RTNL_AF_UNSPEC),
            (RTM_GETADDRLABEL, RTNL_AF_INET),
            (RTM_GETMDB, RTNL_AF_UNSPEC),
            (RTM_GETMDB, RTNL_AF_INET6),
        ] {
            let body = [family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let replies =
                rtnl_exchange(fd, &rtnl_request(msg_type, NLM_F_REQUEST_DUMP, 390, &body))?;
            if replies.len() != 1
                || nlmsg_type_of(&replies[0]) != NLMSG_ERROR
                || nl_status_of(&replies[0]) != EOPNOTSUPP
            {
                return Err("dump of an unregistered family was not NLMSG_ERROR(-EOPNOTSUPP)");
            }
        }
        // ip6addrlbl_valid_dump_req: ifal_index must be zero; no trailing data.
        let mut body = alloc::vec![RTNL_AF_INET6, 0, 0, 0];
        body.extend_from_slice(&1u32.to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        let req = rtnl_request(RTM_GETADDRLABEL, NLM_F_REQUEST_DUMP, 391, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict addrlabel dump with ifal_index was not DONE(-EINVAL)");
        }
        let body = [RTNL_AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let req = rtnl_request(RTM_GETADDRLABEL, NLM_F_REQUEST_DUMP, 392, &body);
        if dump_status(fd, &req)? != 0 {
            return Err("strict addrlabel dump rejected a valid request");
        }
        // rtnl_mdb_valid_dump_req: ifindex filtering is not supported.
        let mut body = alloc::vec![RTNL_AF_BRIDGE, 0, 0, 0];
        body.extend_from_slice(&1u32.to_ne_bytes());
        let req = rtnl_request(RTM_GETMDB, NLM_F_REQUEST_DUMP, 393, &body);
        if dump_status(fd, &req)? != EINVAL {
            return Err("strict mdb dump with ifindex was not DONE(-EINVAL)");
        }
        let req = rtnl_request(
            RTM_GETMDB,
            NLM_F_REQUEST_DUMP,
            394,
            &[RTNL_AF_BRIDGE, 0, 0, 0, 0, 0, 0, 0],
        );
        if dump_status(fd, &req)? != 0 {
            return Err("strict mdb dump rejected a valid request");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_family_only_dumps
);

/// `nh_valid_dump_req` parses with NL_VALIDATE_STRICT whether or not the
/// socket asked for strict checking, and accepts every family.
fn smoke_abi_netlink_route_nexthop_dump_validation() -> TestResult {
    with_setup(|| {
        let nhmsg = |family: u8, scope: u8, flags: u32| {
            let mut b = alloc::vec![family, scope, 0, 0];
            b.extend_from_slice(&flags.to_ne_bytes());
            b
        };
        for strict in [false, true] {
            let fd = open_route(strict)?;
            for family in [RTNL_AF_UNSPEC, RTNL_AF_INET, RTNL_AF_INET6] {
                let req = rtnl_request(
                    RTM_GETNEXTHOP,
                    NLM_F_REQUEST_DUMP,
                    400,
                    &nhmsg(family, 0, 0),
                );
                if dump_status(fd, &req)? != 0 {
                    return Err("nexthop dump rejected a valid request");
                }
            }
            if dump_status(fd, &rtnl_dump_request(RTM_GETNEXTHOP, 401))? != EINVAL {
                return Err("short nhmsg nexthop dump was not DONE(-EINVAL)");
            }
            for body in [nhmsg(RTNL_AF_INET, 1, 0), nhmsg(RTNL_AF_INET, 0, 1)] {
                let req = rtnl_request(RTM_GETNEXTHOP, NLM_F_REQUEST_DUMP, 402, &body);
                if dump_status(fd, &req)? != EINVAL {
                    return Err("nexthop dump with header values was not DONE(-EINVAL)");
                }
            }
            // NHA_OIF must be exactly four bytes (NL_VALIDATE_STRICT_ATTRS).
            let mut body = nhmsg(RTNL_AF_INET, 0, 0);
            push_nlattr(&mut body, 5, &[1, 0, 0, 0, 0, 0, 0, 0]);
            let req = rtnl_request(RTM_GETNEXTHOP, NLM_F_REQUEST_DUMP, 403, &body);
            if dump_status(fd, &req)? != EINVAL {
                return Err("nexthop dump with an 8-byte NHA_OIF was not DONE(-EINVAL)");
            }
            // NHA_ID is NLA_UNSPEC in the dump policy (NL_VALIDATE_UNSPEC).
            let mut body = nhmsg(RTNL_AF_INET, 0, 0);
            push_nlattr(&mut body, 1, &1u32.to_ne_bytes());
            let req = rtnl_request(RTM_GETNEXTHOP, NLM_F_REQUEST_DUMP, 404, &body);
            if dump_status(fd, &req)? != EINVAL {
                return Err("nexthop dump with NHA_ID was not DONE(-EINVAL)");
            }
            close_fd(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_nexthop_dump_validation
);

/// `rtnl_valid_getlink_req` (strict doit): only IFLA_IFNAME, IFLA_EXT_MASK,
/// IFLA_TARGET_NETNSID, and IFLA_ALT_IFNAME are accepted; the doit's error is
/// an NLMSG_ERROR (it is not a dump).
fn smoke_abi_netlink_route_strict_getlink_doit_validation() -> TestResult {
    with_setup(|| {
        let fd = open_route(true)?;
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 1, 0);
        push_nlattr(&mut body, 4, &1500u32.to_ne_bytes()); // IFLA_MTU
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST, 410, &body);
        let replies = rtnl_exchange(fd, &req)?;
        if replies.len() != 1
            || nlmsg_type_of(&replies[0]) != NLMSG_ERROR
            || nl_status_of(&replies[0]) != EINVAL
        {
            return Err("strict RTM_GETLINK doit with IFLA_MTU was not NLMSG_ERROR(-EINVAL)");
        }
        let mut body = ifinfomsg_body(RTNL_AF_UNSPEC, 0, 0, 0);
        push_nlattr(&mut body, 3, b"lo\0"); // IFLA_IFNAME
        push_nlattr(&mut body, 29, &1u32.to_ne_bytes()); // IFLA_EXT_MASK
        let req = rtnl_request(RTM_GETLINK, NLM_F_REQUEST, 411, &body);
        let replies = rtnl_exchange(fd, &req)?;
        if replies.len() != 1
            || nlmsg_type_of(&replies[0]) != RTM_NEWLINK
            || nl_seq_of(&replies[0]) != 411
        {
            return Err("strict RTM_GETLINK doit by IFLA_IFNAME did not return lo");
        }
        close_fd(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_route_strict_getlink_doit_validation
);

fn smoke_abi_netlink_uevent_recv() -> TestResult {
    with_setup(|| {
        // The uevent monitor starts at the ring tail, so create the socket
        // FIRST, then emit — a tail-started reader only sees future events.
        let fd = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        let (addr, alen) = netlink_sockaddr(1);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind(NETLINK_KOBJECT_UEVENT) failed");
        }
        // Emit a synthetic hotplug event via the kernel uevent API.
        narf_filesystem::uevent::emit(
            narf_filesystem::uevent::UeventAction::Add,
            alloc::string::String::from("/devices/abi-netlink-test"),
            alloc::string::String::from("net"),
        );
        let queued = netlink_inq(fd)? as i64;
        if queued <= 4 {
            return Err("SIOCINQ did not report the pending uevent");
        }
        let sized = call(
            Syscall::SocketRecv.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: 0,
                arg2: 0,
                arg3: MSG_DONTWAIT | 0x02 | 0x20,
                arg4: 0,
                arg5: 0,
            },
        )
        .ok_or("zero-length uevent MSG_PEEK|MSG_TRUNC status")?;
        if sized != queued {
            return Err("zero-length uevent probe did not return complete datagram length");
        }
        let mut short = [0u8; 4];
        let peeked = netlink_recv_flags(fd, &mut short, MSG_DONTWAIT | 0x02 | 0x20)
            .ok_or("uevent MSG_PEEK|MSG_TRUNC status")?;
        if peeked != queued {
            return Err("uevent MSG_TRUNC did not return the complete datagram length");
        }
        // recv the event; the netlink wire text begins "add@<devpath>".
        let mut buf = [0u8; 512];
        let n = netlink_recv(fd, &mut buf).ok_or("recv status")?;
        if n <= 0 {
            return Err("uevent recv returned no bytes after emit");
        }
        let n = n as usize;
        if !window_contains(&buf[..n], b"add@/devices/abi-netlink-test") {
            return Err("uevent recv did not carry the emitted action@devpath header");
        }
        if !window_contains(&buf[..n], b"SUBSYSTEM=net") {
            return Err("uevent recv did not carry the emitted SUBSYSTEM");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_uevent_recv);

/// Kernel uevent multicast reaches ONLY group-1 subscribers. A
/// `NETLINK_KOBJECT_UEVENT` socket bound with `nl_groups == 0` must receive
/// nothing from the kernel.
///
/// Linux ref: `net/netlink/af_netlink.c`. `netlink_bind` records the bind's
/// `nl_groups` mask as the socket's multicast membership
/// (`netlink_update_subscriptions` / `nlk->groups`), and kernel-originated
/// broadcast (`netlink_broadcast` → `do_one_broadcast`) walks `nl_table`'s
/// `mc_list` and skips any socket that is not a member of the destination
/// group. Group 1 is the kernel uevent group (`MONITOR_GROUP_KERNEL`); a
/// socket bound with groups=0 joined no group and is not on `mc_list`, so
/// `kobject_uevent_env`'s broadcast never reaches it.
///
/// This is load-bearing for udev. `systemd-udevd` creates its per-worker
/// device monitor with `device_monitor_new_full(&worker_monitor,
/// MONITOR_GROUP_NONE, -1)` — groups=0 on purpose, because a worker monitor
/// exists ONLY to receive the manager's unicast hand-offs, never the kernel
/// multicast. NARF attached the kernel uevent ring reader to every proto-15
/// socket unconditionally, so every worker also got the ring INCLUDING the
/// boot-coldplug replay. Measured on the Fedora systemd gate: SEQNUM=2 was
/// processed SEVEN times, by workers that were each forked exactly once. A
/// worker re-processing a device-node device replies with
/// `INOTIFY_WATCH_REMOVE=1` for an event the manager never sent it, which
/// trips `assert(worker->event)` in `udev-manager.c:1199` and aborts the
/// daemon.
///
/// The group-1 socket in the same test is not decoration: it is what keeps
/// this from being satisfiable by breaking kernel uevent delivery outright.
fn smoke_abi_netlink_uevent_group_none_gets_nothing() -> TestResult {
    with_setup(|| {
        // Both monitors must exist BEFORE the emit — a tail-started reader
        // only ever sees future events, so a socket created after the emit
        // would report "nothing" for a reason unrelated to membership.
        let worker = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        // The udev worker-monitor shape: MONITOR_GROUP_NONE == nl_groups 0.
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(worker, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind(NETLINK_KOBJECT_UEVENT, groups=0) failed");
        }
        // The udev manager-monitor shape: MONITOR_GROUP_KERNEL == group 1.
        let manager = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        let (addr, alen) = netlink_sockaddr(1);
        if call(
            Syscall::SocketBind.raw(),
            a2(manager, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind(NETLINK_KOBJECT_UEVENT, groups=1) failed");
        }

        narf_filesystem::uevent::emit(
            narf_filesystem::uevent::UeventAction::Add,
            alloc::string::String::from("/devices/abi-netlink-group-none"),
            alloc::string::String::from("net"),
        );

        let mut buf = [0u8; 512];
        if netlink_recv_flags(worker, &mut buf, MSG_DONTWAIT).ok_or("groups=0 recv status")?
            != EAGAIN
        {
            return Err("a groups=0 netlink socket received a kernel uevent — Linux delivers kernel uevent multicast only to group-1 subscribers");
        }

        // The positive half: a real group-1 subscriber still gets the event.
        let mut buf = [0u8; 512];
        let n =
            netlink_recv_flags(manager, &mut buf, MSG_DONTWAIT).ok_or("groups=1 recv status")?;
        if n <= 0 {
            return Err("a groups=1 netlink socket did not receive the kernel uevent");
        }
        if !window_contains(&buf[..n as usize], b"add@/devices/abi-netlink-group-none") {
            return Err("the group-1 subscriber's datagram was not the emitted uevent");
        }

        let _ = call(Syscall::Close.raw(), a0(worker));
        let _ = call(Syscall::Close.raw(), a0(manager));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_uevent_group_none_gets_nothing
);

/// An UNBOUND `NETLINK_KOBJECT_UEVENT` socket receives no kernel uevents.
///
/// Linux ref: multicast membership is established only by `netlink_bind`
/// (or `NETLINK_ADD_MEMBERSHIP`); a socket that never bound has an empty
/// `nlk->groups` and is not on the protocol's `mc_list`, so
/// `netlink_broadcast` never considers it. `socket()` alone subscribes to
/// nothing.
fn smoke_abi_netlink_uevent_unbound_gets_nothing() -> TestResult {
    with_setup(|| {
        // Created before the emit so a tail-started reader WOULD see the
        // event if delivery were not membership-gated.
        let fd = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        narf_filesystem::uevent::emit(
            narf_filesystem::uevent::UeventAction::Add,
            alloc::string::String::from("/devices/abi-netlink-unbound"),
            alloc::string::String::from("net"),
        );
        let mut buf = [0u8; 512];
        if netlink_recv_flags(fd, &mut buf, MSG_DONTWAIT).ok_or("unbound recv status")? != EAGAIN {
            return Err("an unbound netlink socket received a kernel uevent — Linux grants multicast membership only at bind");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_uevent_unbound_gets_nothing
);

/// `MSG_PEEK` on a connectionless AF_UNIX datagram must NOT consume the
/// datagram: the next receive has to return the same message again.
///
/// The connectionless receive branch ignores its flags entirely and always
/// pops the inbox, so a peek destroys the message it was only supposed to
/// look at. Every size-probe consumer is affected — systemd's
/// `next_datagram_size_fd()` is exactly `recv(fd, NULL, 0, MSG_PEEK|MSG_TRUNC)`
/// and is what `sd-device-monitor` calls before every real receive, so a
/// peek that eats the datagram silently loses it.
///
/// Linux ref: `unix_dgram_recvmsg` — MSG_PEEK takes a reference to the skb
/// and leaves it on the queue.
fn smoke_abi_socket_unix_dgram_msg_peek_does_not_consume() -> TestResult {
    with_setup(|| {
        const MSG_PEEK: u64 = 0x02;
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"\0narf-peek-dgram");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind of the abstract datagram receiver failed");
        }
        let tx = open_unix(SOCK_DGRAM)?;
        for payload in [b"FIRST---".as_ref(), b"SECOND--".as_ref()] {
            let sent = call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: tx,
                    arg1: payload.as_ptr() as u64,
                    arg2: payload.len() as u64,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                    ..SyscallArgs::default()
                },
            );
            if sent != Some(payload.len() as i64) {
                return Err("sendto of a test datagram failed");
            }
        }

        // Peek: must return the FIRST datagram and leave it queued.
        let mut peek = [0u8; 16];
        let n = call(
            Syscall::SocketRecv.raw(),
            a3(rx, peek.as_mut_ptr() as u64, peek.len() as u64, MSG_PEEK),
        )
        .ok_or("MSG_PEEK recv status")?;
        if n != 8 || &peek[..8] != b"FIRST---" {
            return Err("MSG_PEEK did not return the first datagram");
        }

        // A real receive must still see FIRST — the peek consumed nothing.
        let mut first = [0u8; 16];
        let n = call(
            Syscall::SocketRecv.raw(),
            a3(rx, first.as_mut_ptr() as u64, first.len() as u64, 0),
        )
        .ok_or("recv-after-peek status")?;
        if n != 8 || &first[..8] != b"FIRST---" {
            return Err("MSG_PEEK consumed the datagram it only peeked at");
        }

        // And the queue must still hold the second, in order.
        let mut second = [0u8; 16];
        let n = call(
            Syscall::SocketRecv.raw(),
            a3(rx, second.as_mut_ptr() as u64, second.len() as u64, 0),
        )
        .ok_or("second recv status")?;
        if n != 8 || &second[..8] != b"SECOND--" {
            return Err("datagram order was not preserved across a peek");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_dgram_msg_peek_does_not_consume
);

/// `recv(fd, NULL, 0, MSG_PEEK|MSG_TRUNC)` on a connectionless AF_UNIX
/// datagram must report the FULL datagram length, not the number of bytes
/// copied (zero, for this probe shape).
///
/// This is systemd's `next_datagram_size_fd()` verbatim, and it is how
/// `sd-device-monitor` sizes its receive buffer before every real recvmsg:
/// answer 0 and it allocates nothing and then rejects the message as short
/// (libudev drops anything under 32 bytes). Pairs with the peek test above —
/// the probe is useless unless it is BOTH non-destructive and correctly
/// sized.
fn smoke_abi_socket_unix_dgram_peek_trunc_reports_full_size() -> TestResult {
    with_setup(|| {
        const MSG_PEEK: u64 = 0x02;
        const MSG_TRUNC_F: u64 = 0x20;
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"\0narf-peektrunc-dgram");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind of the abstract datagram receiver failed");
        }
        let tx = open_unix(SOCK_DGRAM)?;
        let payload = b"READY=1\nSTATUS=probe-me\n";
        if call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: tx,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: addr.as_ptr() as u64,
                arg5: alen,
                ..SyscallArgs::default()
            },
        ) != Some(payload.len() as i64)
        {
            return Err("sendto of the probe datagram failed");
        }

        // Zero-length probe: NULL buffer, length 0.
        let sized = call(
            Syscall::SocketRecv.raw(),
            a3(rx, 0, 0, MSG_PEEK | MSG_TRUNC_F),
        )
        .ok_or("size-probe status")?;
        if sized != payload.len() as i64 {
            return Err("MSG_PEEK|MSG_TRUNC size probe did not report the full datagram length");
        }

        // A short buffer must report the full length too, while copying only
        // what fits.
        let mut short = [0u8; 4];
        let sized = call(
            Syscall::SocketRecv.raw(),
            a3(
                rx,
                short.as_mut_ptr() as u64,
                short.len() as u64,
                MSG_PEEK | MSG_TRUNC_F,
            ),
        )
        .ok_or("short-probe status")?;
        if sized != payload.len() as i64 {
            return Err("MSG_TRUNC with a short buffer did not report the full datagram length");
        }

        // And the probes consumed nothing: the real receive still gets it all.
        let mut full = [0u8; 64];
        let n = call(
            Syscall::SocketRecv.raw(),
            a3(rx, full.as_mut_ptr() as u64, full.len() as u64, 0),
        )
        .ok_or("real recv status")?;
        if n != payload.len() as i64 || &full[..payload.len()] != payload {
            return Err("size probes consumed or corrupted the datagram");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_dgram_peek_trunc_reports_full_size
);

/// A connectionless AF_UNIX datagram's ancillary data belongs to the RECORD
/// that carried it, not to the socket. Two tasks receiving on one shared
/// socket must each get the credentials of the datagram THEY dequeued.
///
/// `SocketFile` keeps `last_recv_cred` / `last_recv_fds` as socket-global
/// slots: `dispatch_op(Recv)` writes them at dequeue, and the recvmsg
/// syscall reads them back afterwards. That is not atomic per record. Any
/// second receiver that dequeues in the window between the first receiver's
/// dequeue and its ancillary extraction overwrites the slots, and the first
/// receiver reports the SECOND sender's identity.
///
/// This is the shape `systemd-udevd` trips over. Its manager identifies which
/// worker sent a notification purely from SCM_CREDENTIALS
/// (`hashmap_get(manager->workers, &sender)`); attribute a worker's
/// `INOTIFY_WATCH_REMOVE=1` to a DIFFERENT, idle worker and the manager hits
/// `assert(worker->event)` at udev-manager.c:1199 and aborts the daemon.
///
/// Driven at the socket layer on purpose: the syscall path performs dequeue
/// and extraction inside one call, so it cannot express the interleaving that
/// the bug requires.
fn smoke_abi_socket_unix_dgram_ancillary_is_per_record() -> TestResult {
    use crate::socket::{SockAddr, SocketFile, SocketOp, SocketOpResult, AF_UNIX, SOCK_DGRAM};
    with_setup(|| {
        const SENDER_A: u64 = 0xDA01;
        const SENDER_A_PID: u64 = 7001;
        const SENDER_B: u64 = 0xDA02;
        const SENDER_B_PID: u64 = 7002;
        const RECEIVER_1: u64 = 0xDA11;
        const RECEIVER_2: u64 = 0xDA12;

        let addr = SockAddr {
            family: AF_UNIX,
            body: b"\0narf-ancillary-per-record".to_vec(),
        };
        let rx = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        if !matches!(
            rx.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
            SocketOpResult::Ok(0)
        ) {
            return Err("bind of the shared datagram receiver failed");
        }
        let passcred = 1u32.to_ne_bytes();
        if !matches!(
            rx.dispatch_op(SocketOp::SetSockOpt {
                level: SOL_SOCKET as u32,
                name: SO_PASSCRED as u32,
                value: &passcred,
            }),
            SocketOpResult::Ok(0)
        ) {
            return Err("enabling SO_PASSCRED on shared datagram receiver failed");
        }

        // Two senders with distinct identities, exactly like two udev workers.
        for (task, pid, payload) in [
            (SENDER_A, SENDER_A_PID, b"FROM-A--".as_ref()),
            (SENDER_B, SENDER_B_PID, b"FROM-B--".as_ref()),
        ] {
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
            set_task(task);
            let tx = SocketFile::new(AF_UNIX, SOCK_DGRAM);
            match tx.dispatch_op(SocketOp::Send {
                buf: payload,
                flags: 0,
                addr: Some(addr.clone()),
            }) {
                SocketOpResult::Ok(_) => {}
                _ => return Err("sender could not enqueue its datagram"),
            }
        }

        // Interleave: BOTH receivers dequeue before EITHER extracts its
        // ancillary data. This is the window a real recvmsg leaves open while
        // it copies the payload out to userspace.
        let mut buf1 = [0u8; 16];
        let mut buf2 = [0u8; 16];
        set_task(RECEIVER_1);
        let first = rx.dispatch_op(SocketOp::Recv {
            buf: &mut buf1,
            flags: 0,
        });
        set_task(RECEIVER_2);
        let second = rx.dispatch_op(SocketOp::Recv {
            buf: &mut buf2,
            flags: 0,
        });
        if !matches!(first, SocketOpResult::Received { .. })
            || !matches!(second, SocketOpResult::Received { .. })
        {
            return Err("both receivers should have dequeued a datagram");
        }
        if &buf1[..8] != b"FROM-A--" || &buf2[..8] != b"FROM-B--" {
            return Err("datagrams were not delivered FIFO to the two receivers");
        }

        // Now each extracts. Each must see ITS OWN record's sender.
        set_task(RECEIVER_1);
        let cred1 = rx
            .recvmsg_cred()
            .ok_or("first receiver had no credentials")?;
        set_task(RECEIVER_2);
        let cred2 = rx
            .recvmsg_cred()
            .ok_or("second receiver had no credentials")?;

        if cred1.pid as u64 != SENDER_A_PID {
            return Err(
                "first receiver reported the wrong sender pid — socket-global ancillary slots were overwritten by the second receiver's dequeue",
            );
        }
        if cred2.pid as u64 != SENDER_B_PID {
            return Err("second receiver reported the wrong sender pid");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_dgram_ancillary_is_per_record
);

/// Connected DGRAM/SEQPACKET rings need the same per-receiving-task stash as
/// named datagram inboxes. Two readers may dequeue before either syscall has
/// copied ancillary output back to userspace.
fn smoke_abi_socket_connected_dgram_ancillary_is_per_record() -> TestResult {
    use crate::socket::{SocketFile, SocketOp, SocketOpResult, SOCK_DGRAM};
    with_setup(|| {
        const SENDER_A: u64 = FAKE_TASK + 20;
        const SENDER_A_PID: u64 = 7201;
        const SENDER_B: u64 = FAKE_TASK + 21;
        const SENDER_B_PID: u64 = 7202;
        const RECEIVER_A: u64 = FAKE_TASK + 22;
        const RECEIVER_B: u64 = FAKE_TASK + 23;
        let (tx, rx) = SocketFile::unix_pair(SOCK_DGRAM);
        let on = 1u32.to_ne_bytes();
        if !matches!(
            rx.dispatch_op(SocketOp::SetSockOpt {
                level: SOL_SOCKET as u32,
                name: SO_PASSCRED as u32,
                value: &on,
            }),
            SocketOpResult::Ok(0)
        ) {
            return Err("enabling SO_PASSCRED on connected receiver failed");
        }
        for (task, pid, payload) in [
            (SENDER_A, SENDER_A_PID, b"packet-a".as_ref()),
            (SENDER_B, SENDER_B_PID, b"packet-b".as_ref()),
        ] {
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
            set_task(task);
            if !matches!(
                tx.dispatch_op(SocketOp::Send {
                    buf: payload,
                    flags: 0,
                    addr: None,
                }),
                SocketOpResult::Ok(8)
            ) {
                return Err("connected datagram send failed");
            }
        }

        let mut first = [0u8; 8];
        let mut second = [0u8; 8];
        set_task(RECEIVER_A);
        if !matches!(
            rx.dispatch_op(SocketOp::Recv {
                buf: &mut first,
                flags: 0,
            }),
            SocketOpResult::Received { n: 8, .. }
        ) {
            return Err("first connected receiver failed");
        }
        set_task(RECEIVER_B);
        if !matches!(
            rx.dispatch_op(SocketOp::Recv {
                buf: &mut second,
                flags: 0,
            }),
            SocketOpResult::Received { n: 8, .. }
        ) {
            return Err("second connected receiver failed");
        }
        set_task(RECEIVER_A);
        let cred_a = rx
            .recvmsg_cred()
            .ok_or("first connected credential missing")?;
        set_task(RECEIVER_B);
        let cred_b = rx
            .recvmsg_cred()
            .ok_or("second connected credential missing")?;
        if u64::from(cred_a.pid) != SENDER_A_PID || u64::from(cred_b.pid) != SENDER_B_PID {
            return Err("connected record credentials crossed between receiving tasks");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_connected_dgram_ancillary_is_per_record
);

/// Datagram ORDER on a bound AF_UNIX receiver is global, not per-sender-
/// socket: messages must be dequeued in the order they were sent, even when
/// each one came from a DIFFERENT sender socket.
///
/// This is `sd_notify()`'s shape exactly. It does not keep a socket around —
/// every call opens a fresh `AF_UNIX SOCK_DGRAM`, sends one datagram to
/// `$NOTIFY_SOCKET`, and closes it. So a udev worker's three notifications
/// (`INOTIFY_WATCH_REMOVE=1`, then `INOTIFY_WATCH_ADD=1`, then
/// `PROCESSED=1`) arrive from three unrelated sockets, and the manager's
/// correctness depends on seeing them in that order.
///
/// Reordering them is not a cosmetic fault. `on_worker_notify` DETACHES the
/// worker's event for `PROCESSED=1` (udev-manager.c:1218) and asserts the
/// event is present for `INOTIFY_WATCH_*` (:1199) — so a `PROCESSED=1`
/// overtaking an earlier `INOTIFY_WATCH_REMOVE=1` from the same worker makes
/// the manager abort. Every other route to that abort has been measured
/// closed, which is why this ordering is worth pinning explicitly.
fn smoke_abi_socket_unix_dgram_fifo_across_sender_sockets() -> TestResult {
    with_setup(|| {
        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"\0narf-notify-order");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind of the notify-order receiver failed");
        }

        // A worker's three notifications, each from its own fresh socket.
        const MSGS: [&[u8]; 3] = [
            b"INOTIFY_WATCH_REMOVE=1",
            b"INOTIFY_WATCH_ADD=1---",
            b"PROCESSED=1-----------",
        ];
        for payload in MSGS {
            let tx = open_unix(SOCK_DGRAM)?;
            if call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: tx,
                    arg1: payload.as_ptr() as u64,
                    arg2: payload.len() as u64,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                    ..SyscallArgs::default()
                },
            ) != Some(payload.len() as i64)
            {
                return Err("sd_notify-shaped send failed");
            }
            // sd_notify closes immediately; a queued datagram must outlive
            // the socket that sent it.
            let _ = call(Syscall::Close.raw(), a0(tx));
        }

        for (i, expect) in MSGS.iter().enumerate() {
            let mut buf = [0u8; 32];
            let n = call(
                Syscall::SocketRecv.raw(),
                a3(rx, buf.as_mut_ptr() as u64, buf.len() as u64, 0),
            )
            .ok_or("recv status")?;
            if n != expect.len() as i64 {
                return Err("a queued datagram did not survive its sender socket closing");
            }
            if &buf[..expect.len()] != *expect {
                return match i {
                    0 => Err("first notification was not delivered first"),
                    1 => Err("notifications from distinct sender sockets were reordered"),
                    _ => Err("PROCESSED=1 overtook an earlier notification"),
                };
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_dgram_fifo_across_sender_sockets
);

/// The same ordering guarantee when the senders are different TASKS, which
/// is the real udev topology: many workers notifying one manager. Interleave
/// them so a per-sender queue would be visible as reordering.
fn smoke_abi_socket_unix_dgram_fifo_across_sender_tasks() -> TestResult {
    with_setup(|| {
        const WORKER_A: u64 = 0xE100;
        const WORKER_B: u64 = 0xE101;

        let rx = open_unix(SOCK_DGRAM)?;
        let (addr, alen) = unix_sockaddr(b"\0narf-notify-order-tasks");
        if call(
            Syscall::SocketBind.raw(),
            a2(rx, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind of the multi-task receiver failed");
        }

        // A, B, A, B — a per-sender queue drained sender-at-a-time would come
        // back as A, A, B, B and fail here.
        const ORDER: [(u64, &[u8]); 4] = [
            (WORKER_A, b"A1"),
            (WORKER_B, b"B1"),
            (WORKER_A, b"A2"),
            (WORKER_B, b"B2"),
        ];
        for (task, payload) in ORDER {
            set_task(task);
            let tx = open_unix(SOCK_DGRAM)?;
            if call(
                Syscall::SocketSend.raw(),
                SyscallArgs {
                    arg0: tx,
                    arg1: payload.as_ptr() as u64,
                    arg2: payload.len() as u64,
                    arg4: addr.as_ptr() as u64,
                    arg5: alen,
                    ..SyscallArgs::default()
                },
            ) != Some(payload.len() as i64)
            {
                set_task(FAKE_TASK);
                return Err("cross-task notify send failed");
            }
            let _ = call(Syscall::Close.raw(), a0(tx));
        }
        set_task(FAKE_TASK);

        for (_, expect) in ORDER {
            let mut buf = [0u8; 8];
            let n = call(
                Syscall::SocketRecv.raw(),
                a3(rx, buf.as_mut_ptr() as u64, buf.len() as u64, 0),
            )
            .ok_or("recv status")?;
            if n != expect.len() as i64 || &buf[..expect.len()] != expect {
                return Err("datagrams from two sender tasks were not dequeued in send order");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_dgram_fifo_across_sender_tasks
);

/// The recvmsg-side half of libudev's `device_monitor_receive_device()`
/// checks. A uevent that passes every payload rule is STILL dropped unless
/// the receive itself reports the right sender and credentials:
///
///   - `msg_name` must come back as a `sockaddr_nl` whose `nl_groups` is the
///     KERNEL monitor group (1) and whose `nl_pid` is 0. A non-zero pid is
///     treated as a spoofed multicast message and ignored.
///   - an `SCM_CREDENTIALS` cmsg MUST be attached; "no sender credentials
///     received" is an outright drop.
///   - those credentials must carry uid 0, or `check_sender_uid()` rejects
///     the message.
///
/// All three are silent at debug level, and journald is not up early enough
/// in boot to capture them — which is exactly why udevd could receive every
/// uevent we emit and still queue nothing. Pinned here so a regression names
/// itself instead of presenting as "udev does nothing".
fn smoke_abi_netlink_uevent_recvmsg_sender_and_creds() -> TestResult {
    with_setup(|| {
        const SCM_CREDENTIALS_TYPE: i32 = 2;
        const MONITOR_GROUP_KERNEL: u32 = 1;

        let fd = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        let (addr, alen) = netlink_sockaddr(1);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind(NETLINK_KOBJECT_UEVENT) failed");
        }
        let enabled = 1u32.to_ne_bytes();
        if call(
            Syscall::SocketSetSockOpt.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: SOL_SOCKET,
                arg2: SO_PASSCRED,
                arg3: enabled.as_ptr() as u64,
                arg4: enabled.len() as u64,
                arg5: 0,
            },
        ) != Some(0)
        {
            return Err("uevent monitor could not enable SO_PASSCRED");
        }
        narf_filesystem::uevent::emit(
            narf_filesystem::uevent::UeventAction::Add,
            alloc::string::String::from("/devices/platform/narf-drm/card0"),
            alloc::string::String::from("drm"),
        );

        let mut name = [0u8; 32];
        let mut dst = [0u8; 512];
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&(dst.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 128];
        let mut msg = [0u8; 56];
        msg[..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());

        let n = call(Syscall::SocketRecvMsg.raw(), a2(fd, msg.as_ptr() as u64, 0))
            .ok_or("recvmsg status")?;
        if n <= 0 {
            return Err("recvmsg on a uevent monitor returned no bytes");
        }
        // libudev drops anything under 32 bytes before looking at it.
        if n < 32 {
            return Err("uevent datagram is under libudev's 32-byte minimum");
        }

        // sockaddr_nl: nl_family u16 @0, nl_pad u16 @2, nl_pid u32 @4,
        // nl_groups u32 @8.
        let namelen = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
        if (namelen as usize) < 12 {
            return Err("recvmsg did not return a full sockaddr_nl for the sender");
        }
        let nl_pid = u32::from_ne_bytes(name[4..8].try_into().unwrap());
        let nl_groups = u32::from_ne_bytes(name[8..12].try_into().unwrap());
        if nl_pid != 0 {
            return Err("uevent sender nl_pid != 0 (libudev treats it as spoofed multicast)");
        }
        if nl_groups != MONITOR_GROUP_KERNEL {
            return Err("uevent sender nl_groups is not the KERNEL monitor group");
        }

        // cmsghdr: cmsg_len u64 @0, cmsg_level i32 @8, cmsg_type i32 @12,
        // then struct ucred { pid, uid, gid } u32 x3 @16.
        let ctrllen = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
        if ctrllen < 16 + 12 {
            return Err("recvmsg attached no SCM_CREDENTIALS to the uevent");
        }
        let ctype = i32::from_le_bytes(ctrl[12..16].try_into().unwrap());
        if ctype != SCM_CREDENTIALS_TYPE {
            return Err("uevent ancillary data was not SCM_CREDENTIALS");
        }
        let uid = u32::from_le_bytes(ctrl[20..24].try_into().unwrap());
        if uid != 0 {
            return Err("uevent SCM_CREDENTIALS uid != 0 (check_sender_uid rejects it)");
        }

        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_uevent_recvmsg_sender_and_creds
);

/// A LEVEL-triggered epoll on a uevent monitor must keep reporting the fd
/// readable while events remain queued — including on the epoll_wait that
/// follows a partial drain, when no new uevent has been emitted since.
///
/// This is the shape `systemd-udevd` runs: its monitor fd is registered
/// level-triggered, it reads one event per wakeup, and it returns to
/// `epoll_wait(-1)` with the rest of the queue still pending. Nothing emits
/// a fresh uevent afterwards, so if that epoll_wait parks on the strength of
/// "no new readiness notification arrived", the daemon sleeps forever on data
/// that is already sitting in its socket.
///
/// That is exactly what was observed on the Fedora gate: udevd read seqnum 2
/// and 3, went back to epoll_wait with seqnums 4..31 still queued, and stayed
/// parked with a frozen park-check counter for 300 seconds — no workers, no
/// `/run/udev/data`. Readiness REPORTING was never the problem
/// (`poll_readiness` sets POLL_IN whenever the reader has pending events);
/// the question this pins is whether epoll consults it before parking.
fn smoke_abi_netlink_uevent_epoll_level_redelivers_pending() -> TestResult {
    with_setup(|| {
        const EPOLLIN: u32 = 1;
        let fd = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        let (addr, alen) = netlink_sockaddr(1);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind(NETLINK_KOBJECT_UEVENT) failed");
        }

        // Queue THREE events before epoll ever sees the fd, mirroring a boot
        // coldplug that completed before the daemon started.
        for i in 0..3u32 {
            narf_filesystem::uevent::emit(
                narf_filesystem::uevent::UeventAction::Add,
                alloc::format!("/devices/epoll-level-{i}"),
                alloc::string::String::from("drm"),
            );
        }

        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create failed"),
        };
        let mut interest = [0u8; 12];
        interest[..4].copy_from_slice(&EPOLLIN.to_ne_bytes());
        interest[4..].copy_from_slice(&0xEEEEu64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, 1, fd, interest.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl ADD of the uevent monitor failed");
        }

        // Drain one event per wakeup, exactly as udevd does. Every iteration
        // must wake: the queue is still non-empty and NOTHING emits a new
        // uevent to supply a fresh readiness edge.
        //
        // A BLOCKING wait on purpose, with a finite timeout so a regression
        // fails the suite instead of hanging it.
        //
        // KNOWN LIMIT: this harness has no user-task context, so even a
        // blocking epoll_wait is answered by the immediate readiness scan and
        // never reaches the own-stack park. That makes this test real
        // coverage of the LEVEL-TRIGGERED contract but NOT a reproducer for
        // the udevd wedge, whose distinguishing feature is a park whose
        // re-check never runs (`dbg_park_checks` frozen). Reproducing that
        // needs a test that actually parks — do not read this test passing as
        // evidence the park path is correct.
        const BLOCK_MS: u64 = 2_000;
        for i in 0..3 {
            let mut out = [0u8; 12];
            let ready = call(
                Syscall::EpollWait.raw(),
                a3(epfd, out.as_mut_ptr() as u64, 1, BLOCK_MS),
            )
            .ok_or("epoll_wait status")?;
            if ready != 1 {
                return match i {
                    0 => Err("epoll_wait did not report a monitor queued before registration"),
                    _ => Err("epoll_wait parked with uevents still queued after a partial drain"),
                };
            }
            let mut buf = [0u8; 512];
            if netlink_recv(fd, &mut buf).unwrap_or(-1) <= 0 {
                return Err("recv returned nothing for an epoll-reported readable monitor");
            }
        }

        let _ = call(Syscall::Close.raw(), a0(epfd));
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_uevent_epoll_level_redelivers_pending
);

/// A NETLINK_KOBJECT_UEVENT monitor is udevd's primary event source.  Its
/// queue may be drained between epoll scans, so EPOLLET must see a subsequent
/// uevent even though no scan observed the temporary empty state.
fn smoke_abi_netlink_uevent_epollet_drain_refill() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_KOBJECT_UEVENT)?;
        let (addr, alen) = netlink_sockaddr(1);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind(NETLINK_KOBJECT_UEVENT) failed");
        }
        let epfd = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("epoll_create status")?;
        if epfd < 0 {
            return Err("epoll_create failed");
        }
        let mut interest = [0u8; 12];
        interest[..4].copy_from_slice(&(1u32 | (1u32 << 31)).to_ne_bytes());
        interest[4..].copy_from_slice(&0x5545_5645_4E54u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd as u64, 1, fd, interest.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl ADD EPOLLET uevent monitor failed");
        }

        let mut events = [0u8; 12];
        for devpath in ["/devices/abi-uevent-et-one", "/devices/abi-uevent-et-two"] {
            narf_filesystem::uevent::emit(
                narf_filesystem::uevent::UeventAction::Add,
                alloc::string::String::from(devpath),
                alloc::string::String::from("net"),
            );
            if call(
                Syscall::EpollWait.raw(),
                a3(epfd as u64, events.as_mut_ptr() as u64, 1, 0),
            ) != Some(1)
            {
                return Err("EPOLLET lost NETLINK_KOBJECT_UEVENT drain/refill edge");
            }
            let mut buf = [0u8; 512];
            if netlink_recv(fd, &mut buf).ok_or("uevent recv status")? <= 0 {
                return Err("uevent monitor did not drain its ready datagram");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_uevent_epollet_drain_refill
);

// systemd PID 1's audit setup opens `socket(AF_NETLINK, SOCK_RAW, 9)`.
// Status queries return a disabled audit_status; configuration remains denied
// without native NARF authority.
const NETLINK_AUDIT: u64 = 9;
const NETLINK_SOCK_DIAG: u64 = 4;
const NETLINK_NETFILTER: u64 = 12;
const NETLINK_GENERIC: u64 = 16;

/// A userspace netlink multicast must never acquire the kernel's uid-0
/// identity merely because the receiver enabled SO_PASSCRED. Exercise group 5
/// as well: sockaddr_nl reports its legacy mask (1 << 4), while
/// NETLINK_PKTINFO reports the numeric group (5).
fn smoke_abi_netlink_user_cred_and_group_metadata() -> TestResult {
    with_setup(|| {
        const GROUP: u32 = 5;
        const GROUP_MASK: u32 = 1 << (GROUP - 1);
        const UID: u64 = 1200;
        const GID: u64 = 1300;
        const NETLINK_USERSOCK: u64 = 2;
        const THIRD_PORT: u32 = 71_110;

        // The one family whose sends to others need no capability. It has no
        // kernel side, so the port id is that of a third socket.
        let sender = open_netlink(NETLINK_USERSOCK)?;
        let receiver = open_netlink(NETLINK_USERSOCK)?;
        let third = open_netlink(NETLINK_USERSOCK)?;
        let (third_addr, third_len) = netlink_sockaddr_port(THIRD_PORT);
        if call(
            Syscall::SocketBind.raw(),
            a2(third, third_addr.as_ptr() as u64, third_len),
        ) != Some(0)
        {
            return Err("netlink port bind failed");
        }
        let (listen_addr, listen_len) = netlink_sockaddr(GROUP_MASK);
        if call(
            Syscall::SocketBind.raw(),
            a2(receiver, listen_addr.as_ptr() as u64, listen_len),
        ) != Some(0)
        {
            return Err("netlink group-5 receiver bind failed");
        }
        let enabled = 1u32.to_ne_bytes();
        for (level, option) in [(SOL_SOCKET, SO_PASSCRED), (SOL_NETLINK, NETLINK_PKTINFO)] {
            if call(
                Syscall::SocketSetSockOpt.raw(),
                SyscallArgs {
                    arg0: receiver,
                    arg1: level,
                    arg2: option,
                    arg3: enabled.as_ptr() as u64,
                    arg4: enabled.len() as u64,
                    ..SyscallArgs::default()
                },
            ) != Some(0)
            {
                return Err("netlink receiver ancillary option failed");
            }
        }

        // Automatic SCM credentials use REAL ids. Drop all three ids so the
        // test also proves a user packet is not mislabeled as kernel/root.
        if call(Syscall::Setresgid.raw(), a2(GID, GID + 1, GID + 2)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(UID, UID + 1, UID + 2)) != Some(0)
        {
            return Err("could not establish non-root netlink sender identity");
        }
        let payload = b"user-netlink";
        let (mut destination, destination_len) = netlink_sockaddr(GROUP_MASK);
        destination[4..8].copy_from_slice(&THIRD_PORT.to_ne_bytes());
        if call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: sender,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: destination.as_ptr() as u64,
                arg5: destination_len,
                ..SyscallArgs::default()
            },
        ) != Some(payload.len() as i64)
        {
            return Err("userspace netlink multicast send failed");
        }

        let mut name = [0u8; 12];
        let mut data = [0u8; 32];
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&(data.len() as u64).to_ne_bytes());
        let mut control = [0u8; 64];
        let mut msg = [0u8; 56];
        msg[..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(control.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(receiver, msg.as_mut_ptr() as u64, 0),
        ) != Some(payload.len() as i64)
        {
            return Err("userspace netlink recvmsg failed");
        }
        if &data[..payload.len()] != payload
            || u32::from_ne_bytes(name[8..12].try_into().unwrap()) != GROUP_MASK
        {
            return Err("userspace netlink payload/source group mask was wrong");
        }
        if u32::from_ne_bytes(msg[48..52].try_into().unwrap()) != 0
            || u64::from_ne_bytes(msg[40..48].try_into().unwrap()) != 56
        {
            return Err("userspace netlink ancillary data was truncated");
        }

        // Linux order: NETLINK_PKTINFO (24 bytes) then SCM_CREDENTIALS
        // (32 bytes). pktinfo.group is numeric, not the sockaddr mask.
        if i32::from_ne_bytes(control[8..12].try_into().unwrap()) != SOL_NETLINK as i32
            || i32::from_ne_bytes(control[12..16].try_into().unwrap()) != NETLINK_PKTINFO as i32
            || u32::from_ne_bytes(control[16..20].try_into().unwrap()) != GROUP
        {
            return Err("NETLINK_PKTINFO did not report numeric group 5 first");
        }
        if i32::from_ne_bytes(control[32..36].try_into().unwrap()) != SOL_SOCKET as i32
            || i32::from_ne_bytes(control[36..40].try_into().unwrap()) != SCM_CREDENTIALS
        {
            return Err("userspace netlink did not attach SCM_CREDENTIALS second");
        }
        let cred_pid = u32::from_ne_bytes(control[40..44].try_into().unwrap());
        let cred_uid = u32::from_ne_bytes(control[44..48].try_into().unwrap());
        let cred_gid = u32::from_ne_bytes(control[48..52].try_into().unwrap());
        if cred_pid == 0 || cred_uid != UID as u32 || cred_gid != GID as u32 {
            return Err("userspace netlink credentials were replaced with kernel/root identity");
        }

        // Explicit credentials override netlink's force-creds default too.
        // Saved IDs are authorised even after the setresuid transition cleared
        // ambient set-id capabilities.
        let explicit_payload = b"explicit-netlink";
        let explicit = scm_credentials_control(cred_pid, (UID + 2) as u32, (GID + 2) as u32);
        let mut siov = [0u8; 16];
        siov[..8].copy_from_slice(&(explicit_payload.as_ptr() as u64).to_ne_bytes());
        siov[8..].copy_from_slice(&(explicit_payload.len() as u64).to_ne_bytes());
        let mut smsg = [0u8; 56];
        smsg[..8].copy_from_slice(&(destination.as_ptr() as u64).to_ne_bytes());
        smsg[8..12].copy_from_slice(&(destination_len as u32).to_ne_bytes());
        smsg[16..24].copy_from_slice(&(siov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(explicit.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&28u64.to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(sender, smsg.as_ptr() as u64, 0),
        ) != Some(explicit_payload.len() as i64)
        {
            return Err("explicit-credential netlink sendmsg failed");
        }
        data.fill(0);
        control.fill(0);
        msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        msg[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(receiver, msg.as_mut_ptr() as u64, 0),
        ) != Some(explicit_payload.len() as i64)
        {
            return Err("explicit-credential netlink recvmsg failed");
        }
        if &data[..explicit_payload.len()] != explicit_payload
            || u32::from_ne_bytes(control[44..48].try_into().unwrap()) != (UID + 2) as u32
            || u32::from_ne_bytes(control[48..52].try_into().unwrap()) != (GID + 2) as u32
        {
            return Err("explicit netlink SCM_CREDENTIALS were not preserved");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_user_cred_and_group_metadata
);

fn smoke_abi_netlink_group_metadata_is_per_receiving_task() -> TestResult {
    use crate::socket::{
        SockAddr, SocketFile, SocketOp, SocketOpResult, AF_NETLINK, NETLINK_KOBJECT_UEVENT,
        SOCK_RAW,
    };
    with_setup(|| {
        const GROUP_A: u32 = 5;
        const GROUP_B: u32 = 6;
        const RECEIVER_A: u64 = FAKE_TASK + 24;
        const RECEIVER_B: u64 = FAKE_TASK + 25;
        let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
        let receiver = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
        let addr = |groups: u32| {
            let mut body = alloc::vec![0u8; 10];
            body[6..10].copy_from_slice(&groups.to_ne_bytes());
            SockAddr {
                family: AF_NETLINK,
                body,
            }
        };
        let both = (1u32 << (GROUP_A - 1)) | (1u32 << (GROUP_B - 1));
        if !matches!(
            receiver.dispatch_op(SocketOp::Bind { addr: addr(both) }),
            SocketOpResult::Ok(0)
        ) {
            return Err("multi-group netlink bind failed");
        }
        let on = 1u32.to_ne_bytes();
        if !matches!(
            receiver.dispatch_op(SocketOp::SetSockOpt {
                level: SOL_NETLINK as u32,
                name: NETLINK_PKTINFO as u32,
                value: &on,
            }),
            SocketOpResult::Ok(0)
        ) {
            return Err("NETLINK_PKTINFO setup failed");
        }
        for (group, payload) in [(GROUP_A, b'a'), (GROUP_B, b'b')] {
            if !matches!(
                sender.dispatch_op(SocketOp::Send {
                    buf: &[payload],
                    flags: 0,
                    addr: Some(addr(1u32 << (group - 1))),
                }),
                SocketOpResult::Ok(1)
            ) {
                return Err("netlink multicast enqueue failed");
            }
        }
        let mut first = [0u8; 1];
        let mut second = [0u8; 1];
        set_task(RECEIVER_A);
        if !matches!(
            receiver.dispatch_op(SocketOp::Recv {
                buf: &mut first,
                flags: 0,
            }),
            SocketOpResult::Received { n: 1, .. }
        ) {
            return Err("first shared netlink receive failed");
        }
        set_task(RECEIVER_B);
        if !matches!(
            receiver.dispatch_op(SocketOp::Recv {
                buf: &mut second,
                flags: 0,
            }),
            SocketOpResult::Received { n: 1, .. }
        ) {
            return Err("second shared netlink receive failed");
        }
        set_task(RECEIVER_A);
        let group_a = receiver.netlink_pktinfo();
        set_task(RECEIVER_B);
        let group_b = receiver.netlink_pktinfo();
        if group_a != Some(GROUP_A) || group_b != Some(GROUP_B) {
            return Err("netlink group metadata crossed between receiving tasks");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_group_metadata_is_per_receiving_task
);

fn smoke_abi_netlink_audit_socket_open_bind_send() -> TestResult {
    with_setup(|| {
        // socket() must return a real fd, never the -1 EPERM sentinel.
        let fd = open_netlink(NETLINK_AUDIT)?;
        // bind(sockaddr_nl{groups=0}) must succeed (return 0).
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind(NETLINK_AUDIT) did not return 0");
        }
        const AUDIT_GET: u16 = 1000;
        let msg = nlmsg_request(AUDIT_GET, 1);
        if netlink_send(fd, &msg).ok_or("send status")? != msg.len() as i64 {
            return Err("send(NETLINK_AUDIT) did not accept the message");
        }
        let mut buf = [0u8; 80];
        let n = netlink_recv(fd, &mut buf).ok_or("recv status")?;
        if n < 60 || nlmsg_type_of(&buf) != AUDIT_GET {
            return Err("NETLINK_AUDIT did not return audit_status");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_audit_socket_open_bind_send
);

/// libaudit emits userspace event records while systemd records boot state.
/// With auditing disabled, Linux accepts the record and returns a successful
/// `NLMSG_ERROR` ACK rather than rejecting it as an unsupported operation.
fn smoke_abi_netlink_audit_user_record_acknowledged() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_AUDIT)?;
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind(NETLINK_AUDIT) did not return 0");
        }

        const AUDIT_FIRST_USER_MSG: u16 = 1100;
        let mut message = [0u8; NLMSG_HDRLEN + 16];
        let message_len = message.len() as u32;
        message[0..4].copy_from_slice(&message_len.to_ne_bytes());
        message[4..6].copy_from_slice(&AUDIT_FIRST_USER_MSG.to_ne_bytes());
        message[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        message[8..12].copy_from_slice(&2u32.to_ne_bytes());
        message[NLMSG_HDRLEN..].copy_from_slice(b"narf audit event");
        if netlink_send(fd, &message).ok_or("send status")? != message.len() as i64 {
            return Err("NETLINK_AUDIT did not accept a userspace audit record");
        }

        let mut ack = [0u8; 80];
        let n = netlink_recv(fd, &mut ack).ok_or("recv status")?;
        if n < (NLMSG_HDRLEN + 4) as i64 || nlmsg_type_of(&ack) != NLMSG_ERROR {
            return Err("NETLINK_AUDIT userspace audit record did not receive an ACK");
        }
        if i32::from_ne_bytes(ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()) != 0 {
            return Err("NETLINK_AUDIT rejected a userspace audit record");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_audit_user_record_acknowledged
);

fn smoke_abi_netlink_generic_socket_open() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_GENERIC)?;
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("bind status")?
            != 0
        {
            return Err("bind(NETLINK_GENERIC) did not return 0");
        }

        // GENL_ID_CTRL / CTRL_CMD_GETFAMILY with
        // CTRL_ATTR_FAMILY_NAME="nlctrl".
        let mut req = [0u8; 32];
        req[0..4].copy_from_slice(&32u32.to_ne_bytes());
        req[4..6].copy_from_slice(&16u16.to_ne_bytes());
        req[6..8].copy_from_slice(&1u16.to_ne_bytes());
        req[8..12].copy_from_slice(&91u32.to_ne_bytes());
        req[16] = 3;
        req[17] = 2;
        req[20..22].copy_from_slice(&11u16.to_ne_bytes());
        req[22..24].copy_from_slice(&2u16.to_ne_bytes());
        req[24..31].copy_from_slice(b"nlctrl\0");
        if netlink_send(fd, &req).ok_or("generic send status")? != req.len() as i64 {
            return Err("CTRL_CMD_GETFAMILY send failed");
        }
        let queued = netlink_inq(fd)?;
        if queued < 24 {
            return Err("SIOCINQ did not report the generic-netlink reply");
        }
        let mut reply = [0u8; 256];
        let n = netlink_recv(fd, &mut reply).ok_or("generic recv status")?;
        if n != queued as i64 {
            return Err("SIOCINQ generic-netlink size disagreed with recv length");
        }
        if n < 24 || nlmsg_type_of(&reply) != 16 {
            return Err("generic netlink did not return GENL_ID_CTRL");
        }
        if !window_contains(&reply[..n as usize], b"nlctrl\0") {
            return Err("generic netlink reply did not name nlctrl");
        }

        // The wireless subsystem registers nl80211 through the generic-family
        // registry during boot. Resolve it by name through the real socket
        // path, proving the init hook and family dispatch boundary are live.
        let mut wireless = [0u8; 32];
        wireless[0..4].copy_from_slice(&32u32.to_ne_bytes());
        wireless[4..6].copy_from_slice(&16u16.to_ne_bytes());
        wireless[6..8].copy_from_slice(&1u16.to_ne_bytes());
        wireless[8..12].copy_from_slice(&92u32.to_ne_bytes());
        wireless[16] = 3;
        wireless[17] = 2;
        wireless[20..22].copy_from_slice(&12u16.to_ne_bytes());
        wireless[22..24].copy_from_slice(&2u16.to_ne_bytes());
        wireless[24..32].copy_from_slice(b"nl80211\0");
        if netlink_send(fd, &wireless).ok_or("nl80211 lookup send status")? != wireless.len() as i64
        {
            return Err("CTRL_CMD_GETFAMILY nl80211 send failed");
        }
        let n = netlink_recv(fd, &mut reply).ok_or("nl80211 lookup recv status")?;
        if n < 24 || nlmsg_type_of(&reply) != 16 {
            return Err("nl80211 lookup did not return GENL_ID_CTRL");
        }
        if !window_contains(&reply[..n as usize], b"nl80211\0")
            || !window_contains(&reply[..n as usize], &0x13u16.to_ne_bytes())
        {
            return Err("generic netlink reply did not describe nl80211");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_generic_socket_open);

/// nl80211 commands follow Linux `genl_family_rcv_msg`: the op lookup
/// (-EOPNOTSUPP), then the op's permission flag — `GENL_ADMIN_PERM` is
/// `netlink_capable` (CAP_NET_ADMIN in the initial user namespace),
/// `GENL_UNS_ADMIN_PERM` is `netlink_ns_capable(net->user_ns)` — each -EPERM,
/// and only then `nl80211_pre_doit`'s device lookup (-ENODEV). Both the
/// socket's opener and the sender must be capable. Commands without a flag
/// (GET_INTERFACE, GET_SCAN …) need nothing. NARF used to refuse every
/// mutating command without a delegated per-interface handle, so iw,
/// wpa_supplicant and NetworkManager (root, CAP_NET_ADMIN) all got EPERM.
fn smoke_abi_nl80211_command_permissions() -> TestResult {
    with_setup(|| {
        const NL80211: u16 = 0x13;
        const GET_INTERFACE: u8 = 5;
        const TRIGGER_SCAN: u8 = 33; // GENL_UNS_ADMIN_PERM
        const EXTERNAL_AUTH: u8 = 127; // GENL_ADMIN_PERM
        const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
        const FULL: u64 = crate::handlers::CAP_FULL_SET;
        const MISSING_IFINDEX: u32 = 0x7fff_0000;
        // One nl80211 request naming a device that does not exist, so a
        // request that clears the permission check stops at -ENODEV.
        let request = |command: u8, flags: u16, seq: u32| {
            let mut m = [0u8; 28];
            m[0..4].copy_from_slice(&28u32.to_ne_bytes());
            m[4..6].copy_from_slice(&NL80211.to_ne_bytes());
            m[6..8].copy_from_slice(&flags.to_ne_bytes());
            m[8..12].copy_from_slice(&seq.to_ne_bytes());
            m[16] = command;
            m[17] = 1;
            m[20..22].copy_from_slice(&8u16.to_ne_bytes());
            m[22..24].copy_from_slice(&3u16.to_ne_bytes()); // NL80211_ATTR_IFINDEX
            m[24..28].copy_from_slice(&MISSING_IFINDEX.to_ne_bytes());
            m
        };
        let ack_errno = |fd: u64, command: u8, seq: u32| -> Result<i64, &'static str> {
            let req = request(command, NLM_F_REQUEST | NLM_F_ACK, seq);
            if netlink_send(fd, &req).ok_or("send")? != req.len() as i64 {
                return Err("nl80211 send failed");
            }
            let mut ack = [0u8; 256];
            let n = netlink_recv(fd, &mut ack).ok_or("recv")?;
            if n < (NLMSG_HDRLEN + 4) as i64 || nlmsg_type_of(&ack) != NLMSG_ERROR {
                return Err("nl80211 command did not get an NLMSG_ERROR ack");
            }
            Ok(i64::from(i32::from_ne_bytes(
                ack[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap(),
            )))
        };
        let caps = |effective: u64| crate::handlers::__test_set_caps(FAKE_TASK, effective, FULL);
        let restore = crate::handlers::__test_caps_reset;

        let result = (|| {
            caps(FULL);
            let fd = open_netlink(NETLINK_GENERIC)?;
            // CAP_NET_ADMIN: both flag classes clear the permission check
            // and reach the device lookup.
            if ack_errno(fd, TRIGGER_SCAN, 401)? != ENODEV {
                return Err("CAP_NET_ADMIN TRIGGER_SCAN did not reach the device lookup");
            }
            if ack_errno(fd, EXTERNAL_AUTH, 402)? != ENODEV {
                return Err("CAP_NET_ADMIN EXTERNAL_AUTH did not reach the device lookup");
            }
            // The sender drops CAP_NET_ADMIN: -EPERM, before the lookup.
            caps(FULL & !CAP_NET_ADMIN_BIT);
            if ack_errno(fd, TRIGGER_SCAN, 403)? != EPERM {
                return Err("TRIGGER_SCAN without CAP_NET_ADMIN must be EPERM before ENODEV");
            }
            if ack_errno(fd, EXTERNAL_AUTH, 404)? != EPERM {
                return Err("EXTERNAL_AUTH without CAP_NET_ADMIN must be EPERM");
            }
            // An unknown command is -EOPNOTSUPP even unprivileged: the op
            // lookup precedes the permission check.
            if ack_errno(fd, 0xfe, 405)? != EOPNOTSUPP {
                return Err("unknown nl80211 command must be EOPNOTSUPP before EPERM");
            }
            // A flagless op needs no capability: the dump completes.
            let mut dump = [0u8; 20];
            dump[..20].copy_from_slice(&request(GET_INTERFACE, NLM_F_REQUEST_DUMP, 406)[..20]);
            dump[0..4].copy_from_slice(&20u32.to_ne_bytes());
            if netlink_send(fd, &dump).ok_or("dump send")? != 20 {
                return Err("GET_INTERFACE dump send failed");
            }
            let mut reply = [0u8; 512];
            let mut done = false;
            for _ in 0..MAX_DUMP_MESSAGES {
                let n = netlink_recv(fd, &mut reply).ok_or("dump recv")?;
                if n < NLMSG_HDRLEN as i64 {
                    return Err("GET_INTERFACE dump ended without NLMSG_DONE");
                }
                match nlmsg_type_of(&reply) {
                    NLMSG_DONE => {
                        done = true;
                        break;
                    }
                    NLMSG_ERROR => return Err("unprivileged GET_INTERFACE dump was refused"),
                    _ => {}
                }
            }
            if !done {
                return Err("GET_INTERFACE dump did not terminate");
            }
            // Joining nl80211's event groups needs no capability (no group
            // carries GENL_MCAST_CAP_*): `genl_bind` admits anyone.
            for group in [17u32, 18, 19] {
                netlink_set_u32(fd, NETLINK_ADD_MEMBERSHIP, group)?;
            }
            let _ = call(Syscall::Close.raw(), a0(fd));

            // Opened without CAP_NET_ADMIN, sent with it: the opener's
            // credential is half of `netlink_capable` — still -EPERM.
            let fd = open_netlink(NETLINK_GENERIC)?;
            caps(FULL);
            if ack_errno(fd, TRIGGER_SCAN, 407)? != EPERM {
                return Err("a socket opened without CAP_NET_ADMIN triggered a scan");
            }
            let _ = call(Syscall::Close.raw(), a0(fd));

            // Namespace scoping exists only in `--features container` builds.
            #[cfg(feature = "container")]
            {
                const CLONE_NEWUSER: u64 = 0x1000_0000;
                const CLONE_NEWNET: u64 = 0x4000_0000;
                if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
                    return Err("unshare(CLONE_NEWUSER)");
                }
                // CAP_NET_ADMIN in a child user namespace does not govern the
                // initial network namespace.
                let fd = open_netlink(NETLINK_GENERIC)?;
                if ack_errno(fd, TRIGGER_SCAN, 408)? != EPERM {
                    return Err("child-userns CAP_NET_ADMIN scanned the initial netns");
                }
                let _ = call(Syscall::Close.raw(), a0(fd));
                // In a network namespace that child user namespace owns:
                // GENL_UNS_ADMIN_PERM passes, GENL_ADMIN_PERM never does.
                if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
                    return Err("unshare(CLONE_NEWNET)");
                }
                let fd = open_netlink(NETLINK_GENERIC)?;
                if ack_errno(fd, TRIGGER_SCAN, 409)? != ENODEV {
                    return Err("UNS_ADMIN_PERM refused the namespace owner");
                }
                if ack_errno(fd, EXTERNAL_AUTH, 410)? != EPERM {
                    return Err("ADMIN_PERM accepted a child-userns capability");
                }
                let _ = call(Syscall::Close.raw(), a0(fd));
            }
            Ok(())
        })();
        restore();
        result
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_nl80211_command_permissions);

fn smoke_abi_netlink_generic_batched_requests() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_GENERIC)?;
        let mut one = [0u8; 32];
        one[0..4].copy_from_slice(&32u32.to_ne_bytes());
        one[4..6].copy_from_slice(&16u16.to_ne_bytes());
        one[6..8].copy_from_slice(&1u16.to_ne_bytes());
        one[16] = 3;
        one[17] = 2;
        one[20..22].copy_from_slice(&11u16.to_ne_bytes());
        one[22..24].copy_from_slice(&2u16.to_ne_bytes());
        one[24..31].copy_from_slice(b"nlctrl\0");
        let mut batch = [0u8; 64];
        one[8..12].copy_from_slice(&92u32.to_ne_bytes());
        batch[..32].copy_from_slice(&one);
        one[8..12].copy_from_slice(&93u32.to_ne_bytes());
        batch[32..].copy_from_slice(&one);

        if netlink_send(fd, &batch).ok_or("generic batch send")? != batch.len() as i64 {
            return Err("batched generic-netlink send failed");
        }
        for expected_seq in [92u32, 93] {
            let mut reply = [0u8; 256];
            let n = netlink_recv(fd, &mut reply).ok_or("generic batch recv")?;
            if n < 24 || nlmsg_type_of(&reply) != 16 {
                return Err("batched generic-netlink reply was malformed");
            }
            let seq = u32::from_ne_bytes(reply[8..12].try_into().unwrap());
            if seq != expected_seq {
                return Err("batched generic-netlink sequence was not preserved");
            }
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_generic_batched_requests
);

fn smoke_abi_netlink_generic_extended_capped_error() -> TestResult {
    with_setup(|| {
        const NETLINK_CAP_ACK: u64 = 10;
        let fd = open_netlink(NETLINK_GENERIC)?;
        netlink_set_u32(fd, NETLINK_EXT_ACK, 1)?;
        netlink_set_u32(fd, NETLINK_CAP_ACK, 1)?;

        let mut request = [0u8; 32];
        request[0..4].copy_from_slice(&32u32.to_ne_bytes());
        request[4..6].copy_from_slice(&16u16.to_ne_bytes());
        request[6..8].copy_from_slice(&1u16.to_ne_bytes());
        request[8..12].copy_from_slice(&94u32.to_ne_bytes());
        request[16] = 3;
        request[17] = 2;
        request[20..22].copy_from_slice(&12u16.to_ne_bytes());
        request[22..24].copy_from_slice(&2u16.to_ne_bytes());
        request[24..32].copy_from_slice(b"missing\0");
        if netlink_send(fd, &request).ok_or("generic error send")? != request.len() as i64 {
            return Err("unknown generic family send failed");
        }
        let mut reply = [0u8; 256];
        let n = netlink_recv(fd, &mut reply).ok_or("generic error recv")?;
        if n < 36 || nlmsg_type_of(&reply) != 2 {
            return Err("unknown generic family did not return NLMSG_ERROR");
        }
        let flags = u16::from_ne_bytes([reply[6], reply[7]]);
        if flags & 0x100 == 0 || flags & 0x200 == 0 {
            return Err("generic error omitted CAPPED or ACK_TLVS flags");
        }
        if !window_contains(
            &reply[..n as usize],
            b"generic-netlink family does not exist\0",
        ) {
            return Err("generic extended ACK diagnostic was missing");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_generic_extended_capped_error
);

fn smoke_abi_netlink_sock_diag_tcp_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_SOCK_DIAG)?;
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("sock_diag bind status")?
            != 0
        {
            return Err("bind(NETLINK_SOCK_DIAG) failed");
        }

        // nlmsghdr + inet_diag_req_v2. Request every IPv4 TCP state.
        let mut request = [0u8; 72];
        request[0..4].copy_from_slice(&72u32.to_ne_bytes());
        request[4..6].copy_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
        request[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // REQUEST | DUMP
        request[8..12].copy_from_slice(&314u32.to_ne_bytes());
        request[16] = 2; // AF_INET
        request[17] = 6; // IPPROTO_TCP
        request[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
        if netlink_send(fd, &request).ok_or("sock_diag send status")? != request.len() as i64 {
            return Err("send(NETLINK_SOCK_DIAG) did not consume request");
        }

        let mut saw_done = false;
        for _ in 0..MAX_DUMP_MESSAGES {
            let mut reply = [0u8; 256];
            let n = netlink_recv(fd, &mut reply).ok_or("sock_diag recv status")?;
            if n < 16 {
                return Err("the sock_diag dump's reply queue ran dry before NLMSG_DONE");
            }
            let kind = nlmsg_type_of(&reply);
            if kind == 3 {
                saw_done = true;
                break;
            }
            if kind != 20 || n < 88 {
                return Err("NETLINK_SOCK_DIAG returned a malformed inet_diag_msg");
            }
            if u32::from_ne_bytes(reply[8..12].try_into().unwrap_or([0; 4])) != 314 {
                return Err("NETLINK_SOCK_DIAG did not preserve request sequence");
            }
        }
        if !saw_done {
            return Err("NETLINK_SOCK_DIAG dump omitted NLMSG_DONE");
        }

        // The same inet_diag wire format carries the full 128-bit socket id
        // for IPv6. Exercise UDP6 through the syscall dispatcher as well as
        // the pure encoder test in narf-net.
        request[8..12].copy_from_slice(&315u32.to_ne_bytes());
        request[16] = 10; // AF_INET6
        request[17] = 17; // IPPROTO_UDP
        if netlink_send(fd, &request).ok_or("sock_diag UDP6 send status")? != request.len() as i64 {
            return Err("send(NETLINK_SOCK_DIAG UDP6) did not consume request");
        }
        let mut saw_udp6_done = false;
        for _ in 0..256 {
            let mut reply = [0u8; 256];
            let n = netlink_recv(fd, &mut reply).ok_or("sock_diag UDP6 recv status")?;
            if n < 16 {
                return Err("short NETLINK_SOCK_DIAG UDP6 reply");
            }
            let kind = nlmsg_type_of(&reply);
            if kind == 3 {
                saw_udp6_done = true;
                break;
            }
            if kind != 20 || n < 88 || reply[16] != 10 {
                return Err("NETLINK_SOCK_DIAG returned a malformed UDP6 record");
            }
            if u32::from_ne_bytes(reply[8..12].try_into().unwrap_or([0; 4])) != 315 {
                return Err("NETLINK_SOCK_DIAG UDP6 did not preserve request sequence");
            }
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        if !saw_udp6_done {
            return Err("UDP6 dump omitted NLMSG_DONE");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_sock_diag_tcp_dump);

fn smoke_abi_netlink_conntrack_dump() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_NETFILTER)?;
        let (addr, alen) = netlink_sockaddr(0);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        )
        .ok_or("netfilter bind status")?
            != 0
        {
            return Err("bind(NETLINK_NETFILTER) failed");
        }
        let mut request = [0u8; 20];
        request[0..4].copy_from_slice(&20u32.to_ne_bytes());
        request[4..6].copy_from_slice(&0x0101u16.to_ne_bytes());
        request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        request[8..12].copy_from_slice(&411u32.to_ne_bytes());
        request[16] = 2; // AF_INET nfgenmsg
        if netlink_send(fd, &request).ok_or("conntrack send status")? != request.len() as i64 {
            return Err("conntrack dump request was not consumed");
        }
        let mut saw_done = false;
        for _ in 0..4097 {
            let mut reply = [0u8; 512];
            let n = netlink_recv(fd, &mut reply).ok_or("conntrack recv status")?;
            if n < 16 {
                return Err("short conntrack netlink reply");
            }
            let kind = nlmsg_type_of(&reply);
            if kind == 3 {
                saw_done = true;
                break;
            }
            if kind != 0x0100 || n < 20 {
                return Err("malformed conntrack dump record");
            }
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        if !saw_done {
            return Err("conntrack dump omitted NLMSG_DONE");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_netlink_conntrack_dump);

fn smoke_abi_netlink_userspace_unicast_and_unique_portid() -> TestResult {
    with_setup(|| {
        let sender = open_netlink(NETLINK_AUDIT)?;
        let receiver = open_netlink(NETLINK_AUDIT)?;
        let duplicate = open_netlink(NETLINK_AUDIT)?;
        let (sender_addr, sender_len) = netlink_sockaddr_port(70_001);
        let (receiver_addr, receiver_len) = netlink_sockaddr_port(70_002);
        if call(
            Syscall::SocketBind.raw(),
            a2(sender, sender_addr.as_ptr() as u64, sender_len),
        )
        .ok_or("sender bind status")?
            != 0
            || call(
                Syscall::SocketBind.raw(),
                a2(receiver, receiver_addr.as_ptr() as u64, receiver_len),
            )
            .ok_or("receiver bind status")?
                != 0
        {
            return Err("explicit netlink port bind failed");
        }
        if call(
            Syscall::SocketBind.raw(),
            a2(duplicate, sender_addr.as_ptr() as u64, sender_len),
        )
        .ok_or("duplicate bind status")?
            >= 0
        {
            return Err("duplicate netlink port ID was accepted");
        }

        let payload = b"user-netlink";
        let mut send_args = a3(sender, payload.as_ptr() as u64, payload.len() as u64, 0);
        send_args.arg4 = receiver_addr.as_ptr() as u64;
        send_args.arg5 = receiver_len;
        if call(Syscall::SocketSend.raw(), send_args).ok_or("user sendto status")?
            != payload.len() as i64
        {
            return Err("userspace netlink sendto failed");
        }

        let mut received = [0u8; 32];
        let mut peer = [0u8; 12];
        let mut peer_len = peer.len() as u32;
        let mut recv_args = a3(
            receiver,
            received.as_mut_ptr() as u64,
            received.len() as u64,
            MSG_DONTWAIT,
        );
        recv_args.arg4 = peer.as_mut_ptr() as u64;
        recv_args.arg5 = (&mut peer_len as *mut u32) as u64;
        let n = call(Syscall::SocketRecv.raw(), recv_args).ok_or("user recvfrom status")?;
        if n != payload.len() as i64 || &received[..payload.len()] != payload {
            return Err("userspace netlink payload did not round-trip");
        }
        if u32::from_ne_bytes(peer[4..8].try_into().unwrap_or([0; 4])) != 70_001 {
            return Err("userspace netlink sender port ID was not reported");
        }

        if call(
            Syscall::SocketConnect.raw(),
            a2(sender, receiver_addr.as_ptr() as u64, receiver_len),
        )
        .ok_or("netlink connect status")?
            != 0
            || netlink_send(sender, b"connected").ok_or("connected send status")? != 9
        {
            return Err("connected userspace netlink send failed");
        }
        let n = netlink_recv(receiver, &mut received).ok_or("connected recv status")?;
        if n != 9 || &received[..9] != b"connected" {
            return Err("connected userspace netlink payload did not arrive");
        }
        for fd in [sender, receiver, duplicate] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_userspace_unicast_and_unique_portid
);

/// True iff `needle` appears as a contiguous byte window in `hay`.
fn window_contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

// ─────────────────── Networking errno audit (Linux parity) ───────────────────
//
// Each smoke below pins one errno (or success) that previously diverged from
// Linux. The comment on each cites the Linux function that decides it.

const SO_BINDTODEVICE: u64 = 25;
const IPPROTO_TCP: u64 = 6;
const TCP_NODELAY: u64 = 1;
const TCP_ULP: u64 = 31;
const MSG_NOSIGNAL: u64 = 0x4000;

fn socket_errno(domain: u64, kind: u64, proto: u64) -> Result<i64, &'static str> {
    call(Syscall::SocketOpen.raw(), a2(domain, kind, proto)).ok_or("socket status")
}

/// `__sock_create` / `inet_create` / `unix_create` / `netlink_create`
/// type and protocol validation.
fn smoke_abi_socket_create_type_protocol_errnos() -> TestResult {
    with_setup(|| {
        const AF_INET6: u64 = 10;
        const SOCK_RDM: u64 = 4;
        const IPPROTO_UDP: u64 = 17;
        // type >= SOCK_MAX → -EINVAL (before the family lookup).
        if socket_errno(AF_UNIX, 11, 0)? != EINVAL {
            return Err("socket(AF_UNIX, 11) is not -EINVAL");
        }
        // A family index past NPROTO must not alias a real family via u16
        // truncation (65537 & 0xffff == AF_UNIX).
        if socket_errno(65537, SOCK_STREAM, 0)? != EAFNOSUPPORT {
            return Err("socket(65537) is not -EAFNOSUPPORT");
        }
        if socket_errno(AF_INET, SOCK_STREAM, IPPROTO_UDP)? != EPROTONOSUPPORT {
            return Err("socket(AF_INET, SOCK_STREAM, IPPROTO_UDP) is not -EPROTONOSUPPORT");
        }
        // No protocol of `inetsw` has the type SOCK_RDM (SCTP has SEQPACKET).
        if socket_errno(AF_INET, SOCK_RDM, 0)? != ESOCKTNOSUPPORT {
            return Err("socket(AF_INET, SOCK_RDM) is not -ESOCKTNOSUPPORT");
        }
        if socket_errno(AF_INET, SOCK_RAW, 0)? != EPROTONOSUPPORT {
            return Err("socket(AF_INET, SOCK_RAW, 0) is not -EPROTONOSUPPORT");
        }
        if socket_errno(AF_UNIX, SOCK_STREAM, 5)? != EPROTONOSUPPORT {
            return Err("socket(AF_UNIX, SOCK_STREAM, 5) is not -EPROTONOSUPPORT");
        }
        if socket_errno(AF_NETLINK, SOCK_STREAM, 0)? != ESOCKTNOSUPPORT {
            return Err("socket(AF_NETLINK, SOCK_STREAM) is not -ESOCKTNOSUPPORT");
        }
        if socket_errno(AF_NETLINK, SOCK_RAW, 32)? != EPROTONOSUPPORT {
            return Err("socket(AF_NETLINK, SOCK_RAW, 32) is not -EPROTONOSUPPORT");
        }
        // The registered IPv6 family exposes UDP just as inet6_create does.
        // In particular, resolvers must no longer mistake NARF for an
        // IPv4-only host after probing an AF_INET6 datagram socket.
        if socket_errno(AF_INET6, SOCK_DGRAM, 0)? < 0 {
            return Err("socket(AF_INET6, SOCK_DGRAM) failed");
        }
        // AF_UNIX SOCK_RAW is remapped to SOCK_DGRAM by `unix_create`.
        let fd = socket_errno(AF_UNIX, SOCK_RAW, 0)?;
        if fd < 0 {
            return Err("socket(AF_UNIX, SOCK_RAW) failed");
        }
        let mut val = [0u8; 4];
        let mut optlen = 4u32.to_ne_bytes();
        let args = SyscallArgs {
            arg0: fd as u64,
            arg1: SOL_SOCKET,
            arg2: SO_TYPE,
            arg3: val.as_mut_ptr() as u64,
            arg4: optlen.as_mut_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::SocketGetSockOpt.raw(), args) != Some(0)
            || u32::from_ne_bytes(val) != SOCK_DGRAM as u32
        {
            return Err("AF_UNIX SOCK_RAW did not become SOCK_DGRAM");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_create_type_protocol_errnos
);

/// `do_sock_getsockopt`: NULL optlen → -EFAULT, negative *optlen → -EINVAL;
/// `sk_getsockopt`: unknown option → -ENOPROTOOPT, and a short buffer is
/// truncated (with the clamped length written back), not rejected.
fn smoke_abi_socket_getsockopt_len_errnos() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let mut val = [0u8; 4];
        let get = |name: u64, val: u64, len: u64| {
            call(
                Syscall::SocketGetSockOpt.raw(),
                SyscallArgs {
                    arg0: fd,
                    arg1: SOL_SOCKET,
                    arg2: name,
                    arg3: val,
                    arg4: len,
                    ..Default::default()
                },
            )
        };
        if get(SO_TYPE, val.as_mut_ptr() as u64, 0) != Some(EFAULT) {
            return Err("getsockopt with a NULL optlen is not -EFAULT");
        }
        let mut neg = (-1i32).to_ne_bytes();
        if get(SO_TYPE, val.as_mut_ptr() as u64, neg.as_mut_ptr() as u64) != Some(EINVAL) {
            return Err("getsockopt with a negative optlen is not -EINVAL");
        }
        let mut four = 4u32.to_ne_bytes();
        if get(0x7fff, val.as_mut_ptr() as u64, four.as_mut_ptr() as u64) != Some(ENOPROTOOPT) {
            return Err("getsockopt of an unknown SOL_SOCKET option is not -ENOPROTOOPT");
        }
        let mut one = 1u32.to_ne_bytes();
        val = [0xAA; 4];
        if get(SO_TYPE, val.as_mut_ptr() as u64, one.as_mut_ptr() as u64) != Some(0) {
            return Err("getsockopt(SO_TYPE) with optlen 1 did not succeed");
        }
        if u32::from_ne_bytes(one) != 1 || val[0] != SOCK_STREAM as u8 || val[1] != 0xAA {
            return Err("getsockopt(SO_TYPE) with optlen 1 did not truncate to one byte");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_getsockopt_len_errnos);

/// Option levels: AF_UNIX has no proto setsockopt (`do_sock_setsockopt` →
/// -EOPNOTSUPP); `TCP_ULP "tls"` on a socket that is not ESTABLISHED is
/// -ENOTCONN (`tls_init`); SO_BINDTODEVICE accepts a zero optlen (unbind).
fn smoke_abi_socket_setsockopt_level_errnos() -> TestResult {
    with_setup(|| {
        let set = |fd: u64, level: u64, name: u64, val: &[u8]| {
            call(
                Syscall::SocketSetSockOpt.raw(),
                SyscallArgs {
                    arg0: fd,
                    arg1: level,
                    arg2: name,
                    arg3: val.as_ptr() as u64,
                    arg4: val.len() as u64,
                    ..Default::default()
                },
            )
        };
        let one = 1u32.to_ne_bytes();
        let unix = open_unix_stream()?;
        if set(unix, IPPROTO_TCP, TCP_NODELAY, &one) != Some(EOPNOTSUPP) {
            return Err("setsockopt(AF_UNIX, IPPROTO_TCP) is not -EOPNOTSUPP");
        }
        let tcp = socket_errno(AF_INET, SOCK_STREAM, 0)?;
        if tcp < 0 {
            return Err("socket(AF_INET, SOCK_STREAM) failed");
        }
        if set(tcp as u64, IPPROTO_TCP, TCP_ULP, b"tls\0") != Some(ENOTCONN) {
            return Err("setsockopt(TCP_ULP, \"tls\") on an unconnected socket is not -ENOTCONN");
        }
        let udp = socket_errno(AF_INET, SOCK_DGRAM, 0)?;
        if udp < 0 {
            return Err("socket(AF_INET, SOCK_DGRAM) failed");
        }
        if set(udp as u64, SOL_SOCKET, SO_BINDTODEVICE, &[]) != Some(0) {
            return Err("setsockopt(SO_BINDTODEVICE, optlen 0) did not unbind");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_setsockopt_level_errnos
);

/// `move_addr_to_user` for getsockname: NULL addrlen → -EFAULT, negative
/// *addrlen → -EINVAL, and truncation reports the full length. An unbound
/// AF_INET TCP socket reports 0.0.0.0:0 (`inet_getname`), not -ENOTCONN.
fn smoke_abi_socket_getsockname_move_addr_errnos() -> TestResult {
    with_setup(|| {
        let tcp = socket_errno(AF_INET, SOCK_STREAM, 0)?;
        if tcp < 0 {
            return Err("socket(AF_INET, SOCK_STREAM) failed");
        }
        let n = Syscall::SocketGetSockName.raw();
        let mut addr = [0xAAu8; 16];
        if call(n, a2(tcp as u64, addr.as_mut_ptr() as u64, 0)) != Some(EFAULT) {
            return Err("getsockname with a NULL addrlen is not -EFAULT");
        }
        let mut neg = (-1i32).to_ne_bytes();
        if call(
            n,
            a2(
                tcp as u64,
                addr.as_mut_ptr() as u64,
                neg.as_mut_ptr() as u64,
            ),
        ) != Some(EINVAL)
        {
            return Err("getsockname with a negative addrlen is not -EINVAL");
        }
        let mut len = 4u32.to_ne_bytes();
        if call(
            n,
            a2(
                tcp as u64,
                addr.as_mut_ptr() as u64,
                len.as_mut_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("getsockname on an unbound AF_INET TCP socket did not succeed");
        }
        if u32::from_ne_bytes(len) != 16 {
            return Err("getsockname did not report the full sockaddr_in length");
        }
        if u16::from_ne_bytes([addr[0], addr[1]]) != AF_INET as u16 || addr[4] != 0xAA {
            return Err("getsockname did not truncate to the caller's addrlen");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_getsockname_move_addr_errnos
);

/// `tcp_sendmsg_locked` → `sk_stream_wait_connect`: a never-connected TCP
/// socket is -EPIPE (+SIGPIPE unless MSG_NOSIGNAL), not -ENOTCONN.
fn smoke_abi_socket_tcp_send_unconnected_epipe() -> TestResult {
    with_setup(|| {
        let tcp = socket_errno(AF_INET, SOCK_STREAM, 0)?;
        if tcp < 0 {
            return Err("socket(AF_INET, SOCK_STREAM) failed");
        }
        let task = crate::handlers::current_task_id();
        crate::handlers::clear_signal_pending(task, 13);
        let msg = *b"x";
        let r = call(
            Syscall::SocketSend.raw(),
            a3(tcp as u64, msg.as_ptr() as u64, 1, MSG_NOSIGNAL),
        );
        let raised = crate::handlers::signal_pending_bits(task) & crate::handlers::sig_bit(13) != 0;
        crate::handlers::clear_signal_pending(task, 13);
        if r != Some(EPIPE) {
            return Err("send on an unconnected TCP socket is not -EPIPE");
        }
        if raised {
            return Err("send(MSG_NOSIGNAL) raised SIGPIPE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_tcp_send_unconnected_epipe
);

/// `inet_bind_sk`: a short address is -EINVAL; a foreign family is
/// -EAFNOSUPPORT.
fn smoke_abi_socket_tcp_bind_family_errnos() -> TestResult {
    with_setup(|| {
        let tcp = socket_errno(AF_INET, SOCK_STREAM, 0)?;
        if tcp < 0 {
            return Err("socket(AF_INET, SOCK_STREAM) failed");
        }
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&10u16.to_ne_bytes()); // AF_INET6
        sa[2..4].copy_from_slice(&41999u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let n = Syscall::SocketBind.raw();
        if call(n, a2(tcp as u64, sa.as_ptr() as u64, 16)) != Some(EAFNOSUPPORT) {
            return Err("TCP bind with an AF_INET6 family is not -EAFNOSUPPORT");
        }
        sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        if call(n, a2(tcp as u64, sa.as_ptr() as u64, 8)) != Some(EINVAL) {
            return Err("TCP bind with an 8-byte address is not -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_tcp_bind_family_errnos
);

/// `unix_listen` accepts a socket already in TCP_LISTEN (backlog update).
fn smoke_abi_socket_unix_listen_twice_ok() -> TestResult {
    with_setup(|| {
        let fd = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-listen-twice");
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(fd, 4)) != Some(0) {
            return Err("first listen failed");
        }
        if call(Syscall::SocketListen.raw(), a1(fd, 64)) != Some(0) {
            return Err("listen on an already-listening socket is not 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_unix_listen_twice_ok);

/// `__sys_accept4_file` reports the peer through `move_addr_to_user`: an
/// unbound AF_UNIX client is family-only (addrlen 2).
fn smoke_abi_socket_accept_writes_peer_addr() -> TestResult {
    with_setup(|| {
        let srv = open_unix_stream()?;
        let (addr, alen) = unix_sockaddr(b"/abi-accept-peer");
        if call(
            Syscall::SocketBind.raw(),
            a2(srv, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("bind failed");
        }
        if call(Syscall::SocketListen.raw(), a1(srv, 4)) != Some(0) {
            return Err("listen failed");
        }
        let cli = open_unix_stream()?;
        if call(
            Syscall::SocketConnect.raw(),
            a2(cli, addr.as_ptr() as u64, alen),
        ) != Some(0)
        {
            return Err("connect failed");
        }
        let mut peer = [0xAAu8; 110];
        let mut plen = (peer.len() as u32).to_ne_bytes();
        let conn = call(
            Syscall::SocketAccept.raw(),
            a2(srv, peer.as_mut_ptr() as u64, plen.as_mut_ptr() as u64),
        )
        .ok_or("accept status")?;
        if conn < 0 {
            return Err("accept failed");
        }
        if u32::from_ne_bytes(plen) != 2 || u16::from_ne_bytes([peer[0], peer[1]]) != AF_UNIX as u16
        {
            return Err("accept did not report the unbound AF_UNIX peer");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_accept_writes_peer_addr
);

/// `___sys_recvmsg` header validation runs before anything is dequeued:
/// msg_iovlen > UIO_MAXIOV → -EMSGSIZE, negative msg_namelen → -EINVAL. A
/// blocking-mode recvmsg / recvmmsg with nothing queued never returns 0.
fn smoke_abi_socket_recvmsg_header_errnos() -> TestResult {
    with_setup(|| {
        let (fd0, fd1) = make_pair(SOCK_DGRAM | SOCK_NONBLOCK)?;
        let mut data = [0u8; 8];
        let iov: [u64; 2] = [data.as_mut_ptr() as u64, data.len() as u64];
        let mut name = [0u8; 16];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1025u64.to_ne_bytes());
        let n = Syscall::SocketRecvMsg.raw();
        if call(n, a2(fd1, msg.as_mut_ptr() as u64, 0)) != Some(EMSGSIZE_ERR) {
            return Err("recvmsg with msg_iovlen 1025 is not -EMSGSIZE");
        }
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[0..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(-1i32).to_ne_bytes());
        // Queue a datagram: the header errors must leave it in place.
        let payload = *b"keep";
        if call(
            Syscall::SocketSend.raw(),
            a3(fd0, payload.as_ptr() as u64, payload.len() as u64, 0),
        ) != Some(payload.len() as i64)
        {
            return Err("send failed");
        }
        if call(n, a2(fd1, msg.as_mut_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("recvmsg with a negative msg_namelen is not -EINVAL");
        }
        msg[8..12].copy_from_slice(&16u32.to_ne_bytes());
        if call(n, a2(fd1, msg.as_mut_ptr() as u64, 0)) != Some(payload.len() as i64) {
            return Err("the datagram was consumed by a rejected recvmsg");
        }
        // Empty queue, non-blocking: -EAGAIN from both recvmsg and recvmmsg
        // (whose first-message error is returned, not a count of 0).
        if call(n, a2(fd1, msg.as_mut_ptr() as u64, 0)) != Some(EAGAIN) {
            return Err("recvmsg on an empty non-blocking socket is not -EAGAIN");
        }
        let mut mmsg = [0u8; 64];
        mmsg[..56].copy_from_slice(&msg);
        if call(
            Syscall::Recvmmsg.raw(),
            a3(fd1, mmsg.as_mut_ptr() as u64, 1, 0),
        ) != Some(EAGAIN)
        {
            return Err("recvmmsg on an empty non-blocking socket is not -EAGAIN");
        }
        let bad_ts: [i64; 2] = [0, 1_000_000_000];
        if call(
            Syscall::Recvmmsg.raw(),
            a4(fd1, mmsg.as_mut_ptr() as u64, 1, 0, bad_ts.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("recvmmsg with tv_nsec out of range is not -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_recvmsg_header_errnos);

// ─────────────────────────── inode identity ───────────────────────────
//
// Linux `sock_alloc`: every socket is its own sockfs inode
// (`new_inode_pseudo` + `get_next_ino`), so the two ends of a socketpair
// and two independent sockets all differ, while all share sockfs's st_dev.

fn socketpair_fds() -> Result<(u64, u64), &'static str> {
    let mut sv = [0u8; 8];
    let r = call(
        Syscall::SocketPair.raw(),
        a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
    );
    if r != Some(0) {
        return Err("socketpair failed");
    }
    let fd0 = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
    let fd1 = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;
    Ok((fd0, fd1))
}

fn smoke_abi_socket_inode_per_socket_pos() -> TestResult {
    with_setup(|| {
        let (s0, s1) = socketpair_fds()?;
        let a = crate::abi_fdio2_tests::fstat_id(s0)?;
        let b = crate::abi_fdio2_tests::fstat_id(s1)?;
        let c = crate::abi_fdio2_tests::fstat_id(open_unix_stream()?)?;
        if a.0 == 0 || a.1 == 0 {
            return Err("a socket reported st_dev or st_ino 0");
        }
        if a.1 == b.1 {
            return Err("the two ends of a socketpair share an st_ino");
        }
        if a.1 == c.1 || b.1 == c.1 {
            return Err("two sockets share an st_ino");
        }
        if a.0 != b.0 || a.0 != c.0 {
            return Err("sockets are not all on the sockfs superblock");
        }
        // A dup is the same socket, so the same inode.
        let d = call(Syscall::Dup.raw(), a0(s0))
            .filter(|fd| *fd >= 0)
            .ok_or("dup failed")? as u64;
        if crate::abi_fdio2_tests::fstat_id(d)? != a {
            return Err("dup of a socket changed its inode");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_inode_per_socket_pos);

/// sockfs is its own superblock: a socket is neither the shared anon inode
/// nor on its superblock.
fn smoke_abi_socket_inode_not_anon_inode_neg() -> TestResult {
    with_setup(|| {
        let s = crate::abi_fdio2_tests::fstat_id(open_unix_stream()?)?;
        let ev = call(Syscall::Eventfd.raw(), a1(0, 0))
            .filter(|fd| *fd >= 0)
            .ok_or("eventfd failed")? as u64;
        let e = crate::abi_fdio2_tests::fstat_id(ev)?;
        if s == e || s.0 == e.0 {
            return Err("a socket reports the anon inode's st_dev");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_inode_not_anon_inode_neg
);

// ───────────── Daemon sockopt parity (resolved / avahi / userdbd) ─────────────
//
// systemd-resolved, avahi-daemon and systemd-userdbd refused to start on NARF
// because options Linux accepts came back ENOPROTOOPT. Each smoke below pins
// the Linux answer — value, errno and check order — from
// `net/ipv4/ip_sockglue.c` (`do_ip_setsockopt` / `do_ip_getsockopt`),
// `net/ipv6/ipv6_sockglue.c` (`do_ipv6_setsockopt` / `do_ipv6_getsockopt`),
// `net/ipv4/igmp.c` (`__ip_mc_join_group` / `ip_mc_leave_group`),
// `net/ipv6/mcast.c` (`__ipv6_sock_mc_join` / `ipv6_sock_mc_drop`) and
// `net/core/sock.c` (`sk_setsockopt` / `sk_getsockopt` / `sock_set_timeout`).

mod sockopt_parity {
    pub const AF_INET6: u64 = 10;
    pub const IPPROTO_IP: u64 = 0;
    pub const IPPROTO_IPV6: u64 = 41;
    // SOL_SOCKET
    pub const SO_DONTROUTE: u64 = 5;
    pub const SO_SNDBUF: u64 = 7;
    pub const SO_RCVBUF: u64 = 8;
    pub const SO_OOBINLINE: u64 = 10;
    pub const SO_NO_CHECK: u64 = 11;
    pub const SO_PRIORITY: u64 = 12;
    pub const SO_REUSEPORT: u64 = 15;
    pub const SO_RCVLOWAT: u64 = 18;
    pub const SO_SNDLOWAT: u64 = 19;
    pub const SO_RCVTIMEO_OLD: u64 = 20;
    pub const SO_SNDTIMEO_OLD: u64 = 21;
    pub const SO_DETACH_FILTER: u64 = 27;
    pub const SO_MARK: u64 = 36;
    pub const SO_INCOMING_CPU: u64 = 49;
    pub const SO_BINDTOIFINDEX: u64 = 62;
    pub const SO_RCVTIMEO_NEW: u64 = 66;
    pub const SO_SNDTIMEO_NEW: u64 = 67;
    pub const SO_TXREHASH: u64 = 74;
    // IPPROTO_IP
    pub const IP_TTL: u64 = 2;
    pub const IP_PKTINFO: u64 = 8;
    pub const IP_MTU_DISCOVER: u64 = 10;
    pub const IP_RECVERR: u64 = 11;
    pub const IP_RECVTTL: u64 = 12;
    pub const IP_FREEBIND: u64 = 15;
    pub const IP_TRANSPARENT: u64 = 19;
    pub const IP_RECVFRAGSIZE: u64 = 25;
    pub const IP_MULTICAST_IF: u64 = 32;
    pub const IP_MULTICAST_TTL: u64 = 33;
    pub const IP_MULTICAST_LOOP: u64 = 34;
    pub const IP_ADD_MEMBERSHIP: u64 = 35;
    pub const IP_DROP_MEMBERSHIP: u64 = 36;
    pub const IP_MULTICAST_ALL: u64 = 49;
    pub const IP_UNICAST_IF: u64 = 50;
    // IPPROTO_IPV6
    pub const IPV6_UNICAST_HOPS: u64 = 16;
    pub const IPV6_MULTICAST_IF: u64 = 17;
    pub const IPV6_MULTICAST_HOPS: u64 = 18;
    pub const IPV6_MULTICAST_LOOP: u64 = 19;
    pub const IPV6_ADD_MEMBERSHIP: u64 = 20;
    pub const IPV6_DROP_MEMBERSHIP: u64 = 21;
    pub const IPV6_MTU: u64 = 24;
    pub const IPV6_V6ONLY: u64 = 26;
    pub const IPV6_MULTICAST_ALL: u64 = 29;
    pub const IPV6_RECVPKTINFO: u64 = 49;
    pub const IPV6_RECVHOPLIMIT: u64 = 51;
    pub const IPV6_RECVTCLASS: u64 = 66;
    pub const IPV6_TCLASS: u64 = 67;
    pub const IPV6_UNICAST_IF: u64 = 76;
    pub const IPV6_RECVFRAGSIZE: u64 = 77;
    pub const IPV6_FREEBIND: u64 = 78;
    /// 224.0.0.251 (mDNS) and 224.0.0.252 (LLMNR), host order.
    pub const MDNS_V4: u32 = 0xE000_00FB;
    pub const LLMNR_V4: u32 = 0xE000_00FC;
    /// ff02::fb.
    pub const MDNS_V6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
    /// An interface index no test host has.
    pub const NO_IFINDEX: u32 = 0x7fff0;
}
use sockopt_parity as so;

fn sockopt_set(fd: u64, level: u64, name: u64, val: &[u8]) -> Result<i64, &'static str> {
    call(
        Syscall::SocketSetSockOpt.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: level,
            arg2: name,
            arg3: val.as_ptr() as u64,
            arg4: val.len() as u64,
            ..Default::default()
        },
    )
    .ok_or("setsockopt status")
}

fn sockopt_set_int(fd: u64, level: u64, name: u64, v: i32) -> Result<i64, &'static str> {
    sockopt_set(fd, level, name, &v.to_ne_bytes())
}

/// getsockopt into `out`; returns (return value, optlen written back).
fn sockopt_get(fd: u64, level: u64, name: u64, out: &mut [u8]) -> Result<(i64, u32), &'static str> {
    let mut len = out.len() as u32;
    let r = call(
        Syscall::SocketGetSockOpt.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: level,
            arg2: name,
            arg3: out.as_mut_ptr() as u64,
            arg4: (&mut len as *mut u32) as u64,
            ..Default::default()
        },
    )
    .ok_or("getsockopt status")?;
    Ok((r, len))
}

fn sockopt_get_int(fd: u64, level: u64, name: u64) -> Result<i32, &'static str> {
    let mut out = [0u8; 4];
    match sockopt_get(fd, level, name, &mut out)? {
        (0, 4) => Ok(i32::from_ne_bytes(out)),
        (0, _) => Err("int getsockopt did not report optlen 4"),
        _ => Err("int getsockopt failed"),
    }
}

fn sockopt_expect_int(
    fd: u64,
    level: u64,
    name: u64,
    want: i32,
    what: &'static str,
) -> Result<(), &'static str> {
    if sockopt_get_int(fd, level, name)? != want {
        return Err(what);
    }
    Ok(())
}

fn sockopt_socket(domain: u64, kind: u64) -> Result<u64, &'static str> {
    match socket_errno(domain, kind, 0)? {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("socket() failed"),
    }
}

/// `struct ip_mreqn { imr_multiaddr, imr_address, imr_ifindex }`.
fn ip_mreqn(group: u32, local: u32, ifindex: u32) -> [u8; 12] {
    let mut m = [0u8; 12];
    m[0..4].copy_from_slice(&group.to_be_bytes());
    m[4..8].copy_from_slice(&local.to_be_bytes());
    m[8..12].copy_from_slice(&ifindex.to_ne_bytes());
    m
}

/// `struct ipv6_mreq { ipv6mr_multiaddr, ipv6mr_interface }`.
fn ipv6_mreq(group: [u8; 16], ifindex: u32) -> [u8; 20] {
    let mut m = [0u8; 20];
    m[..16].copy_from_slice(&group);
    m[16..20].copy_from_slice(&ifindex.to_ne_bytes());
    m
}

fn sockaddr_in(ip: u32, port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip.to_be_bytes());
    sa
}

fn sockaddr_in6(ip: [u8; 16], port: u16, scope: u32) -> [u8; 28] {
    let mut sa = [0u8; 28];
    sa[0..2].copy_from_slice(&(so::AF_INET6 as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[8..24].copy_from_slice(&ip);
    sa[24..28].copy_from_slice(&scope.to_ne_bytes());
    sa
}

fn sockopt_bind(fd: u64, sa: &[u8]) -> Result<(), &'static str> {
    match call(
        Syscall::SocketBind.raw(),
        a2(fd, sa.as_ptr() as u64, sa.len() as u64),
    ) {
        Some(0) => Ok(()),
        _ => Err("bind failed"),
    }
}

fn sockopt_sendto(fd: u64, buf: &[u8], sa: &[u8]) -> Option<i64> {
    let mut args = a3(fd, buf.as_ptr() as u64, buf.len() as u64, 0);
    args.arg4 = sa.as_ptr() as u64;
    args.arg5 = sa.len() as u64;
    call(Syscall::SocketSend.raw(), args)
}

fn sockopt_recv_nb(fd: u64, buf: &mut [u8]) -> Option<i64> {
    call(
        Syscall::SocketRecv.raw(),
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, MSG_DONTWAIT),
    )
}

fn sockopt_close(fds: &[u64]) {
    for fd in fds {
        let _ = call(Syscall::Close.raw(), a0(*fd));
    }
}

type SetCase<'a> = (u64, u64, &'a [u8], i64, &'static str);

/// resolved's LLMNR/mDNS IPv4 datagram setup (`manager_llmnr_ipv4_udp_fd`,
/// `manager_mdns_ipv4_fd`) and avahi's `avahi_open_socket_ipv4`, including
/// avahi's one-byte `uint8_t` IP_MULTICAST_TTL / IP_MULTICAST_LOOP optvals:
/// every option is accepted and reads back what was stored.
fn smoke_abi_socket_sockopt_ip_multicast_pos() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        // do_ip_getsockopt defaults: mc_loop 1, mc_ttl 1, mc_all 1,
        // pmtudisc IP_PMTUDISC_WANT (inet_create), uc_index 0.
        for (name, want, what) in [
            (
                so::IP_MULTICAST_LOOP,
                1,
                "default IP_MULTICAST_LOOP is not 1",
            ),
            (so::IP_MULTICAST_TTL, 1, "default IP_MULTICAST_TTL is not 1"),
            (so::IP_MULTICAST_ALL, 1, "default IP_MULTICAST_ALL is not 1"),
            (
                so::IP_MTU_DISCOVER,
                1,
                "default IP_MTU_DISCOVER is not WANT",
            ),
            (so::IP_UNICAST_IF, 0, "default IP_UNICAST_IF is not 0"),
        ] {
            sockopt_expect_int(u, so::IPPROTO_IP, name, want, what)?;
        }
        for (name, v, what) in [
            (so::IP_PKTINFO, 1, "IP_PKTINFO"),
            (so::IP_RECVTTL, 1, "IP_RECVTTL"),
            (so::IP_TTL, 255, "IP_TTL"),
            (so::IP_MULTICAST_TTL, 255, "IP_MULTICAST_TTL"),
            (so::IP_MULTICAST_LOOP, 0, "IP_MULTICAST_LOOP"),
            (so::IP_MTU_DISCOVER, 5, "IP_MTU_DISCOVER OMIT"),
            (so::IP_RECVERR, 1, "IP_RECVERR"),
            (so::IP_RECVFRAGSIZE, 1, "IP_RECVFRAGSIZE"),
            (so::IP_MULTICAST_ALL, 0, "IP_MULTICAST_ALL"),
        ] {
            if sockopt_set_int(u, so::IPPROTO_IP, name, v)? != 0 {
                return Err(what);
            }
            if sockopt_get_int(u, so::IPPROTO_IP, name)? != v {
                return Err(what);
            }
        }
        // avahi's uint8_t optvals: a 1-byte optval is the value.
        if sockopt_set(u, so::IPPROTO_IP, so::IP_MULTICAST_LOOP, &[1])? != 0
            || sockopt_get_int(u, so::IPPROTO_IP, so::IP_MULTICAST_LOOP)? != 1
        {
            return Err("1-byte IP_MULTICAST_LOOP was not stored");
        }
        if sockopt_set(u, so::IPPROTO_IP, so::IP_MULTICAST_TTL, &[7])? != 0
            || sockopt_get_int(u, so::IPPROTO_IP, so::IP_MULTICAST_TTL)? != 7
        {
            return Err("1-byte IP_MULTICAST_TTL was not stored");
        }
        // A 1-byte getsockopt of a small value copies one byte (copyval).
        let mut one = [0u8; 1];
        if sockopt_get(u, so::IPPROTO_IP, so::IP_MULTICAST_TTL, &mut one)? != (0, 1) || one[0] != 7
        {
            return Err("1-byte getsockopt(IP_MULTICAST_TTL) did not copy one byte");
        }
        // IP_UNICAST_IF takes the index in network byte order.
        let be1 = 1u32.to_be_bytes();
        if sockopt_set(u, so::IPPROTO_IP, so::IP_UNICAST_IF, &be1)? != 0
            || sockopt_get_int(u, so::IPPROTO_IP, so::IP_UNICAST_IF)? != i32::from_ne_bytes(be1)
        {
            return Err("IP_UNICAST_IF(lo) did not round-trip in network byte order");
        }
        // IP_MULTICAST_IF by in_addr; getsockopt reports the address.
        let lo = 0x7F00_0001u32.to_be_bytes();
        if sockopt_set(u, so::IPPROTO_IP, so::IP_MULTICAST_IF, &lo)? != 0 {
            return Err("IP_MULTICAST_IF(127.0.0.1) was refused");
        }
        let mut addr = [0u8; 4];
        if sockopt_get(u, so::IPPROTO_IP, so::IP_MULTICAST_IF, &mut addr)? != (0, 4) || addr != lo {
            return Err("getsockopt(IP_MULTICAST_IF) did not report 127.0.0.1");
        }
        // FREEBIND and TRANSPARENT are separate inet bits.
        if sockopt_set_int(u, so::IPPROTO_IP, so::IP_FREEBIND, 1)? != 0
            || sockopt_get_int(u, so::IPPROTO_IP, so::IP_FREEBIND)? != 1
            || sockopt_get_int(u, so::IPPROTO_IP, so::IP_TRANSPARENT)? != 0
        {
            return Err("IP_FREEBIND leaked into IP_TRANSPARENT");
        }
        // Group membership on lo, mreqn and mreq forms.
        let m = ip_mreqn(so::LLMNR_V4, 0, 1);
        if sockopt_set(u, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &m)? != 0 {
            return Err("IP_ADD_MEMBERSHIP(224.0.0.252, lo) was refused");
        }
        if sockopt_set(u, so::IPPROTO_IP, so::IP_DROP_MEMBERSHIP, &m)? != 0 {
            return Err("IP_DROP_MEMBERSHIP of a joined group was refused");
        }
        let mreq = ip_mreqn(so::MDNS_V4, 0x7F00_0001, 0);
        if sockopt_set(u, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &mreq[..8])? != 0
            || sockopt_set(u, so::IPPROTO_IP, so::IP_DROP_MEMBERSHIP, &mreq[..8])? != 0
        {
            return Err("8-byte ip_mreq join/leave by interface address failed");
        }
        sockopt_close(&[u]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_ip_multicast_pos
);

/// The IP-level errno contract, in `do_ip_setsockopt`'s check order.
fn smoke_abi_socket_sockopt_ip_multicast_neg() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        let t = sockopt_socket(AF_INET, SOCK_STREAM)?;
        let one = 1i32.to_ne_bytes();
        let big = 256i32.to_ne_bytes();
        let two = 2i32.to_ne_bytes();
        let six = 6i32.to_ne_bytes();
        let no_if = so::NO_IFINDEX.to_be_bytes();
        let testnet = 0xC000_0201u32.to_be_bytes();
        let group = ip_mreqn(so::MDNS_V4, 0, 1);
        let unicast = ip_mreqn(0x7F00_0001, 0, 1);
        let nodev = ip_mreqn(so::MDNS_V4, 0, so::NO_IFINDEX);
        let nodev_if = ip_mreqn(0, 0, so::NO_IFINDEX);
        let checks: [SetCase<'_>; 14] = [
            (
                u,
                so::IP_MULTICAST_LOOP,
                &[],
                EINVAL,
                "IP_MULTICAST_LOOP optlen 0 is not EINVAL",
            ),
            (
                u,
                so::IP_MULTICAST_TTL,
                &big,
                EINVAL,
                "IP_MULTICAST_TTL 256 is not EINVAL",
            ),
            (
                t,
                so::IP_MULTICAST_TTL,
                &one,
                EINVAL,
                "IP_MULTICAST_TTL on TCP is not EINVAL",
            ),
            (
                u,
                so::IP_MULTICAST_ALL,
                &two,
                EINVAL,
                "IP_MULTICAST_ALL 2 is not EINVAL",
            ),
            (
                u,
                so::IP_MTU_DISCOVER,
                &six,
                EINVAL,
                "IP_MTU_DISCOVER 6 is not EINVAL",
            ),
            (
                u,
                so::IP_UNICAST_IF,
                &[0],
                EINVAL,
                "IP_UNICAST_IF optlen 1 is not EINVAL",
            ),
            (
                u,
                so::IP_UNICAST_IF,
                &no_if,
                EADDRNOTAVAIL,
                "IP_UNICAST_IF unknown index",
            ),
            (
                u,
                so::IP_MULTICAST_IF,
                &[0, 0, 0],
                EINVAL,
                "IP_MULTICAST_IF optlen 3 is not EINVAL",
            ),
            (
                u,
                so::IP_MULTICAST_IF,
                &testnet,
                EADDRNOTAVAIL,
                "IP_MULTICAST_IF non-local addr",
            ),
            (
                u,
                so::IP_MULTICAST_IF,
                &nodev_if,
                EADDRNOTAVAIL,
                "IP_MULTICAST_IF unknown ifindex",
            ),
            (
                u,
                so::IP_ADD_MEMBERSHIP,
                &group[..7],
                EINVAL,
                "IP_ADD_MEMBERSHIP optlen 7",
            ),
            (
                u,
                so::IP_ADD_MEMBERSHIP,
                &unicast,
                EINVAL,
                "IP_ADD_MEMBERSHIP unicast group",
            ),
            (
                u,
                so::IP_ADD_MEMBERSHIP,
                &nodev,
                ENODEV,
                "IP_ADD_MEMBERSHIP unknown device",
            ),
            (
                t,
                so::IP_ADD_MEMBERSHIP,
                &group,
                EPROTO,
                "IP_ADD_MEMBERSHIP on TCP is not EPROTO",
            ),
        ];
        for (fd, name, val, want, what) in checks {
            if sockopt_set(fd, so::IPPROTO_IP, name, val)? != want {
                return Err(what);
            }
        }
        // Double join → EADDRINUSE; leaving a group never joined → EADDRNOTAVAIL.
        if sockopt_set(u, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &group)? != 0
            || sockopt_set(u, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &group)? != EADDRINUSE
        {
            return Err("a repeated IP_ADD_MEMBERSHIP is not EADDRINUSE");
        }
        let other = ip_mreqn(so::LLMNR_V4, 0, 1);
        if sockopt_set(u, so::IPPROTO_IP, so::IP_DROP_MEMBERSHIP, &other)? != EADDRNOTAVAIL {
            return Err("IP_DROP_MEMBERSHIP of a group never joined is not EADDRNOTAVAIL");
        }
        // Unknown IP option; IPv6 level on an AF_INET socket.
        if sockopt_set(u, so::IPPROTO_IP, 199, &one)? != ENOPROTOOPT {
            return Err("unknown IP option set is not ENOPROTOOPT");
        }
        let mut out = [0u8; 4];
        if sockopt_get(u, so::IPPROTO_IP, 199, &mut out)?.0 != ENOPROTOOPT {
            return Err("unknown IP option get is not ENOPROTOOPT");
        }
        if sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_MULTICAST_LOOP, &one)? != ENOPROTOOPT {
            return Err("IPPROTO_IPV6 set on AF_INET is not ENOPROTOOPT (ip_setsockopt)");
        }
        if sockopt_get(u, so::IPPROTO_IPV6, so::IPV6_MULTICAST_LOOP, &mut out)?.0 != EOPNOTSUPP {
            return Err("IPPROTO_IPV6 get on AF_INET is not EOPNOTSUPP (do_ip_getsockopt)");
        }
        sockopt_close(&[u, t]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_ip_multicast_neg
);

/// resolved's LLMNR/mDNS IPv6 setup and avahi's `avahi_open_socket_ipv6`.
fn smoke_abi_socket_sockopt_ipv6_multicast_pos() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        // inet6_create defaults: mc_loop 1, mcast_hops 1, mc_all 1,
        // hop_limit -1 reported as the devconf default 64.
        for (name, want, what) in [
            (
                so::IPV6_MULTICAST_LOOP,
                1,
                "default IPV6_MULTICAST_LOOP is not 1",
            ),
            (
                so::IPV6_MULTICAST_HOPS,
                1,
                "default IPV6_MULTICAST_HOPS is not 1",
            ),
            (
                so::IPV6_UNICAST_HOPS,
                64,
                "default IPV6_UNICAST_HOPS is not 64",
            ),
            (
                so::IPV6_MULTICAST_ALL,
                1,
                "default IPV6_MULTICAST_ALL is not 1",
            ),
            (
                so::IPV6_MULTICAST_IF,
                0,
                "default IPV6_MULTICAST_IF is not 0",
            ),
        ] {
            sockopt_expect_int(u, so::IPPROTO_IPV6, name, want, what)?;
        }
        for (name, v, what) in [
            (so::IPV6_RECVPKTINFO, 1, "IPV6_RECVPKTINFO"),
            (so::IPV6_RECVHOPLIMIT, 1, "IPV6_RECVHOPLIMIT"),
            (so::IPV6_UNICAST_HOPS, 255, "IPV6_UNICAST_HOPS"),
            (so::IPV6_MULTICAST_HOPS, 255, "IPV6_MULTICAST_HOPS"),
            (so::IPV6_MULTICAST_LOOP, 0, "IPV6_MULTICAST_LOOP"),
            (so::IPV6_V6ONLY, 1, "IPV6_V6ONLY"),
            (so::IPV6_MULTICAST_IF, 1, "IPV6_MULTICAST_IF"),
            (so::IPV6_TCLASS, 0x28, "IPV6_TCLASS"),
            (so::IPV6_RECVFRAGSIZE, 1, "IPV6_RECVFRAGSIZE"),
            (so::IPV6_FREEBIND, 1, "IPV6_FREEBIND"),
            (so::IPV6_MULTICAST_ALL, 0, "IPV6_MULTICAST_ALL"),
        ] {
            if sockopt_set_int(u, so::IPPROTO_IPV6, name, v)? != 0 {
                return Err(what);
            }
            if sockopt_get_int(u, so::IPPROTO_IPV6, name)? != v {
                return Err(what);
            }
        }
        // -1 selects the default for both hop limits and the traffic class.
        for (name, want, what) in [
            (
                so::IPV6_MULTICAST_HOPS,
                1,
                "IPV6_MULTICAST_HOPS -1 did not restore 1",
            ),
            (
                so::IPV6_UNICAST_HOPS,
                64,
                "IPV6_UNICAST_HOPS -1 did not report 64",
            ),
            (so::IPV6_TCLASS, 0, "IPV6_TCLASS -1 did not restore 0"),
        ] {
            if sockopt_set_int(u, so::IPPROTO_IPV6, name, -1)? != 0
                || sockopt_get_int(u, so::IPPROTO_IPV6, name)? != want
            {
                return Err(what);
            }
        }
        // IPV6_MTU: 0 is legal (do_ipv6_setsockopt `val && val < IPV6_MIN_MTU`).
        if sockopt_set_int(u, so::IPPROTO_IPV6, so::IPV6_MTU, 0)? != 0
            || sockopt_set_int(u, so::IPPROTO_IPV6, so::IPV6_MTU, 1280)? != 0
        {
            return Err("IPV6_MTU 0 / 1280 was refused");
        }
        let be1 = 1u32.to_be_bytes();
        if sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_UNICAST_IF, &be1)? != 0
            || sockopt_get_int(u, so::IPPROTO_IPV6, so::IPV6_UNICAST_IF)? != i32::from_ne_bytes(be1)
        {
            return Err("IPV6_UNICAST_IF(lo) did not round-trip");
        }
        let m = ipv6_mreq(so::MDNS_V6, 1);
        if sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_ADD_MEMBERSHIP, &m)? != 0
            || sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_DROP_MEMBERSHIP, &m)? != 0
        {
            return Err("IPV6_ADD/DROP_MEMBERSHIP(ff02::fb, lo) failed");
        }
        // An AF_INET6 datagram socket takes SOL_IP options (ipv6_setsockopt
        // hands `level == SOL_IP` to ip_setsockopt).
        if sockopt_set_int(u, so::IPPROTO_IP, so::IP_MULTICAST_LOOP, 0)? != 0
            || sockopt_get_int(u, so::IPPROTO_IP, so::IP_MULTICAST_LOOP)? != 0
        {
            return Err("SOL_IP IP_MULTICAST_LOOP on AF_INET6 did not round-trip");
        }
        sockopt_close(&[u]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_ipv6_multicast_pos
);

/// A socket's IPv6 memberships take 56 bytes each of its option memory, which
/// stays below `net.core.optmem_max` (`sock_kmalloc`): then ENOMEM, before the
/// device is looked at and after EADDRINUSE; leaving a group makes room.
fn smoke_abi_socket_ipv6_memberships_are_bounded() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        let nth = |n: usize, ifindex| {
            let mut group = so::MDNS_V6;
            group[8..16].copy_from_slice(&(n as u64 + 0x1000).to_be_bytes());
            ipv6_mreq(group, ifindex)
        };
        let set = |name, m: &[u8]| sockopt_set(u, so::IPPROTO_IPV6, name, m);
        let most = (narf_filesystem::procfs::sys_net::optmem_max(0) - 1) / 56;
        for n in 0..most {
            if set(so::IPV6_ADD_MEMBERSHIP, &nth(n, 1))? != 0 {
                return Err("a membership within optmem_max was refused");
            }
        }
        for (m, want, what) in [
            (nth(most, 1), ENOMEM, "one membership too many"),
            (nth(most, so::NO_IFINDEX), ENOMEM, "ENOMEM before ENODEV"),
            (nth(0, 1), EADDRINUSE, "EADDRINUSE before ENOMEM"),
        ] {
            if set(so::IPV6_ADD_MEMBERSHIP, &m)? != want {
                return Err(what);
            }
        }
        if set(so::IPV6_DROP_MEMBERSHIP, &nth(0, 1))? != 0
            || set(so::IPV6_ADD_MEMBERSHIP, &nth(most, 1))? != 0
        {
            return Err("leaving a group did not make room for another");
        }
        sockopt_close(&[u]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_ipv6_memberships_are_bounded
);

/// The IPv6-level errno contract (`do_ipv6_setsockopt` / `ipv6_setsockopt`).
fn smoke_abi_socket_sockopt_ipv6_multicast_neg() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        let t = sockopt_socket(so::AF_INET6, SOCK_STREAM)?;
        let one = 1i32.to_ne_bytes();
        let two = 2i32.to_ne_bytes();
        let big = 256i32.to_ne_bytes();
        let neg2 = (-2i32).to_ne_bytes();
        let no_if = so::NO_IFINDEX.to_ne_bytes();
        let no_if_be = so::NO_IFINDEX.to_be_bytes();
        let small_mtu = 1000i32.to_ne_bytes();
        let group = ipv6_mreq(so::MDNS_V6, 1);
        let nodev = ipv6_mreq(so::MDNS_V6, so::NO_IFINDEX);
        let mut uni = [0u8; 16];
        uni[15] = 1;
        let unicast = ipv6_mreq(uni, 1);
        let checks: [SetCase<'_>; 16] = [
            (
                u,
                so::IPV6_MULTICAST_LOOP,
                &one[..1],
                EINVAL,
                "IPV6_MULTICAST_LOOP optlen 1",
            ),
            (
                u,
                so::IPV6_MULTICAST_LOOP,
                &two,
                EINVAL,
                "IPV6_MULTICAST_LOOP 2 is not EINVAL",
            ),
            (
                u,
                so::IPV6_MULTICAST_HOPS,
                &one[..3],
                EINVAL,
                "IPV6_MULTICAST_HOPS optlen 3",
            ),
            (
                u,
                so::IPV6_MULTICAST_HOPS,
                &big,
                EINVAL,
                "IPV6_MULTICAST_HOPS 256 is not EINVAL",
            ),
            (
                u,
                so::IPV6_MULTICAST_HOPS,
                &neg2,
                EINVAL,
                "IPV6_MULTICAST_HOPS -2 is not EINVAL",
            ),
            (
                t,
                so::IPV6_MULTICAST_HOPS,
                &one,
                ENOPROTOOPT,
                "IPV6_MULTICAST_HOPS on TCP",
            ),
            (
                u,
                so::IPV6_UNICAST_HOPS,
                &one[..1],
                EINVAL,
                "IPV6_UNICAST_HOPS optlen 1",
            ),
            (
                u,
                so::IPV6_MULTICAST_IF,
                &no_if,
                ENODEV,
                "IPV6_MULTICAST_IF unknown index",
            ),
            (
                t,
                so::IPV6_MULTICAST_IF,
                &one,
                ENOPROTOOPT,
                "IPV6_MULTICAST_IF on TCP",
            ),
            (
                u,
                so::IPV6_UNICAST_IF,
                &no_if_be,
                EADDRNOTAVAIL,
                "IPV6_UNICAST_IF unknown index",
            ),
            (
                u,
                so::IPV6_MTU,
                &small_mtu,
                EINVAL,
                "IPV6_MTU 1000 is not EINVAL",
            ),
            (
                u,
                so::IPV6_TCLASS,
                &big,
                EINVAL,
                "IPV6_TCLASS 256 is not EINVAL",
            ),
            (
                u,
                so::IPV6_ADD_MEMBERSHIP,
                &group[..19],
                EINVAL,
                "IPV6_ADD_MEMBERSHIP optlen 19",
            ),
            (
                u,
                so::IPV6_ADD_MEMBERSHIP,
                &nodev,
                ENODEV,
                "IPV6_ADD_MEMBERSHIP unknown device",
            ),
            (
                u,
                so::IPV6_ADD_MEMBERSHIP,
                &unicast,
                EINVAL,
                "IPV6_ADD_MEMBERSHIP unicast group",
            ),
            (
                t,
                so::IPV6_ADD_MEMBERSHIP,
                &group,
                EPROTO,
                "IPV6_ADD_MEMBERSHIP on TCP",
            ),
        ];
        for (fd, name, val, want, what) in checks {
            if sockopt_set(fd, so::IPPROTO_IPV6, name, val)? != want {
                return Err(what);
            }
        }
        if sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_ADD_MEMBERSHIP, &group)? != 0
            || sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_ADD_MEMBERSHIP, &group)? != EADDRINUSE
        {
            return Err("a repeated IPV6_ADD_MEMBERSHIP is not EADDRINUSE");
        }
        let other = ipv6_mreq([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 3], 1);
        if sockopt_set(u, so::IPPROTO_IPV6, so::IPV6_DROP_MEMBERSHIP, &other)? != EADDRNOTAVAIL {
            return Err("IPV6_DROP_MEMBERSHIP of a group never joined is not EADDRNOTAVAIL");
        }
        // Unknown option; a foreign level on AF_INET6 is ENOPROTOOPT both ways.
        let mut out = [0u8; 4];
        if sockopt_set(u, so::IPPROTO_IPV6, 199, &one)? != ENOPROTOOPT
            || sockopt_get(u, so::IPPROTO_IPV6, 199, &mut out)?.0 != ENOPROTOOPT
        {
            return Err("unknown IPv6 option is not ENOPROTOOPT");
        }
        if sockopt_get(u, 281, 1, &mut out)?.0 != ENOPROTOOPT {
            return Err("a foreign level get on AF_INET6 is not ENOPROTOOPT (ipv6_getsockopt)");
        }
        sockopt_close(&[u, t]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_ipv6_multicast_neg
);

fn timeval_bytes(sec: i64, usec: i64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&sec.to_ne_bytes());
    b[8..].copy_from_slice(&usec.to_ne_bytes());
    b
}

fn read_timeval(fd: u64, name: u64) -> Result<(i64, i64), &'static str> {
    let mut b = [0u8; 16];
    match sockopt_get(fd, SOL_SOCKET, name, &mut b)? {
        (0, 16) => Ok((
            i64::from_ne_bytes(b[..8].try_into().unwrap_or([0; 8])),
            i64::from_ne_bytes(b[8..].try_into().unwrap_or([0; 8])),
        )),
        _ => Err("timeout getsockopt failed or did not report 16 bytes"),
    }
}

/// userdbd's `SO_RCVTIMEO` (old `struct timeval` layout on x86_64) and the
/// `SO_*TIMEO_NEW` `__kernel_sock_timeval` layout: stored, read back through
/// either name, `{0,0}` = no timeout, a negative tv_sec stores zero.
fn smoke_abi_socket_sockopt_timeo_pos() -> TestResult {
    with_setup(|| {
        let l = open_unix_stream()?;
        if read_timeval(l, so::SO_RCVTIMEO_OLD)? != (0, 0)
            || read_timeval(l, so::SO_SNDTIMEO_NEW)? != (0, 0)
        {
            return Err("default timeouts are not {0,0}");
        }
        if sockopt_set(l, SOL_SOCKET, so::SO_RCVTIMEO_OLD, &timeval_bytes(25, 0))? != 0 {
            return Err("SO_RCVTIMEO(25 s) on an AF_UNIX stream socket was refused");
        }
        if read_timeval(l, so::SO_RCVTIMEO_OLD)? != (25, 0)
            || read_timeval(l, so::SO_RCVTIMEO_NEW)? != (25, 0)
        {
            return Err("SO_RCVTIMEO did not read back as 25 s through both names");
        }
        if sockopt_set(
            l,
            SOL_SOCKET,
            so::SO_SNDTIMEO_NEW,
            &timeval_bytes(2, 250_000),
        )? != 0
            || read_timeval(l, so::SO_SNDTIMEO_OLD)? != (2, 250_000)
        {
            return Err("SO_SNDTIMEO_NEW {2, 250000} did not round-trip");
        }
        // The send and receive timeouts are independent.
        if read_timeval(l, so::SO_RCVTIMEO_OLD)? != (25, 0) {
            return Err("SO_SNDTIMEO clobbered SO_RCVTIMEO");
        }
        if sockopt_set(l, SOL_SOCKET, so::SO_RCVTIMEO_OLD, &timeval_bytes(0, 0))? != 0
            || read_timeval(l, so::SO_RCVTIMEO_OLD)? != (0, 0)
        {
            return Err("SO_RCVTIMEO {0,0} did not clear the timeout");
        }
        if sockopt_set(l, SOL_SOCKET, so::SO_RCVTIMEO_OLD, &timeval_bytes(-3, 0))? != 0
            || read_timeval(l, so::SO_RCVTIMEO_OLD)? != (0, 0)
        {
            return Err("negative SO_RCVTIMEO was not stored as a zero timeout");
        }
        // A short getsockopt buffer is truncated to it, not refused.
        let mut half = [0u8; 8];
        if sockopt_set(l, SOL_SOCKET, so::SO_RCVTIMEO_OLD, &timeval_bytes(9, 0))? != 0
            || sockopt_get(l, SOL_SOCKET, so::SO_RCVTIMEO_OLD, &mut half)? != (0, 8)
            || i64::from_ne_bytes(half) != 9
        {
            return Err("an 8-byte SO_RCVTIMEO getsockopt was not truncated");
        }
        let u = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        if sockopt_set(u, SOL_SOCKET, so::SO_RCVTIMEO_NEW, &timeval_bytes(1, 0))? != 0 {
            return Err("SO_RCVTIMEO_NEW on UDP was refused");
        }
        sockopt_close(&[l, u]);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sockopt_timeo_pos);

/// `sock_copy_user_timeval` / `sock_set_timeout` errnos.
fn smoke_abi_socket_sockopt_timeo_neg() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        let tv = timeval_bytes(1, 0);
        for (name, len, what) in [
            (
                so::SO_RCVTIMEO_OLD,
                8usize,
                "SO_RCVTIMEO optlen 8 is not EINVAL",
            ),
            (
                so::SO_RCVTIMEO_NEW,
                15,
                "SO_RCVTIMEO_NEW optlen 15 is not EINVAL",
            ),
            (so::SO_SNDTIMEO_OLD, 3, "SO_SNDTIMEO optlen 3 is not EINVAL"),
        ] {
            if sockopt_set(u, SOL_SOCKET, name, &tv[..len])? != EINVAL {
                return Err(what);
            }
        }
        for (usec, what) in [
            (1_000_000i64, "SO_RCVTIMEO usec 1000000 is not EDOM"),
            (-1, "SO_RCVTIMEO usec -1 is not EDOM"),
        ] {
            if sockopt_set(u, SOL_SOCKET, so::SO_RCVTIMEO_OLD, &timeval_bytes(1, usec))? != EDOM {
                return Err(what);
            }
        }
        // EDOM did not store anything.
        if read_timeval(u, so::SO_RCVTIMEO_OLD)? != (0, 0) {
            return Err("a rejected SO_RCVTIMEO changed the stored timeout");
        }
        sockopt_close(&[u]);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_socket_sockopt_timeo_neg);

/// SOL_SOCKET options `sk_setsockopt` accepts and `sk_getsockopt` reports.
fn smoke_abi_socket_sockopt_sol_socket_pos() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        // SO_SNDBUF / SO_RCVBUF store twice the request, floored at
        // SOCK_MIN_SNDBUF (4608) / SOCK_MIN_RCVBUF (2304).
        for (name, v, want, what) in [
            (
                so::SO_RCVBUF,
                4096,
                8192,
                "SO_RCVBUF 4096 did not read back 8192",
            ),
            (
                so::SO_SNDBUF,
                65536,
                131_072,
                "SO_SNDBUF 65536 did not read back 131072",
            ),
            (so::SO_RCVBUF, 0, 2304, "SO_RCVBUF 0 did not floor at 2304"),
            (so::SO_SNDBUF, 0, 4608, "SO_SNDBUF 0 did not floor at 4608"),
            (so::SO_DONTROUTE, 1, 1, "SO_DONTROUTE"),
            (so::SO_OOBINLINE, 1, 1, "SO_OOBINLINE"),
            (so::SO_NO_CHECK, 1, 1, "SO_NO_CHECK"),
            (so::SO_PRIORITY, 6, 6, "SO_PRIORITY 6"),
            (so::SO_RCVLOWAT, 0, 1, "SO_RCVLOWAT 0 did not read back 1"),
            (so::SO_RCVLOWAT, 16, 16, "SO_RCVLOWAT 16"),
            (so::SO_MARK, 7, 7, "SO_MARK (privileged)"),
            (so::SO_BINDTOIFINDEX, 1, 1, "SO_BINDTOIFINDEX(lo)"),
        ] {
            if sockopt_set_int(u, SOL_SOCKET, name, v)? != 0 {
                return Err(what);
            }
            if sockopt_get_int(u, SOL_SOCKET, name)? != want {
                return Err(what);
            }
        }
        let mut dev = [0u8; 16];
        if sockopt_get(u, SOL_SOCKET, SO_BINDTODEVICE, &mut dev)? != (0, 3) || &dev[..3] != b"lo\0"
        {
            return Err("SO_BINDTOIFINDEX(1) is not visible as SO_BINDTODEVICE \"lo\"");
        }
        sockopt_expect_int(u, SOL_SOCKET, so::SO_SNDLOWAT, 1, "SO_SNDLOWAT is not 1")?;
        sockopt_expect_int(
            u,
            SOL_SOCKET,
            so::SO_INCOMING_CPU,
            -1,
            "default SO_INCOMING_CPU is not -1",
        )?;
        let t = sockopt_socket(AF_INET, SOCK_STREAM)?;
        if sockopt_set_int(t, SOL_SOCKET, so::SO_TXREHASH, 0)? != 0
            || sockopt_get_int(t, SOL_SOCKET, so::SO_TXREHASH)? != 0
        {
            return Err("SO_TXREHASH 0 on TCP did not round-trip");
        }
        let un = open_unix_stream()?;
        if sockopt_set_int(un, SOL_SOCKET, SO_PASSCRED, 1)? != 0
            || sockopt_get_int(un, SOL_SOCKET, SO_PASSCRED)? != 1
        {
            return Err("SO_PASSCRED on AF_UNIX did not round-trip");
        }
        sockopt_close(&[u, t, un]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_sol_socket_pos
);

/// SOL_SOCKET errnos: read-only / write-only names, family and protocol
/// restrictions, short optlen, and the capability checks.
fn smoke_abi_socket_sockopt_sol_socket_neg() -> TestResult {
    with_setup(|| {
        let u = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        let un = open_unix_stream()?;
        let one = 1i32.to_ne_bytes();
        let mut out = [0u8; 4];
        if sockopt_set(u, SOL_SOCKET, so::SO_SNDLOWAT, &one)? != ENOPROTOOPT {
            return Err("SO_SNDLOWAT set is not ENOPROTOOPT");
        }
        if sockopt_set(u, SOL_SOCKET, so::SO_DETACH_FILTER, &one)? != ENOENT {
            return Err("SO_DETACH_FILTER with no filter is not ENOENT");
        }
        if sockopt_set(u, SOL_SOCKET, so::SO_TXREHASH, &one)? != EOPNOTSUPP
            || sockopt_get(u, SOL_SOCKET, so::SO_TXREHASH, &mut out)?.0 != EOPNOTSUPP
        {
            return Err("SO_TXREHASH on UDP is not EOPNOTSUPP");
        }
        if sockopt_set(u, SOL_SOCKET, SO_PASSCRED, &one)? != EOPNOTSUPP
            || sockopt_get(u, SOL_SOCKET, SO_PASSCRED, &mut out)?.0 != EOPNOTSUPP
        {
            return Err("SO_PASSCRED on AF_INET is not EOPNOTSUPP (sk_may_scm_recv)");
        }
        if sockopt_set(un, SOL_SOCKET, so::SO_REUSEPORT, &one)? != EOPNOTSUPP {
            return Err("SO_REUSEPORT on AF_UNIX is not EOPNOTSUPP");
        }
        if sockopt_set_int(un, SOL_SOCKET, so::SO_REUSEPORT, 0)? != 0 {
            return Err("SO_REUSEPORT 0 on AF_UNIX was refused");
        }
        if sockopt_set(u, SOL_SOCKET, so::SO_PRIORITY, &one[..3])? != EINVAL {
            return Err("SO_PRIORITY optlen 3 is not EINVAL");
        }
        if sockopt_set(u, SOL_SOCKET, 1999, &one)? != ENOPROTOOPT
            || sockopt_get(u, SOL_SOCKET, 1999, &mut out)?.0 != ENOPROTOOPT
        {
            return Err("an unknown SOL_SOCKET option is not ENOPROTOOPT");
        }
        // sock_bindtoindex_locked: a negative index is EINVAL; it never looks
        // the index up, so an unknown one is stored as-is.
        if sockopt_set_int(u, SOL_SOCKET, so::SO_BINDTOIFINDEX, -1)? != EINVAL {
            return Err("SO_BINDTOIFINDEX -1 is not EINVAL");
        }
        if sockopt_set_int(u, SOL_SOCKET, so::SO_BINDTOIFINDEX, so::NO_IFINDEX as i32)? != 0
            || sockopt_get_int(u, SOL_SOCKET, so::SO_BINDTOIFINDEX)? != so::NO_IFINDEX as i32
        {
            return Err("SO_BINDTOIFINDEX of an unknown index was not stored");
        }
        // Unprivileged: SO_MARK and SO_PRIORITY > 6 need CAP_NET_RAW/ADMIN.
        drop_to_unprivileged_uid()?;
        if sockopt_set(u, SOL_SOCKET, so::SO_MARK, &one)? != EPERM {
            return Err("unprivileged SO_MARK is not EPERM");
        }
        if sockopt_set_int(u, SOL_SOCKET, so::SO_PRIORITY, 7)? != EPERM {
            return Err("unprivileged SO_PRIORITY 7 is not EPERM");
        }
        if sockopt_set_int(u, SOL_SOCKET, so::SO_PRIORITY, 6)? != 0 {
            return Err("unprivileged SO_PRIORITY 6 was refused");
        }
        sockopt_close(&[u, un]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_sol_socket_neg
);

/// IP_MULTICAST_LOOP / IP_ADD_MEMBERSHIP have real effect: a multicast sent
/// out lo reaches every local member bound to the port (`ip_mc_output` +
/// `__udp4_lib_mcast_deliver`); a non-member socket gets it only while
/// IP_MULTICAST_ALL is set (`ip_mc_sf_allow`).
fn smoke_abi_socket_sockopt_mcast_delivery_pos() -> TestResult {
    with_setup(|| {
        // Boot registers `lo` with the stack (`install_net_stack`); the
        // kernel-test boot does not run that path, and which smoke ran first
        // is a link-order accident, so register it here like the siblings.
        narf_net::iface::register_loopback_iface();
        const PORT: u16 = 47_351;
        let group = ip_mreqn(so::MDNS_V4, 0, 1);
        let mut members = [0u64; 2];
        for m in members.iter_mut() {
            *m = sockopt_socket(AF_INET, SOCK_DGRAM)?;
            if sockopt_set_int(*m, SOL_SOCKET, SO_REUSEADDR, 1)? != 0 {
                return Err("SO_REUSEADDR failed");
            }
            sockopt_bind(*m, &sockaddr_in(0, PORT))?;
            if sockopt_set(*m, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &group)? != 0 {
                return Err("IP_ADD_MEMBERSHIP(lo) failed");
            }
        }
        let bystander = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        let excluded = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        for s in [bystander, excluded] {
            if sockopt_set_int(s, SOL_SOCKET, SO_REUSEADDR, 1)? != 0 {
                return Err("SO_REUSEADDR failed");
            }
            sockopt_bind(s, &sockaddr_in(0, PORT))?;
        }
        if sockopt_set_int(excluded, so::IPPROTO_IP, so::IP_MULTICAST_ALL, 0)? != 0 {
            return Err("IP_MULTICAST_ALL 0 failed");
        }
        let tx = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        if sockopt_set(tx, so::IPPROTO_IP, so::IP_MULTICAST_IF, &ip_mreqn(0, 0, 1))? != 0 {
            return Err("IP_MULTICAST_IF(lo) failed");
        }
        if sockopt_sendto(tx, b"mdns", &sockaddr_in(so::MDNS_V4, PORT)) != Some(4) {
            return Err("sendto(224.0.0.251) did not send 4 bytes");
        }
        let mut buf = [0u8; 16];
        for m in members {
            if sockopt_recv_nb(m, &mut buf) != Some(4) || &buf[..4] != b"mdns" {
                return Err("a member bound to the port did not get its own copy");
            }
        }
        if sockopt_recv_nb(bystander, &mut buf) != Some(4) {
            return Err("a non-member with IP_MULTICAST_ALL=1 did not get the group's datagram");
        }
        if sockopt_recv_nb(excluded, &mut buf) != Some(EAGAIN) {
            return Err("a non-member with IP_MULTICAST_ALL=0 received the datagram");
        }
        // After every member leaves, the host no longer listens on lo.
        for m in members {
            if sockopt_set(m, so::IPPROTO_IP, so::IP_DROP_MEMBERSHIP, &group)? != 0 {
                return Err("IP_DROP_MEMBERSHIP failed");
            }
        }
        if sockopt_sendto(tx, b"late", &sockaddr_in(so::MDNS_V4, PORT)) != Some(4) {
            return Err("second sendto(224.0.0.251) failed");
        }
        if sockopt_recv_nb(bystander, &mut buf) != Some(EAGAIN) {
            return Err("a group nobody on lo has joined was still delivered");
        }
        sockopt_close(&members);
        sockopt_close(&[bystander, excluded, tx]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_sockopt_mcast_delivery_pos
);

/// IPv6: joining ff02::fb on lo succeeds, but a multicast out lo is
/// ENETUNREACH. lo has no multicast route (`addrconf_add_mroute` installs
/// ff00::/8 only on devices `addrconf_dev_config` configures, not
/// loopback), so `ip6_dst_lookup_flow` fails; a member on lo gets nothing.
/// Linux 7.3: `sendto(ff02::fb)` with IPV6_MULTICAST_IF=1 is
/// "[Errno 101] Network is unreachable".
fn smoke_abi_socket_sockopt_mcast6_out_lo_is_unreachable() -> TestResult {
    with_setup(|| {
        const PORT: u16 = 47_353;
        let rx = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        sockopt_bind(rx, &sockaddr_in6([0; 16], PORT, 0))?;
        let group = ipv6_mreq(so::MDNS_V6, 1);
        if sockopt_set(rx, so::IPPROTO_IPV6, so::IPV6_ADD_MEMBERSHIP, &group)? != 0 {
            return Err("IPV6_ADD_MEMBERSHIP(ff02::fb, lo) failed");
        }
        let tx = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        if sockopt_set_int(tx, so::IPPROTO_IPV6, so::IPV6_MULTICAST_IF, 1)? != 0 {
            return Err("IPV6_MULTICAST_IF(lo) failed");
        }
        if sockopt_sendto(tx, b"mdns6", &sockaddr_in6(so::MDNS_V6, PORT, 0)) != Some(ENETUNREACH) {
            return Err("sendto(ff02::fb) out lo was not ENETUNREACH");
        }
        let mut buf = [0u8; 16];
        if sockopt_recv_nb(rx, &mut buf) != Some(EAGAIN) {
            return Err("an IPv6 multicast out lo reached a member");
        }
        sockopt_close(&[rx, tx]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pktinfo-ifindex",
    smoke_abi_socket_sockopt_mcast6_out_lo_is_unreachable
);

/// avahi-daemon takes every mDNS datagram's interface from IP_PKTINFO /
/// IPV6_PKTINFO and asserts it is a real one (`dispatch_packet: Assertion
/// 'iface > 0'`). It names each send's interface and source with the same
/// cmsg (`avahi_send_dns_packet_ipv4/6`) and never sets
/// IP(V6)_MULTICAST_IF. Linux reports the device a datagram was delivered
/// on:
/// - a datagram to 127.0.0.1 or ::1 arrives on lo, ifindex 1;
/// - one to an address of the host's arrives on that address's device.
///   `ip_route_output_key_hash_rcu` sets `orig_oif = FIB_RES_OIF` for an
///   RTN_LOCAL route, and `ip6_rcv_core` takes `IP6CB->iif` from the
///   local route's `rt6i_idev`. An unbound IPv6 sender's source is that
///   address (RFC 6724 rule 1);
/// - the IP_MULTICAST_LOOP copy arrives on the output device. A nonzero
///   `ipi_ifindex` / `ipi6_ifindex` names that device (`ip_cmsg_send`,
///   `ip6_datagram_send_ctl`), and `ipi_spec_dst` / `ipi6_addr` is the
///   source. An IPv6 group send out lo is ENETUNREACH.
///
/// Linux 7.3 on the desktop: 224.0.0.251 via IP_PKTINFO(1, 127.0.0.1), and
/// unicast to 127.0.0.1 and ::1, report ifindex 1. Unicast to enp14s0's
/// address reports 2, and to its link-local fe80::..%2 reports 2 from that
/// address. ff02::fb via IPV6_PKTINFO(1, ::1) is ENETUNREACH. NARF reported
/// ::1 as ifindex 0, which aborted avahi at boot, and sent avahi's per-link
/// packets out whatever device the group route picked.
fn smoke_abi_socket_pktinfo_reports_the_delivering_device() -> TestResult {
    use alloc::vec::Vec;
    const DEV: &str = "abi-pki0";
    const DEV_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x4b, 0x01];
    const DEV_IP: [u8; 4] = [10, 75, 1, 20];
    const DEV_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x4b, 0x01];
    const LO4: [u8; 4] = [127, 0, 0, 1];
    const LO6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const PORT4: u16 = 47_511;
    const PORT6: u16 = 47_512;
    const SOL_IP: i32 = 0;
    const SOL_IPV6: i32 = 41;
    const IPV6_PKTINFO: i32 = 50;
    static DEV_TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        DEV_TX.lock().push(frame.to_vec());
        Ok(())
    }
    /// The source of each UDP datagram the device sent to 224.0.0.251
    /// (joining the group may also send IGMP reports there).
    fn group_udp_sources() -> Vec<[u8; 4]> {
        DEV_TX
            .lock()
            .iter()
            .filter(|f| {
                f.len() >= 34
                    && f[12..14] == [0x08, 0x00]
                    && f[23] == 17
                    && f[30..34] == so::MDNS_V4.to_be_bytes()
            })
            .map(|f| [f[26], f[27], f[28], f[29]])
            .collect()
    }
    /// sendmsg `payload` to `to` carrying one `(level, type, data)` cmsg.
    fn send_cmsg(fd: u64, payload: &[u8], to: &[u8], level: i32, kind: i32, data: &[u8]) -> i64 {
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(payload.len() as u64).to_ne_bytes());
        let space = 16 + ((data.len() + 7) & !7);
        let mut ctrl = alloc::vec![0u8; space];
        ctrl[0..8].copy_from_slice(&((16 + data.len()) as u64).to_ne_bytes());
        ctrl[8..12].copy_from_slice(&level.to_ne_bytes());
        ctrl[12..16].copy_from_slice(&kind.to_ne_bytes());
        ctrl[16..16 + data.len()].copy_from_slice(data);
        let mut msg = [0u8; 56];
        msg[0..8].copy_from_slice(&(to.as_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(to.len() as u32).to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(space as u64).to_ne_bytes());
        call(Syscall::SocketSendMsg.raw(), a2(fd, msg.as_ptr() as u64, 0)).unwrap_or(i64::MIN)
    }
    /// recvmsg one datagram: its source sockaddr and the PKTINFO ifindex
    /// (`None` when no PKTINFO record came).
    fn recv_pktinfo(fd: u64, v6: bool) -> Result<([u8; 28], Option<u32>), &'static str> {
        let mut data = [0u8; 64];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
        let mut name = [0u8; 28];
        let mut ctrl = [0u8; 256];
        let mut msg = [0u8; 56];
        msg[0..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        match call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd, msg.as_mut_ptr() as u64, MSG_DONTWAIT),
        ) {
            Some(n) if n >= 0 => {}
            _ => return Err("the datagram did not arrive"),
        }
        let controllen = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
        // in_pktinfo starts with ipi_ifindex; in6_pktinfo has it after
        // the 16-byte ipi6_addr.
        let (want_level, want_kind, at) = if v6 {
            (SOL_IPV6, IPV6_PKTINFO, 16)
        } else {
            (SOL_IP, so::IP_PKTINFO as i32, 0)
        };
        let mut off = 0usize;
        while off + 16 <= controllen {
            let len = u64::from_ne_bytes(ctrl[off..off + 8].try_into().unwrap()) as usize;
            let level = i32::from_ne_bytes(ctrl[off + 8..off + 12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[off + 12..off + 16].try_into().unwrap());
            if len < 16 || off + len > controllen {
                return Err("recvmsg returned a malformed cmsghdr");
            }
            if level == want_level && kind == want_kind && len >= 16 + at + 4 {
                let i = off + 16 + at;
                let ifindex = u32::from_ne_bytes(ctrl[i..i + 4].try_into().unwrap());
                return Ok((name, Some(ifindex)));
            }
            off += (len + 7) & !7;
        }
        Ok((name, None))
    }
    fn in_pktinfo(ifindex: u32, spec_dst: [u8; 4]) -> [u8; 12] {
        let mut p = [0u8; 12];
        p[0..4].copy_from_slice(&ifindex.to_ne_bytes());
        p[4..8].copy_from_slice(&spec_dst);
        p
    }
    fn in6_pktinfo(addr: [u8; 16], ifindex: u32) -> [u8; 20] {
        let mut p = [0u8; 20];
        p[..16].copy_from_slice(&addr);
        p[16..20].copy_from_slice(&ifindex.to_ne_bytes());
        p
    }
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        narf_net::iface::register(DEV, DEV_MAC, capture);
        narf_net::iface::set_link_state(DEV, true);
        narf_net::iface::set_iface_ipv4_fields(DEV, DEV_IP, [0; 4]);
        narf_net::iface::add_addr(DEV, DEV_IP, 24);
        narf_net::ipv6::addrs::add(narf_net::ipv6::addrs::Ipv6IfAddr {
            iface: alloc::string::String::from(DEV),
            addr: DEV_LL,
            prefix_len: 64,
            state: narf_net::ipv6::addrs::AddrState::Preferred,
            scope: narf_net::ipv6::addrs::AddrScope::LinkLocal,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        });
        DEV_TX.lock().clear();
        let rx4 = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        let rx6 = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        let result = (|| -> Result<(), &'static str> {
            let dev = narf_net::iface::ifindex_of(DEV).ok_or("the test device has no ifindex")?;
            sockopt_bind(rx4, &sockaddr_in(0, PORT4))?;
            if sockopt_set_int(rx6, so::IPPROTO_IPV6, so::IPV6_V6ONLY, 1)? != 0 {
                return Err("IPV6_V6ONLY failed");
            }
            sockopt_bind(rx6, &sockaddr_in6([0; 16], PORT6, 0))?;
            if sockopt_set_int(rx4, so::IPPROTO_IP, so::IP_PKTINFO, 1)? != 0
                || sockopt_set_int(rx6, so::IPPROTO_IPV6, so::IPV6_RECVPKTINFO, 1)? != 0
            {
                return Err("IP_PKTINFO / IPV6_RECVPKTINFO failed");
            }
            // avahi joins each link's group by index (struct ip_mreqn).
            for ifindex in [1, dev] {
                let mreqn = ip_mreqn(so::MDNS_V4, 0, ifindex);
                if sockopt_set(rx4, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &mreqn)? != 0 {
                    return Err("IP_ADD_MEMBERSHIP(224.0.0.251) failed");
                }
                let mreq = ipv6_mreq(so::MDNS_V6, ifindex);
                if sockopt_set(rx6, so::IPPROTO_IPV6, so::IPV6_ADD_MEMBERSHIP, &mreq)? != 0 {
                    return Err("IPV6_ADD_MEMBERSHIP(ff02::fb) failed");
                }
            }
            let lo4 = u32::from_be_bytes(LO4);
            let dev4 = u32::from_be_bytes(DEV_IP);

            // IPv4 unicast to 127.0.0.1 arrives on lo.
            if sockopt_sendto(rx4, b"lo4", &sockaddr_in(lo4, PORT4)) != Some(3) {
                return Err("sendto(127.0.0.1) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx4, false)?;
            if ifindex != Some(1) || name[4..8] != LO4 {
                return Err("a datagram to 127.0.0.1 did not report lo (ifindex 1)");
            }
            // IPv4 unicast to the device's address arrives on the device.
            if sockopt_sendto(rx4, b"dev4", &sockaddr_in(dev4, PORT4)) != Some(4) {
                return Err("sendto(the device's address) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx4, false)?;
            if ifindex != Some(dev) || name[4..8] != DEV_IP {
                return Err("a datagram to the device's address did not report the device");
            }
            // avahi on lo.IPv4: IP_PKTINFO(lo, 127.0.0.1) to the group loops
            // back on lo from 127.0.0.1 and does not leave the device.
            let sent = send_cmsg(
                rx4,
                b"mdns-lo",
                &sockaddr_in(so::MDNS_V4, PORT4),
                SOL_IP,
                so::IP_PKTINFO as i32,
                &in_pktinfo(1, LO4),
            );
            if sent != 7 {
                return Err("sendmsg(224.0.0.251, IP_PKTINFO lo) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx4, false)?;
            if ifindex != Some(1) || name[4..8] != LO4 {
                return Err("an IP_PKTINFO(lo) group send did not loop back on lo from 127.0.0.1");
            }
            if !group_udp_sources().is_empty() {
                return Err("an IP_PKTINFO(lo) group send left the test device");
            }
            // avahi on the device: IP_PKTINFO(dev, its address) leaves the
            // device from that address and loops back on it.
            let sent = send_cmsg(
                rx4,
                b"mdns-dev",
                &sockaddr_in(so::MDNS_V4, PORT4),
                SOL_IP,
                so::IP_PKTINFO as i32,
                &in_pktinfo(dev, DEV_IP),
            );
            if sent != 8 {
                return Err("sendmsg(224.0.0.251, IP_PKTINFO dev) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx4, false)?;
            if ifindex != Some(dev) || name[4..8] != DEV_IP {
                return Err("an IP_PKTINFO(dev) group send did not loop back on the device");
            }
            if group_udp_sources() != [DEV_IP] {
                return Err(
                    "an IP_PKTINFO(dev) group send did not leave the device from its address",
                );
            }
            // An ifindex naming no device is ENODEV.
            let sent = send_cmsg(
                rx4,
                b"nodev",
                &sockaddr_in(so::MDNS_V4, PORT4),
                SOL_IP,
                so::IP_PKTINFO as i32,
                &in_pktinfo(so::NO_IFINDEX, [0; 4]),
            );
            if sent != ENODEV {
                return Err("an IP_PKTINFO ifindex naming no device was not ENODEV");
            }

            // IPv6 unicast to ::1 arrives on lo from ::1, unscoped.
            if sockopt_sendto(rx6, b"lo6", &sockaddr_in6(LO6, PORT6, 0)) != Some(3) {
                return Err("sendto(::1) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx6, true)?;
            if ifindex != Some(1) || name[8..24] != LO6 || name[24..28] != [0; 4] {
                return Err("a datagram to ::1 did not report lo (ifindex 1)");
            }
            // To the device's link-local: the device, from that address.
            if sockopt_sendto(rx6, b"ll6", &sockaddr_in6(DEV_LL, PORT6, dev)) != Some(3) {
                return Err("sendto(the device's link-local) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx6, true)?;
            if ifindex != Some(dev) || name[8..24] != DEV_LL {
                return Err("a datagram to the device's link-local did not report the device");
            }
            // avahi on lo.IPv6: IPV6_PKTINFO(::1, lo) to ff02::fb.
            let sent = send_cmsg(
                rx6,
                b"mdns6-lo",
                &sockaddr_in6(so::MDNS_V6, PORT6, 0),
                SOL_IPV6,
                IPV6_PKTINFO,
                &in6_pktinfo(LO6, 1),
            );
            if sent != ENETUNREACH {
                return Err("an IPV6_PKTINFO(lo) group send was not ENETUNREACH");
            }
            // avahi on the device: IPV6_PKTINFO(::, dev) loops back on the
            // device from its link-local.
            let sent = send_cmsg(
                rx6,
                b"mdns6-dev",
                &sockaddr_in6(so::MDNS_V6, PORT6, 0),
                SOL_IPV6,
                IPV6_PKTINFO,
                &in6_pktinfo([0; 16], dev),
            );
            if sent != 9 {
                return Err("sendmsg(ff02::fb, IPV6_PKTINFO dev) failed");
            }
            let (name, ifindex) = recv_pktinfo(rx6, true)?;
            if ifindex != Some(dev) || name[8..24] != DEV_LL {
                return Err("an IPV6_PKTINFO(dev) group send did not loop back on the device");
            }
            Ok(())
        })();
        sockopt_close(&[rx4, rx6]);
        narf_net::ipv6::addrs::remove(DEV, &DEV_LL);
        narf_net::iface::del_addr(DEV, DEV_IP, 24);
        result
    })
}
kernel_test_in!(
    "syscall_abi/pktinfo-ifindex",
    smoke_abi_socket_pktinfo_reports_the_delivering_device
);

/// IP_PKTINFO of a group datagram from the wire: `ipi_ifindex` is the
/// arrival device, `ipi_addr` the group, and `ipi_spec_dst` the address
/// `fib_compute_spec_dst` picks for replying to the sender. That is the
/// preferred source of the route back to it, found by `fib_lookup` with no
/// output device (`flowi4_iif = LOOPBACK_IFINDEX`), not the arrival
/// device's address.
///
/// Linux 7.3 on the desktop, whose enp14s0 (192.168.3.165) and wlan0
/// (192.168.1.211) share 192.168.0.0/22 with enp14s0's route preferred:
/// mDNS from 192.168.3.241 to 224.0.0.251 arriving on wlan0 reports
/// ifindex 3 with ipi_spec_dst 192.168.3.165. NARF reported wlan0's own
/// 192.168.1.211.
fn smoke_abi_socket_pktinfo_spec_dst_is_the_route_back() -> TestResult {
    const A: &str = "abi-spd-a";
    const B: &str = "abi-spd-b";
    const A_IP: [u8; 4] = [10, 76, 3, 165];
    const B_IP: [u8; 4] = [10, 76, 1, 211];
    const SENDER: [u8; 4] = [10, 76, 3, 241];
    const PORT: u16 = 47_531;
    const SOL_IP: i32 = 0;
    fn discard(_: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    /// recvmsg one datagram: its IP_PKTINFO `(ifindex, spec_dst, addr)`.
    fn recv_pktinfo(fd: u64) -> Result<(u32, [u8; 4], [u8; 4]), &'static str> {
        let mut data = [0u8; 64];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 256];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        match call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd, msg.as_mut_ptr() as u64, MSG_DONTWAIT),
        ) {
            Some(n) if n >= 0 => {}
            _ => return Err("the group datagram did not arrive"),
        }
        let controllen = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
        let mut off = 0usize;
        while off + 16 <= controllen {
            let len = u64::from_ne_bytes(ctrl[off..off + 8].try_into().unwrap()) as usize;
            let level = i32::from_ne_bytes(ctrl[off + 8..off + 12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[off + 12..off + 16].try_into().unwrap());
            if len < 16 || off + len > controllen {
                return Err("recvmsg returned a malformed cmsghdr");
            }
            if level == SOL_IP && kind == so::IP_PKTINFO as i32 && len >= 28 {
                let p = &ctrl[off + 16..off + 28];
                let ifindex = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                return Ok((
                    ifindex,
                    [p[4], p[5], p[6], p[7]],
                    [p[8], p[9], p[10], p[11]],
                ));
            }
            off += (len + 7) & !7;
        }
        Err("the group datagram carried no IP_PKTINFO")
    }
    with_setup(|| {
        // A's connected /22 is installed first, so it is the route back.
        for (name, mac, ip) in [(A, 0xa1, A_IP), (B, 0xb1, B_IP)] {
            narf_net::iface::register(name, [0x02, 0, 0, 0, 0x4c, mac], discard);
            narf_net::iface::set_link_state(name, true);
            narf_net::iface::set_iface_ipv4_fields(name, ip, [0; 4]);
            narf_net::iface::add_addr(name, ip, 22);
        }
        let rx = sockopt_socket(AF_INET, SOCK_DGRAM)?;
        let result = (|| -> Result<(), &'static str> {
            let b = narf_net::iface::ifindex_of(B).ok_or("B has no ifindex")?;
            sockopt_bind(rx, &sockaddr_in(0, PORT))?;
            if sockopt_set_int(rx, so::IPPROTO_IP, so::IP_PKTINFO, 1)? != 0 {
                return Err("IP_PKTINFO failed");
            }
            let mreqn = ip_mreqn(so::MDNS_V4, 0, b);
            if sockopt_set(rx, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &mreqn)? != 0 {
                return Err("IP_ADD_MEMBERSHIP(224.0.0.251) on B failed");
            }
            if narf_net::route::route_lookup(narf_net::ipv4::Ipv4Addr(SENDER))
                .is_none_or(|r| r.iface != A)
            {
                return Err("fixture: the route back to the sender is not A's");
            }
            if !crate::socket::deliver_wire_datagram(
                0,
                &SENDER,
                5353,
                &so::MDNS_V4.to_be_bytes(),
                PORT,
                b"mdns",
                b,
                narf_net::udp_sock::RxIpMeta {
                    ttl: 255,
                    tos: 0,
                    options: Default::default(),
                    sum: Default::default(),
                },
            ) {
                return Err("the group datagram arriving on B reached no socket");
            }
            let (ifindex, spec_dst, addr) = recv_pktinfo(rx)?;
            if ifindex != b || addr != so::MDNS_V4.to_be_bytes() {
                return Err("IP_PKTINFO did not report the arrival device and the group");
            }
            if spec_dst != A_IP {
                return Err("ipi_spec_dst was not the source of the route back to the sender");
            }
            Ok(())
        })();
        sockopt_close(&[rx]);
        narf_net::iface::del_addr(A, A_IP, 22);
        narf_net::iface::del_addr(B, B_IP, 22);
        result
    })
}
kernel_test_in!(
    "syscall_abi/pktinfo-spec-dst",
    smoke_abi_socket_pktinfo_spec_dst_is_the_route_back
);

/// The desktop's IPv6 state: a link-local address only, and a route to the
/// world via the router's link-local address. Linux `ip6_datagram_connect`
/// → `ip6_dst_lookup_flow` takes the route and `ipv6_dev_get_saddr` picks
/// the link-local address (RFC 6724 rule 2 ranks scopes, it filters none),
/// so connect succeeds; `inet6_getname` then reports
/// `ipv6_iface_scope_id(addr, sk->sk_bound_dev_if)` — the socket's bound
/// device, which a connect to a global address leaves 0. Chromium's
/// `IsGloballyReachable` reads this source and treats link-local as "no
/// IPv6". NARF reported the egress ifindex as sin6_scope_id.
fn smoke_abi_socket_inet6_udp_link_local_source_scope_is_bound_dev() -> TestResult {
    with_setup(|| {
        fn discard(_: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
            Ok(())
        }
        const IFACE: &str = "abi-v6ll0";
        const LL: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x55, 0x65, 0x7b, 0x7b, 0x9a, 0xbe, 0xb7, 0xb1,
        ];
        const ROUTER: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x84, 0x43, 0x42, 0xff, 0xfe, 0xa5, 0x25, 0x61,
        ];
        const PREFIX: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        const DST: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
        ];
        narf_net::iface::register(IFACE, [0x02, 0, 0, 0, 0x6c, 1], discard);
        narf_net::iface::set_link_state(IFACE, true);
        narf_net::ipv6::addrs::add(narf_net::ipv6::addrs::Ipv6IfAddr {
            iface: alloc::string::String::from(IFACE),
            addr: LL,
            prefix_len: 64,
            state: narf_net::ipv6::addrs::AddrState::Preferred,
            scope: narf_net::ipv6::addrs::AddrScope::LinkLocal,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        });
        narf_net::ipv6::route::add(narf_net::ipv6::route::Route {
            prefix: PREFIX,
            prefix_len: 48,
            gateway: Some(ROUTER),
            iface: alloc::string::String::from(IFACE),
            metric: 1024,
            valid_deadline_ns: 0,
            protocol: narf_net::ipv6::route::RTPROT_KERNEL,
            pref: narf_net::ipv6::route::PREF_MEDIUM,
        });
        let result = (|| {
            let u = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
            let peer = sockaddr_in6(DST, 443, 0);
            if call(
                Syscall::SocketConnect.raw(),
                a2(u, peer.as_ptr() as u64, peer.len() as u64),
            ) != Some(0)
            {
                return Err("connect to a global address via a link-local router failed");
            }
            let mut out = [0u8; 28];
            let mut outlen = (out.len() as u32).to_ne_bytes();
            if call(
                Syscall::SocketGetSockName.raw(),
                a2(u, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
            ) != Some(0)
            {
                return Err("getsockname failed");
            }
            if out[8..24] != LL {
                return Err("the connected source is not the link-local address");
            }
            if u32::from_ne_bytes([out[24], out[25], out[26], out[27]]) != 0 {
                return Err("sin6_scope_id is not sk_bound_dev_if (0) for an unbound socket");
            }
            sockopt_close(&[u]);
            Ok(())
        })();
        narf_net::ipv6::route::remove(&PREFIX, 48, IFACE);
        narf_net::ipv6::addrs::remove(IFACE, &LL);
        result
    })
}
kernel_test_in!(
    "syscall_abi/inet6-llsrc",
    smoke_abi_socket_inet6_udp_link_local_source_scope_is_bound_dev
);

/// `rawv6_sendmsg`: a message goes by a route, also out of the device that the socket is
/// bound to. Without one it is ENETUNREACH and nothing is sent. The place of the port names
/// the protocol of the socket, or none.
fn smoke_abi_socket_icmp6_raw_send_needs_a_route() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    const IFACE: &str = "abi-v6raw0";
    const SO_BINDTODEVICE: u64 = 25;
    const IPPROTO_ICMPV6: u64 = 58;
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    static SENT: AtomicU32 = AtomicU32::new(0);
    fn count(_: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        SENT.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    with_setup(|| {
        let (mut own, mut dst) = (PREFIX, PREFIX);
        (own[15], dst[15]) = (1, 2);
        narf_net::iface::register(IFACE, [0x02, 0, 0, 0, 0x6e, 1], count);
        narf_net::iface::set_link_state(IFACE, true);
        let result = (|| {
            let fd = match socket_errno(so::AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)? {
                fd if fd >= 0 => fd as u64,
                _ => return Err("socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) failed"),
            };
            let asked = (|| {
                if sockopt_set(fd, SOL_SOCKET, SO_BINDTODEVICE, b"abi-v6raw0\0")? != 0 {
                    return Err("SO_BINDTODEVICE failed");
                }
                let echo = [128u8, 0, 0, 0, 0, 1, 0, 1];
                let before = SENT.load(Ordering::Relaxed);
                if sockopt_sendto(fd, &echo, &sockaddr_in6(dst, 0, 0)) != Some(ENETUNREACH) {
                    return Err("a raw send without a route was not ENETUNREACH");
                }
                if SENT.load(Ordering::Relaxed) != before {
                    return Err("a raw send without a route sent something");
                }
                narf_net::ipv6::addrs::add(narf_net::ipv6::addrs::Ipv6IfAddr {
                    iface: alloc::string::String::from(IFACE),
                    addr: own,
                    prefix_len: 64,
                    state: narf_net::ipv6::addrs::AddrState::Preferred,
                    scope: narf_net::ipv6::addrs::AddrScope::Global,
                    preferred_deadline_ns: u64::MAX,
                    valid_deadline_ns: u64::MAX,
                    temporary: false,
                });
                narf_net::ipv6::route::add(narf_net::ipv6::route::Route {
                    prefix: PREFIX,
                    prefix_len: 64,
                    gateway: None,
                    iface: alloc::string::String::from(IFACE),
                    metric: 256,
                    valid_deadline_ns: 0,
                    protocol: narf_net::ipv6::route::RTPROT_KERNEL,
                    pref: narf_net::ipv6::route::PREF_MEDIUM,
                });
                if sockopt_sendto(fd, &echo, &sockaddr_in6(dst, 58, 0)) != Some(8) {
                    return Err("a raw send with a route failed");
                }
                if sockopt_sendto(fd, &echo, &sockaddr_in6(dst, 17, 0)) != Some(EINVAL) {
                    return Err("a raw send for another protocol was not EINVAL");
                }
                Ok(())
            })();
            sockopt_close(&[fd]);
            asked
        })();
        narf_net::ipv6::route::remove(&PREFIX, 64, IFACE);
        narf_net::ipv6::addrs::remove(IFACE, &own);
        narf_net::iface::unregister(IFACE);
        result
    })
}
kernel_test_in!(
    "syscall_abi/icmp6-raw-route",
    smoke_abi_socket_icmp6_raw_send_needs_a_route
);

/// NetworkManager's ndisc (libndp `myrecvfrom6`) learns which device a
/// Router Advertisement arrived on from the raw ICMPv6 socket: the
/// link-local source's `sin6_scope_id` and the IPV6_PKTINFO ifindex, and
/// RFC 4861 §6.1.2 validity from the IPV6_HOPLIMIT (255). Linux
/// `rawv6_recvmsg` sets `sin6_scope_id = ipv6_iface_scope_id(saddr,
/// inet6_iif(skb))` and `ip6_datagram_recv_ctl` emits both cmsgs. NARF gave
/// scope 0 and no control messages, so a handler registered for one ifindex
/// never saw an RA and NM never configured IPv6 (SLAAC, DHCPv6, RDNSS).
fn smoke_abi_socket_icmp6_raw_ra_reports_ingress_device_and_hoplimit() -> TestResult {
    const SOL_IPV6: i32 = 41;
    const IPV6_PKTINFO: i32 = 50;
    const IPV6_HOPLIMIT: i32 = 52;
    const IPPROTO_ICMPV6: u64 = 58;
    const MSG_DONTWAIT: u64 = 0x40;
    const IFACE: &str = "abi-v6ra0";
    const ROUTER: [u8; 16] = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x84, 0x43, 0x42, 0xff, 0xfe, 0xa5, 0x25, 0x61,
    ];
    const ALL_NODES: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    fn discard(_: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    with_setup(|| {
        narf_net::iface::register(IFACE, [0x02, 0, 0, 0, 0x6d, 1], discard);
        narf_net::iface::set_link_state(IFACE, true);
        let ifindex = narf_net::iface::ifindex_of(IFACE).ok_or("test device has no ifindex")?;
        let fd = match socket_errno(so::AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)? {
            fd if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) failed"),
        };
        let result = (|| -> Result<(), &'static str> {
            if sockopt_set_int(fd, so::IPPROTO_IPV6, so::IPV6_RECVPKTINFO, 1)? != 0
                || sockopt_set_int(fd, so::IPPROTO_IPV6, so::IPV6_RECVHOPLIMIT, 1)? != 0
            {
                return Err("enabling IPV6_RECVPKTINFO / IPV6_RECVHOPLIMIT failed");
            }
            // A Router Advertisement with router lifetime 0 (no default
            // route is installed), from the router's link-local address.
            let mut ra = [0u8; 16];
            ra[0] = 134;
            ra[4] = 64;
            let sum = narf_net::ipv6_stack::icmp6_checksum(ROUTER, ALL_NODES, &ra);
            ra[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut packet = alloc::vec![0x60, 0, 0, 0, 0, 16, 58, 255];
            packet.extend_from_slice(&ROUTER);
            packet.extend_from_slice(&ALL_NODES);
            packet.extend_from_slice(&ra);
            narf_net::ipv6_stack::rx_frame(IFACE, &packet);

            let mut data = [0u8; 64];
            let mut name = [0u8; 28];
            let mut ctrl = [0u8; 128];
            let mut iov = [0u8; 16];
            iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
            iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[0..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
            msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
            match call(
                Syscall::SocketRecvMsg.raw(),
                a2(fd, msg.as_mut_ptr() as u64, MSG_DONTWAIT),
            ) {
                Some(16) => {}
                _ => return Err("the raw ICMPv6 socket did not receive the 16-byte RA"),
            }
            if data[0] != 134 || name[8..24] != ROUTER {
                return Err("the received message is not the router's RA");
            }
            if u32::from_ne_bytes([name[24], name[25], name[26], name[27]]) != ifindex {
                return Err("the RA's link-local source has no ingress sin6_scope_id");
            }
            let used = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
            let len0 = u64::from_ne_bytes(ctrl[0..8].try_into().unwrap()) as usize;
            let level0 = i32::from_ne_bytes(ctrl[8..12].try_into().unwrap());
            let kind0 = i32::from_ne_bytes(ctrl[12..16].try_into().unwrap());
            let pktinfo_dst = &ctrl[16..32];
            let pktinfo_ifindex = u32::from_ne_bytes(ctrl[32..36].try_into().unwrap());
            let len1 = u64::from_ne_bytes(ctrl[40..48].try_into().unwrap()) as usize;
            let level1 = i32::from_ne_bytes(ctrl[48..52].try_into().unwrap());
            let kind1 = i32::from_ne_bytes(ctrl[52..56].try_into().unwrap());
            let hoplimit = i32::from_ne_bytes(ctrl[56..60].try_into().unwrap());
            if used != 64
                || (len0, level0, kind0) != (36, SOL_IPV6, IPV6_PKTINFO)
                || pktinfo_dst != ALL_NODES
                || pktinfo_ifindex != ifindex
                || (len1, level1, kind1) != (20, SOL_IPV6, IPV6_HOPLIMIT)
                || hoplimit != 255
            {
                return Err("the RA carried no IPV6_PKTINFO(ifindex) / IPV6_HOPLIMIT(255)");
            }
            Ok(())
        })();
        sockopt_close(&[fd]);
        result
    })
}
kernel_test_in!(
    "syscall_abi/icmp6-raw-ra",
    smoke_abi_socket_icmp6_raw_ra_reports_ingress_device_and_hoplimit
);

/// IP_UNICAST_IF is the output device of an unbound socket's unicast
/// traffic: `ip4_datagram_connect` and `udp_sendmsg` take `inet->uc_index`
/// as `oif` when `sk_bound_dev_if` is 0, so the route, and with it the
/// source address, are that device's. systemd-resolved scopes its per-link
/// DNS sockets this way. NARF stored the option and never read it.
fn smoke_abi_socket_ip_unicast_if_picks_the_output_device() -> TestResult {
    const A: &str = "abi-ucif-a";
    const B: &str = "abi-ucif-b";
    const A_IP: [u8; 4] = [10, 42, 3, 165];
    const A_GW: [u8; 4] = [10, 42, 3, 1];
    const B_IP: [u8; 4] = [10, 42, 1, 211];
    const DST: [u8; 4] = [198, 18, 42, 9];
    fn discard(_: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    fn local_addr(fd: u64) -> Result<[u8; 4], &'static str> {
        let mut out = [0u8; 16];
        let mut outlen = (out.len() as u32).to_ne_bytes();
        if call(
            Syscall::SocketGetSockName.raw(),
            a2(fd, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("getsockname failed");
        }
        Ok([out[4], out[5], out[6], out[7]])
    }
    fn connect_dst(fd: u64) -> Result<(), &'static str> {
        let sa = sockaddr_in(u32::from_be_bytes(DST), 53);
        match call(
            Syscall::SocketConnect.raw(),
            a2(fd, sa.as_ptr() as u64, sa.len() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("UDP connect failed"),
        }
    }
    let net = narf_net::route::Ipv4Net {
        addr: narf_net::ipv4::Ipv4Addr([198, 18, 42, 0]),
        prefix_len: 24,
    };
    with_setup(|| {
        for (name, mac, ip) in [(A, 0xa1, A_IP), (B, 0xb1, B_IP)] {
            narf_net::iface::register(name, [0x02, 0, 0, 0, 0x2a, mac], discard);
            narf_net::iface::set_link_state(name, true);
            narf_net::iface::set_iface_ipv4_fields(name, ip, [0; 4]);
            narf_net::iface::add_addr(name, ip, 24);
        }
        narf_net::route::route_add(narf_net::route::Route {
            net_ns_id: 0,
            dst: net,
            gateway: Some(narf_net::ipv4::Ipv4Addr(A_GW).into()),
            iface: alloc::string::String::from(A),
            src_hint: None,
            metric: 0,
            scope: narf_net::route::Scope::Universe,
            table: narf_net::route::TABLE_MAIN,
            protocol: narf_net::route::RTPROT_KERNEL,
        });
        let result = (|| -> Result<(), &'static str> {
            let b_index = narf_net::iface::ifindex_of(B).ok_or("B has no ifindex")?;
            let plain = sockopt_socket(AF_INET, SOCK_DGRAM)?;
            connect_dst(plain)?;
            if local_addr(plain)? != A_IP {
                return Err("baseline: the route's device A did not source the socket");
            }
            let scoped = sockopt_socket(AF_INET, SOCK_DGRAM)?;
            if sockopt_set_int(
                scoped,
                so::IPPROTO_IP,
                so::IP_UNICAST_IF,
                b_index.to_be() as i32,
            )? != 0
            {
                return Err("IP_UNICAST_IF(B) failed");
            }
            connect_dst(scoped)?;
            if local_addr(scoped)? != B_IP {
                return Err("IP_UNICAST_IF did not make B the output device and source");
            }
            sockopt_close(&[plain, scoped]);
            Ok(())
        })();
        narf_net::route::route_delete(net, A, narf_net::route::TABLE_MAIN);
        narf_net::iface::del_addr(A, A_IP, 24);
        narf_net::iface::del_addr(B, B_IP, 24);
        result
    })
}
kernel_test_in!(
    "syscall_abi/ip-unicast-if",
    smoke_abi_socket_ip_unicast_if_picks_the_output_device
);

/// `ping_v4_sendmsg` routes with `ipc.oif = sk_bound_dev_if` (else
/// IP_UNICAST_IF) and sources from the bound address (`inet->inet_saddr`),
/// and `ping_recvmsg` → `ip_cmsg_recv` reports the reply's TTL as an IP_TTL
/// control message to an IP_RECVTTL socket. On the desktop `ping -I wlan0`
/// left through eth0 and every reply printed `ttl=0`.
fn smoke_abi_socket_ping_honours_device_source_and_recvttl() -> TestResult {
    use alloc::vec::Vec;
    const IPPROTO_ICMP: u64 = 1;
    const MSG_DONTWAIT: u64 = 0x40;
    const A: &str = "abi-ping-a";
    const B: &str = "abi-ping-b";
    const A_IP: [u8; 4] = [10, 46, 3, 165];
    const B_IP: [u8; 4] = [10, 46, 1, 211];
    const PEER: [u8; 4] = [10, 46, 1, 1];
    const A_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x2e, 0xa1];
    const B_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x2e, 0xb1];
    const PEER_MAC: [u8; 6] = [0x86, 0x43, 0x42, 0xa5, 0x25, 0x61];
    static A_TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    static B_TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture_a(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        A_TX.lock().push(frame.to_vec());
        Ok(())
    }
    fn capture_b(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        B_TX.lock().push(frame.to_vec());
        Ok(())
    }
    fn echo_requests(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        frames
            .iter()
            .filter(|f| f.len() >= 42 && f[12..14] == [0x08, 0x00] && f[23] == 1 && f[34] == 8)
            .cloned()
            .collect()
    }
    fn ping(fd: u64, seq: u16) -> Result<(), &'static str> {
        let mut req = [0u8; 16];
        req[0] = 8;
        req[6..8].copy_from_slice(&seq.to_be_bytes());
        let sa = sockaddr_in(u32::from_be_bytes(PEER), 0);
        if sockopt_sendto(fd, &req, &sa) != Some(16) {
            return Err("ping sendto failed");
        }
        Ok(())
    }
    with_setup(|| {
        for (name, mac, ip, capture) in [
            (A, A_MAC, A_IP, capture_a as narf_net::iface::SendFn),
            (B, B_MAC, B_IP, capture_b as narf_net::iface::SendFn),
        ] {
            narf_net::iface::register(name, mac, capture);
            narf_net::iface::set_link_state(name, true);
            narf_net::iface::set_iface_ipv4_fields(name, ip, [0; 4]);
            narf_net::iface::add_addr(name, ip, 22);
            narf_net::arp_cache::insert(name, PEER, PEER_MAC);
        }
        A_TX.lock().clear();
        B_TX.lock().clear();
        let ping_groups = narf_net::icmp_sock::ping_group_range(0);
        narf_net::icmp_sock::set_ping_group_range(0, (0, 0));
        let result = (|| -> Result<(), &'static str> {
            // Bound to B: the request leaves B from B's address.
            let bound = match socket_errno(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)? {
                fd if fd >= 0 => fd as u64,
                _ => return Err("socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) failed"),
            };
            if sockopt_set(bound, SOL_SOCKET, SO_BINDTODEVICE, b"abi-ping-b\0")? != 0 {
                return Err("SO_BINDTODEVICE(abi-ping-b) failed");
            }
            ping(bound, 1)?;
            let on_a = echo_requests(&core::mem::take(&mut *A_TX.lock()));
            let on_b = echo_requests(&core::mem::take(&mut *B_TX.lock()));
            let [request] = on_b.as_slice() else {
                return Err("a ping bound to B did not leave B");
            };
            if !on_a.is_empty() || request[26..30] != B_IP {
                return Err("a ping bound to B left A or not from B's address");
            }
            // Bound to B's address, no device: sourced from it.
            let sourced = match socket_errno(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)? {
                fd if fd >= 0 => fd as u64,
                _ => return Err("second ping socket failed"),
            };
            sockopt_bind(sourced, &sockaddr_in(u32::from_be_bytes(B_IP), 0))?;
            ping(sourced, 2)?;
            let mut sent = echo_requests(&core::mem::take(&mut *A_TX.lock()));
            sent.extend(echo_requests(&core::mem::take(&mut *B_TX.lock())));
            if sent.len() != 1 || sent[0][26..30] != B_IP {
                return Err("a ping bound to B's address was not sourced from it");
            }
            // The reply's TTL reaches an IP_RECVTTL socket.
            if sockopt_set_int(bound, so::IPPROTO_IP, so::IP_RECVTTL, 1)? != 0 {
                return Err("IP_RECVTTL failed");
            }
            let mut reply = alloc::vec![0u8; 14 + 20 + 16];
            let _ = narf_net::pkt::write_eth_header(&mut reply, B_MAC, PEER_MAC, 0x0800);
            let _ = narf_net::pkt::write_ipv4_header(&mut reply[14..], 36, 1, PEER, B_IP);
            reply[14 + 8] = 57;
            narf_net::pkt::set_ipv4_checksum(&mut reply[14..34]);
            reply[34] = 0;
            reply[38..42].copy_from_slice(&request[38..42]); // identifier, sequence
            let sum = narf_net::pkt::ip_checksum(&reply[34..]);
            reply[36..38].copy_from_slice(&sum.to_be_bytes());
            // Into the stack itself, as B's driver hands it up. A kernel-test
            // boot never runs `tcp_stack::init`, so `iface::on_rx_frame_from`
            // has a stack handler only after some earlier test installed one.
            narf_net::tcp_stack::rx_handler(B, &mut reply);
            let mut data = [0u8; 64];
            let mut ctrl = [0u8; 64];
            let mut iov = [0u8; 16];
            iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
            iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
            let mut msg = [0u8; 56];
            msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
            msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
            msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
            msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
            match call(
                Syscall::SocketRecvMsg.raw(),
                a2(bound, msg.as_mut_ptr() as u64, MSG_DONTWAIT),
            ) {
                Some(16) => {}
                _ => return Err("the bound ping socket did not receive its echo reply"),
            }
            let len = u64::from_ne_bytes(ctrl[0..8].try_into().unwrap());
            let level = i32::from_ne_bytes(ctrl[8..12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[12..16].try_into().unwrap());
            let ttl = i32::from_ne_bytes(ctrl[16..20].try_into().unwrap());
            if (len, level, kind, ttl) != (20, 0, 2, 57) {
                return Err("IP_RECVTTL did not report the echo reply's TTL");
            }
            sockopt_close(&[bound, sourced]);
            Ok(())
        })();
        narf_net::icmp_sock::set_ping_group_range(0, ping_groups);
        narf_net::iface::del_addr(A, A_IP, 22);
        narf_net::iface::del_addr(B, B_IP, 22);
        result
    })
}
kernel_test_in!(
    "syscall_abi/ping-bind",
    smoke_abi_socket_ping_honours_device_source_and_recvttl
);

/// `tcp_v4_connect`: `ip_route_connect(fl4, daddr, inet->inet_saddr,
/// sk->sk_bound_dev_if, ...)` routes through the bound device and keeps a
/// bound source address, and `inet_hash_connect` keeps a bound port
/// (`inet_num` set). On the desktop a socket bound to 192.168.1.211:54105
/// connected as 192.168.3.165:34215, and SO_BINDTODEVICE wlan0 left eth0
/// (NetworkManager's per-device connectivity checks all went out eth0).
fn smoke_abi_socket_tcp_connect_keeps_bound_address_port_and_device() -> TestResult {
    use alloc::vec::Vec;
    const EINPROGRESS: i64 = -115;
    const A: &str = "abi-tcpb-a";
    const B: &str = "abi-tcpb-b";
    const A_IP: [u8; 4] = [10, 47, 3, 165];
    const B_IP: [u8; 4] = [10, 47, 1, 211];
    const PEER: [u8; 4] = [10, 47, 1, 80];
    const PEER_MAC: [u8; 6] = [0x52, 0x54, 0, 0, 0x2f, 0x50];
    static A_TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    static B_TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture_a(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        A_TX.lock().push(frame.to_vec());
        Ok(())
    }
    fn capture_b(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        B_TX.lock().push(frame.to_vec());
        Ok(())
    }
    /// `(source address, source port)` of each SYN in `frames`.
    fn syns(frames: &[Vec<u8>]) -> Vec<([u8; 4], u16)> {
        frames
            .iter()
            .filter(|f| f.len() >= 54 && f[12..14] == [0x08, 0x00] && f[23] == 6)
            .filter(|f| f[47] & 0x12 == 0x02)
            .map(|f| {
                (
                    [f[26], f[27], f[28], f[29]],
                    u16::from_be_bytes([f[34], f[35]]),
                )
            })
            .collect()
    }
    fn local(fd: u64) -> Result<([u8; 4], u16), &'static str> {
        let mut out = [0u8; 16];
        let mut outlen = (out.len() as u32).to_ne_bytes();
        if call(
            Syscall::SocketGetSockName.raw(),
            a2(fd, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("getsockname failed");
        }
        Ok((
            [out[4], out[5], out[6], out[7]],
            u16::from_be_bytes([out[2], out[3]]),
        ))
    }
    fn connect_peer(fd: u64) -> Result<(), &'static str> {
        let sa = sockaddr_in(u32::from_be_bytes(PEER), 80);
        match call(
            Syscall::SocketConnect.raw(),
            a2(fd, sa.as_ptr() as u64, sa.len() as u64),
        ) {
            Some(EINPROGRESS) => Ok(()),
            _ => Err("non-blocking connect did not return EINPROGRESS"),
        }
    }
    with_setup(|| {
        for (name, mac, ip, capture) in [
            (A, 0xa1, A_IP, capture_a as narf_net::iface::SendFn),
            (B, 0xb1, B_IP, capture_b as narf_net::iface::SendFn),
        ] {
            narf_net::iface::register(name, [0x02, 0, 0, 0, 0x2f, mac], capture);
            narf_net::iface::set_link_state(name, true);
            narf_net::iface::set_iface_ipv4_fields(name, ip, [0; 4]);
            narf_net::iface::add_addr(name, ip, 22);
            narf_net::arp_cache::insert(name, PEER, PEER_MAC);
        }
        A_TX.lock().clear();
        B_TX.lock().clear();
        let result = (|| -> Result<(), &'static str> {
            // Bound address and port.
            let fd = sockopt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK)?;
            sockopt_bind(fd, &sockaddr_in(u32::from_be_bytes(B_IP), 0))?;
            let (_, port) = local(fd)?;
            connect_peer(fd)?;
            let mut sent = syns(&core::mem::take(&mut *A_TX.lock()));
            sent.extend(syns(&core::mem::take(&mut *B_TX.lock())));
            if sent != [(B_IP, port)] {
                return Err("connect dropped the bound source address or port");
            }
            if local(fd)? != (B_IP, port) {
                return Err("getsockname after connect is not the bound address and port");
            }
            // Bound device.
            let dev = sockopt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK)?;
            if sockopt_set(dev, SOL_SOCKET, SO_BINDTODEVICE, b"abi-tcpb-b\0")? != 0 {
                return Err("SO_BINDTODEVICE(abi-tcpb-b) failed");
            }
            connect_peer(dev)?;
            let on_a = syns(&core::mem::take(&mut *A_TX.lock()));
            let on_b = syns(&core::mem::take(&mut *B_TX.lock()));
            if !on_a.is_empty() || on_b.len() != 1 || on_b[0].0 != B_IP {
                return Err("a SYN bound to B did not leave B from B's address");
            }
            sockopt_close(&[fd, dev]);
            Ok(())
        })();
        narf_net::iface::del_addr(A, A_IP, 22);
        narf_net::iface::del_addr(B, B_IP, 22);
        result
    })
}
kernel_test_in!(
    "syscall_abi/tcp-bind-connect",
    smoke_abi_socket_tcp_connect_keeps_bound_address_port_and_device
);

/// Two IPv4 wildcard TCP listeners can own a port on disjoint devices.
fn smoke_abi_tcp_listen_on_two_devices() -> TestResult {
    with_setup(|| {
        let name = narf_net::iface::register("abi-ln%d", [2, 0, 0, 0, 49, 1], |_, _| Ok(()));
        let lo = sockopt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK)?;
        let nic = sockopt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK)?;
        let client = sockopt_socket(AF_INET, SOCK_STREAM)?;
        let duplicate = sockopt_socket(AF_INET, SOCK_STREAM)?;
        let endpoint = sockaddr_in(0, 34127);
        let result = (|| {
            // Narrow the first reservation after bind. Its sibling may now take the port.
            sockopt_bind(lo, &endpoint)?;
            if sockopt_set(lo, SOL_SOCKET, SO_BINDTODEVICE, b"lo")? != 0
                || sockopt_set(nic, SOL_SOCKET, SO_BINDTODEVICE, name.as_bytes())? != 0
            {
                return Err("failed to bind the listeners to their devices");
            }
            sockopt_bind(nic, &endpoint)?;
            for fd in [lo, nic] {
                if call(Syscall::SocketListen.raw(), a1(fd, 4)) != Some(0) {
                    return Err("listen failed for a device-scoped reservation");
                }
            }
            if call(
                Syscall::SocketBind.raw(),
                a2(duplicate, endpoint.as_ptr() as u64, 16),
            ) != Some(-98)
            {
                return Err("an unbound device overlapped two wildcard listeners");
            }
            let local = sockaddr_in(0x7f00_0001, 34127);
            if call(
                Syscall::SocketConnect.raw(),
                a2(client, local.as_ptr() as u64, 16),
            ) != Some(0)
            {
                return Err("local connect missed the loopback listener");
            }
            if call(Syscall::SocketAccept.raw(), a0(nic)) != Some(EAGAIN) {
                return Err("NIC listener received a loopback connection");
            }
            let accepted = call(Syscall::SocketAccept.raw(), a0(lo))
                .filter(|fd| *fd >= 0)
                .ok_or("loopback listener lost its connection")?;
            sockopt_close(&[accepted as u64]);
            Ok(())
        })();
        sockopt_close(&[duplicate, client, nic, lo]);
        narf_net::iface::unregister(&name);
        result
    })
}
kernel_test_in!(
    "syscall_abi/tcp-bind-listen",
    smoke_abi_tcp_listen_on_two_devices
);

/// `SO_BINDTODEVICE` on an IPv6 listener, set before or after `listen`: a
/// connection to `::1` arrives on loopback, one to another address of this
/// host on that address's device. A listener bound to a device gets only
/// what arrives there, an unbound one gets both.
fn smoke_abi_tcp6_listener_device() -> TestResult {
    with_setup(|| {
        const NIC_ADDR: [u8; 16] = [0xfd, 0, 0, 0x31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6];
        let name = narf_net::iface::register("abi-l6%d", [2, 0, 0, 0, 49, 6], |_, _| Ok(()));
        let listener = sockopt_socket(so::AF_INET6, SOCK_STREAM | SOCK_NONBLOCK)?;
        narf_net::ipv6::addrs::add_in(
            0,
            narf_net::ipv6::addrs::Ipv6IfAddr {
                iface: name.clone(),
                addr: NIC_ADDR,
                prefix_len: 64,
                state: narf_net::ipv6::addrs::AddrState::Preferred,
                scope: narf_net::ipv6::addrs::scope_of(&NIC_ADDR),
                preferred_deadline_ns: u64::MAX,
                valid_deadline_ns: u64::MAX,
                temporary: false,
            },
        );
        let endpoint = sockaddr_in6([0; 16], 34128, 0);
        // Whether a new connection to `addr` reaches the listener.
        let reached = |addr: [u8; 16]| -> Result<bool, &'static str> {
            let local = sockaddr_in6(addr, 34128, 0);
            let client = sockopt_socket(so::AF_INET6, SOCK_STREAM | SOCK_NONBLOCK)?;
            let _ = call(
                Syscall::SocketConnect.raw(),
                a2(client, local.as_ptr() as u64, local.len() as u64),
            );
            let accepted = call(Syscall::SocketAccept.raw(), a0(listener));
            sockopt_close(&[client]);
            match accepted {
                Some(EAGAIN) => Ok(false),
                Some(fd) if fd >= 0 => {
                    sockopt_close(&[fd as u64]);
                    Ok(true)
                }
                _ => Err("accept failed"),
            }
        };
        let result = (|| {
            sockopt_bind(listener, &endpoint)?;
            if sockopt_set(listener, SOL_SOCKET, SO_BINDTODEVICE, name.as_bytes())? != 0 {
                return Err("failed to bind the listener to the NIC");
            }
            if call(Syscall::SocketListen.raw(), a1(listener, 4)) != Some(0) {
                return Err("listen failed");
            }
            if reached(IN6ADDR_LOOPBACK)? {
                return Err("a listener on the NIC got a loopback connection");
            }
            if !reached(NIC_ADDR)? {
                return Err("a listener on the NIC missed a connection to the NIC's address");
            }
            if sockopt_set(listener, SOL_SOCKET, SO_BINDTODEVICE, b"lo")? != 0 {
                return Err("failed to bind the listener to lo");
            }
            if !reached(IN6ADDR_LOOPBACK)? {
                return Err("a listener on lo missed a loopback connection");
            }
            if reached(NIC_ADDR)? {
                return Err("a listener on lo got a connection to the NIC's address");
            }
            if sockopt_set(listener, SOL_SOCKET, SO_BINDTODEVICE, b"")? != 0 {
                return Err("failed to unbind the listener");
            }
            if !reached(IN6ADDR_LOOPBACK)? || !reached(NIC_ADDR)? {
                return Err("an unbound listener missed a local connection");
            }
            Ok(())
        })();
        sockopt_close(&[listener]);
        narf_net::ipv6::addrs::remove_in(0, &name, &NIC_ADDR);
        narf_net::iface::unregister(&name);
        result
    })
}
kernel_test_in!(
    "syscall_abi/tcp-bind-listen",
    smoke_abi_tcp6_listener_device
);

/// systemd-resolved's `link_address_update_rtnl` reads IFA_FLAGS from every
/// RTM_NEWADDR and fails the whole manager with ENODATA when it is absent
/// ("Could not create manager: No data available"). Linux always emits it
/// (`inet_fill_ifaddr` / `inet6_fill_ifaddr`), with IFA_CACHEINFO.
fn smoke_abi_socket_rtnl_newaddr_has_ifa_flags() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_ROUTE)?;
        let req = rtnl_dump_request(RTM_GETADDR, 91);
        if netlink_send(fd, &req) != Some(req.len() as i64) {
            return Err("send(RTM_GETADDR) failed");
        }
        let mut seen = 0;
        let mut done = false;
        for _ in 0..64 {
            let mut buf = [0u8; 4096];
            let n = netlink_recv(fd, &mut buf).ok_or("recv status")?;
            if n <= 0 {
                break;
            }
            let n = n as usize;
            let mut off = 0usize;
            while off + NLMSG_HDRLEN <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4]));
                let len = len as usize;
                if len < NLMSG_HDRLEN || off + len > n {
                    return Err("malformed netlink frame");
                }
                let kind = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                if kind == NLMSG_DONE {
                    done = true;
                } else if kind == RTM_NEWADDR {
                    check_newaddr_flags(&buf[off..off + len])?;
                    seen += 1;
                }
                off += (len + 3) & !3;
            }
            if done {
                break;
            }
        }
        if !done || seen < 2 {
            return Err("RTM_GETADDR dump did not return v4+v6 loopback addresses");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_rtnl_newaddr_has_ifa_flags
);

/// One RTM_NEWADDR: an IFA_FLAGS u32 whose low byte is `ifa_flags`, a
/// 16-byte IFA_CACHEINFO, and IFA_F_PERMANENT on a host-scope address.
fn check_newaddr_flags(msg: &[u8]) -> Result<(), &'static str> {
    const IFA_CACHEINFO: u16 = 6;
    const IFA_FLAGS: u16 = 8;
    const IFA_F_PERMANENT: u32 = 0x80;
    const RT_SCOPE_HOST: u8 = 254;
    let (mut flags, mut cache) = (None, false);
    let mut a = NLMSG_HDRLEN + 8;
    while a + 4 <= msg.len() {
        let alen = u16::from_ne_bytes([msg[a], msg[a + 1]]) as usize;
        let akind = u16::from_ne_bytes([msg[a + 2], msg[a + 3]]);
        if alen < 4 || a + alen > msg.len() {
            return Err("malformed rtattr in RTM_NEWADDR");
        }
        if akind == IFA_FLAGS && alen == 8 {
            flags = Some(u32::from_ne_bytes(
                msg[a + 4..a + 8].try_into().unwrap_or([0; 4]),
            ));
        }
        if akind == IFA_CACHEINFO && alen == 20 {
            cache = true;
        }
        a += (alen + 3) & !3;
    }
    let Some(flags) = flags else {
        return Err("RTM_NEWADDR without an IFA_FLAGS u32");
    };
    if !cache {
        return Err("RTM_NEWADDR without a 16-byte IFA_CACHEINFO");
    }
    if u32::from(msg[NLMSG_HDRLEN + 2]) != flags & 0xff {
        return Err("ifa_flags disagrees with IFA_FLAGS");
    }
    if msg[NLMSG_HDRLEN + 3] == RT_SCOPE_HOST && flags & IFA_F_PERMANENT == 0 {
        return Err("a host-scope address is not IFA_F_PERMANENT");
    }
    Ok(())
}

/// IPv4 receive control messages, `ip_cmsg_recv_offset`
/// (net/ipv4/ip_sockglue.c): with IP_PKTINFO, IP_RECVTTL, IP_RECVTOS and
/// IP_RECVORIGDSTADDR set, recvmsg on a UDP socket returns, in this order,
/// `IP_PKTINFO` (struct in_pktinfo: arrival ifindex, `fib_compute_spec_dst`,
/// header daddr), `IP_TTL` (int), `IP_TOS` (one byte) and `IP_ORIGDSTADDR`
/// (sockaddr_in of daddr:dport) — for unicast loopback and for the
/// IP_MULTICAST_LOOP copy of a multicast send alike. With none of them set
/// there is no control data. avahi-daemon asserts it got IP_PKTINFO on every
/// packet (`avahi_recv_dns_packet_ipv4`); NARF returned no IPv4 control data
/// at all, so avahi aborted on its first mDNS packet.
fn smoke_abi_inet_dgram_recvmsg_ip_cmsgs() -> TestResult {
    const IP_TOS: u64 = 1;
    const IP_RECVTOS: u64 = 13;
    const IP_RECVORIGDSTADDR: u64 = 20;
    const IP_ORIGDSTADDR: i32 = 20;
    const SOL_IP: i32 = 0;
    /// `(cmsg_level, cmsg_type, data)` of each received control message.
    type Cmsgs = alloc::vec::Vec<(i32, i32, alloc::vec::Vec<u8>)>;
    fn sin(ip: [u8; 4], port: u16) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[4..8].copy_from_slice(&ip);
        buf
    }
    fn udp_bound(ip: [u8; 4], port: u16) -> Result<u64, &'static str> {
        let fd = match call(Syscall::SocketOpen.raw(), a2(AF_INET, SOCK_DGRAM, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_INET, SOCK_DGRAM) failed"),
        };
        let addr = sin(ip, port);
        if call(Syscall::SocketBind.raw(), a2(fd, addr.as_ptr() as u64, 16)) != Some(0) {
            return Err("bind() of a UDP socket failed");
        }
        Ok(fd)
    }
    fn send_to(fd: u64, payload: &[u8], to: &[u8; 16]) -> Result<(), &'static str> {
        let sent = call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: to.as_ptr() as u64,
                arg5: 16,
                ..SyscallArgs::default()
            },
        );
        if sent != Some(payload.len() as i64) {
            return Err("sendto of a UDP datagram failed");
        }
        Ok(())
    }
    /// recvmsg one datagram; returns `(level, type, data)` per cmsg.
    fn recv_cmsgs(fd: u64) -> Result<Cmsgs, &'static str> {
        let mut data = [0u8; 64];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 256];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        const MSG_DONTWAIT: u64 = 0x40;
        match call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd, msg.as_ptr() as u64, MSG_DONTWAIT),
        ) {
            Some(n) if n >= 0 => {}
            _ => return Err("recvmsg of the datagram failed"),
        }
        let controllen = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
        if u32::from_ne_bytes(msg[48..52].try_into().unwrap()) & 0x8 != 0 {
            return Err("recvmsg set MSG_CTRUNC with a 256-byte control buffer");
        }
        let mut out = alloc::vec::Vec::new();
        let mut at = 0usize;
        while at + 16 <= controllen {
            let len = u64::from_ne_bytes(ctrl[at..at + 8].try_into().unwrap()) as usize;
            let level = i32::from_ne_bytes(ctrl[at + 8..at + 12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[at + 12..at + 16].try_into().unwrap());
            if len < 16 || at + len > controllen {
                return Err("recvmsg returned a malformed cmsghdr");
            }
            out.push((level, kind, ctrl[at + 16..at + len].to_vec()));
            at += (len + 7) & !7;
        }
        Ok(out)
    }
    fn expect(
        got: &[(i32, i32, alloc::vec::Vec<u8>)],
        ifindex: i32,
        spec_dst: [u8; 4],
        daddr: [u8; 4],
        ttl: i32,
        tos: u8,
        dport: u16,
    ) -> Result<(), &'static str> {
        let mut pktinfo = alloc::vec::Vec::new();
        pktinfo.extend_from_slice(&ifindex.to_ne_bytes());
        pktinfo.extend_from_slice(&spec_dst);
        pktinfo.extend_from_slice(&daddr);
        let want: [(i32, i32, alloc::vec::Vec<u8>); 4] = [
            (SOL_IP, so::IP_PKTINFO as i32, pktinfo),
            (SOL_IP, so::IP_TTL as i32, ttl.to_ne_bytes().to_vec()),
            (SOL_IP, IP_TOS as i32, alloc::vec![tos]),
            (SOL_IP, IP_ORIGDSTADDR, sin(daddr, dport).to_vec()),
        ];
        if got.len() != want.len() {
            return Err(
                "recvmsg did not return exactly IP_PKTINFO, IP_TTL, IP_TOS, IP_ORIGDSTADDR",
            );
        }
        for (g, w) in got.iter().zip(want.iter()) {
            if g.0 != w.0 || g.1 != w.1 {
                return Err("IPv4 control messages are not in ip_cmsg_recv_offset's order");
            }
            if g.2 != w.2 {
                return Err("an IPv4 control message's payload differs from Linux's");
            }
        }
        Ok(())
    }
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        let lo = [127, 0, 0, 1];
        let rx = udp_bound([0, 0, 0, 0], 47331)?;
        let tx = udp_bound(lo, 47332)?;
        // Closing both drops the 224.0.0.251 membership on lo, as on
        // Linux; later tests expect that group unjoined.
        let result = (|| -> Result<(), &'static str> {
            // No receive option set: no control data at all.
            send_to(tx, b"plain", &sin(lo, 47331))?;
            if !recv_cmsgs(rx)?.is_empty() {
                return Err("recvmsg returned IPv4 control data nobody asked for");
            }

            for opt in [
                so::IP_PKTINFO,
                so::IP_RECVTTL,
                IP_RECVTOS,
                IP_RECVORIGDSTADDR,
            ] {
                if sockopt_set_int(rx, so::IPPROTO_IP, opt, 1)? != 0 {
                    return Err("enabling an IPv4 receive option failed");
                }
            }
            if sockopt_set_int(tx, so::IPPROTO_IP, so::IP_TTL, 37)? != 0
                || sockopt_set_int(tx, so::IPPROTO_IP, IP_TOS, 0x10)? != 0
            {
                return Err("setting the sender's IP_TTL / IP_TOS failed");
            }

            // Unicast over loopback: ifindex 1, spec_dst = daddr (RTCF_LOCAL).
            send_to(tx, b"unicast", &sin(lo, 47331))?;
            expect(&recv_cmsgs(rx)?, 1, lo, lo, 37, 0x10, 47331)?;

            // The IP_MULTICAST_LOOP copy of an mDNS send on lo: ifindex 1,
            // daddr the group, TTL the multicast TTL.
            let group = so::MDNS_V4.to_be_bytes();
            let mut mreqn = [0u8; 12];
            mreqn[0..4].copy_from_slice(&group);
            mreqn[8..12].copy_from_slice(&1i32.to_ne_bytes());
            if sockopt_set(rx, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &mreqn)? != 0 {
                return Err("IP_ADD_MEMBERSHIP for 224.0.0.251 on lo failed");
            }
            if sockopt_set(tx, so::IPPROTO_IP, so::IP_MULTICAST_IF, &mreqn)? != 0
                || sockopt_set_int(tx, so::IPPROTO_IP, so::IP_MULTICAST_TTL, 255)? != 0
            {
                return Err("setting the sender's IP_MULTICAST_IF / IP_MULTICAST_TTL failed");
            }
            send_to(tx, b"mdns", &sin(group, 47331))?;
            expect(&recv_cmsgs(rx)?, 1, lo, group, 255, 0x10, 47331)?;
            Ok(())
        })();
        let _ = call(Syscall::Close.raw(), a0(rx));
        let _ = call(Syscall::Close.raw(), a0(tx));
        result
    })
}
kernel_test_in!("syscall_abi/socket", smoke_abi_inet_dgram_recvmsg_ip_cmsgs);

/// `SO_TIMESTAMP` / `SO_TIMESTAMPNS` on a UDP socket: `udp_recvmsg` calls
/// `sock_recv_cmsgs` -> `__sock_recv_timestamp` (net/socket.c), which puts
/// one `SOL_SOCKET` record ahead of the IP-level ones — `SCM_TIMESTAMPNS`
/// (a 16-byte `struct __kernel_old_timespec` of the packet's arrival in
/// CLOCK_REALTIME) under `SOCK_RCVTSTAMPNS`, `SCM_TIMESTAMP` (a
/// `__kernel_old_timeval`) otherwise. A socket that did not ask gets none.
///
/// systemd-timesyncd sets SO_TIMESTAMPNS on its NTP socket and drops every
/// reply that arrives without the record ("Packet timestamp missing."), so
/// on NARF — which stored the option and never emitted it — the clock was
/// never synchronised.
fn smoke_abi_inet_dgram_recvmsg_so_timestampns() -> TestResult {
    const SOL_SOCKET_I: i32 = 1;
    const SO_TIMESTAMP_OLD: u64 = 29;
    const SO_TIMESTAMPNS_OLD: u64 = 35;
    const SCM_TIMESTAMP_OLD: i32 = 29;
    const SCM_TIMESTAMPNS_OLD: i32 = 35;
    const SOL_IP: i32 = 0;
    const MSG_DONTWAIT: u64 = 0x40;
    type Cmsgs = alloc::vec::Vec<(i32, i32, alloc::vec::Vec<u8>)>;
    fn sin(ip: [u8; 4], port: u16) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[4..8].copy_from_slice(&ip);
        buf
    }
    fn udp_bound(port: u16) -> Result<u64, &'static str> {
        let fd = match call(Syscall::SocketOpen.raw(), a2(AF_INET, SOCK_DGRAM, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_INET, SOCK_DGRAM) failed"),
        };
        let addr = sin([127, 0, 0, 1], port);
        if call(Syscall::SocketBind.raw(), a2(fd, addr.as_ptr() as u64, 16)) != Some(0) {
            return Err("bind() of a UDP socket failed");
        }
        Ok(fd)
    }
    fn send_to(fd: u64, payload: &[u8], port: u16) -> Result<(), &'static str> {
        let to = sin([127, 0, 0, 1], port);
        let sent = call(
            Syscall::SocketSend.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                arg4: to.as_ptr() as u64,
                arg5: 16,
                ..SyscallArgs::default()
            },
        );
        if sent != Some(payload.len() as i64) {
            return Err("sendto of a UDP datagram failed");
        }
        Ok(())
    }
    fn recv_cmsgs(fd: u64) -> Result<Cmsgs, &'static str> {
        let mut data = [0u8; 64];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
        let mut ctrl = [0u8; 256];
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(ctrl.len() as u64).to_ne_bytes());
        match call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd, msg.as_ptr() as u64, MSG_DONTWAIT),
        ) {
            Some(n) if n >= 0 => {}
            _ => return Err("recvmsg of the datagram failed"),
        }
        let controllen = u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize;
        let mut out = alloc::vec::Vec::new();
        let mut at = 0usize;
        while at + 16 <= controllen {
            let len = u64::from_ne_bytes(ctrl[at..at + 8].try_into().unwrap()) as usize;
            let level = i32::from_ne_bytes(ctrl[at + 8..at + 12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[at + 12..at + 16].try_into().unwrap());
            if len < 16 || at + len > controllen {
                return Err("recvmsg returned a malformed cmsghdr");
            }
            out.push((level, kind, ctrl[at + 16..at + len].to_vec()));
            at += (len + 7) & !7;
        }
        Ok(out)
    }
    /// The record must be `(secs, fraction)` of a CLOCK_REALTIME instant
    /// between `before` and `after`, with `fraction` below `limit`.
    fn check_stamp(
        data: &[u8],
        before: narf_time::WallInstant,
        after: narf_time::WallInstant,
        limit: i64,
    ) -> Result<(), &'static str> {
        if data.len() != 16 {
            return Err("timestamp control message is not 16 bytes");
        }
        let secs = i64::from_ne_bytes(data[0..8].try_into().unwrap());
        let fraction = i64::from_ne_bytes(data[8..16].try_into().unwrap());
        if !(0..limit).contains(&fraction) {
            return Err("timestamp fraction is out of range for its unit");
        }
        if secs < before.secs || secs > after.secs {
            return Err("timestamp is not the datagram's CLOCK_REALTIME arrival");
        }
        Ok(())
    }
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        let rx = udp_bound(47341)?;
        let tx = udp_bound(47342)?;
        let result = (|| -> Result<(), &'static str> {
            // Not requested: no SOL_SOCKET record.
            send_to(tx, b"plain", 47341)?;
            if !recv_cmsgs(rx)?.is_empty() {
                return Err("recvmsg returned a timestamp nobody asked for");
            }

            // SO_TIMESTAMPNS: SCM_TIMESTAMPNS, nanosecond fraction.
            if sockopt_set_int(rx, SOL_SOCKET, SO_TIMESTAMPNS_OLD, 1)? != 0 {
                return Err("setsockopt(SO_TIMESTAMPNS) failed");
            }
            let before = narf_time::now_wall();
            send_to(tx, b"ntp", 47341)?;
            let after = narf_time::now_wall();
            let got = recv_cmsgs(rx)?;
            if got.len() != 1 || got[0].0 != SOL_SOCKET_I || got[0].1 != SCM_TIMESTAMPNS_OLD {
                return Err("SO_TIMESTAMPNS did not yield exactly one SCM_TIMESTAMPNS record");
            }
            check_stamp(&got[0].2, before, after, 1_000_000_000)?;

            // The timestamp precedes the IP-level records (`udp_recvmsg`
            // runs `sock_recv_cmsgs` before `ip_cmsg_recv_offset`).
            if sockopt_set_int(rx, so::IPPROTO_IP, so::IP_PKTINFO, 1)? != 0 {
                return Err("setsockopt(IP_PKTINFO) failed");
            }
            send_to(tx, b"both", 47341)?;
            let got = recv_cmsgs(rx)?;
            if got.len() != 2
                || (got[0].0, got[0].1) != (SOL_SOCKET_I, SCM_TIMESTAMPNS_OLD)
                || (got[1].0, got[1].1) != (SOL_IP, so::IP_PKTINFO as i32)
            {
                return Err("SCM_TIMESTAMPNS must come first, then IP_PKTINFO");
            }
            if sockopt_set_int(rx, so::IPPROTO_IP, so::IP_PKTINFO, 0)? != 0 {
                return Err("clearing IP_PKTINFO failed");
            }

            // SO_TIMESTAMP replaces the nanosecond form: SCM_TIMESTAMP with
            // a microsecond fraction (`sock_set_timestamp` clears
            // SOCK_RCVTSTAMPNS).
            if sockopt_set_int(rx, SOL_SOCKET, SO_TIMESTAMP_OLD, 1)? != 0 {
                return Err("setsockopt(SO_TIMESTAMP) failed");
            }
            let before = narf_time::now_wall();
            send_to(tx, b"usec", 47341)?;
            let after = narf_time::now_wall();
            let got = recv_cmsgs(rx)?;
            if got.len() != 1 || got[0].0 != SOL_SOCKET_I || got[0].1 != SCM_TIMESTAMP_OLD {
                return Err("SO_TIMESTAMP did not yield exactly one SCM_TIMESTAMP record");
            }
            check_stamp(&got[0].2, before, after, 1_000_000)?;

            // Switched off again: no record.
            if sockopt_set_int(rx, SOL_SOCKET, SO_TIMESTAMP_OLD, 0)? != 0 {
                return Err("clearing SO_TIMESTAMP failed");
            }
            send_to(tx, b"off", 47341)?;
            if !recv_cmsgs(rx)?.is_empty() {
                return Err("recvmsg still returned a timestamp after SO_TIMESTAMP=0");
            }
            Ok(())
        })();
        let _ = call(Syscall::Close.raw(), a0(rx));
        let _ = call(Syscall::Close.raw(), a0(tx));
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_inet_dgram_recvmsg_so_timestampns
);

/// IPv6 receive control messages follow `ip6_datagram_recv_{common,specific}_ctl`:
/// `IPV6_RECVTCLASS` emits the received header's traffic class as an `int`
/// `IPV6_TCLASS` cmsg, after any requested PKTINFO and HOPLIMIT records. Linux's
/// `put_cmsg` also copies the prefix of a record when at least a cmsghdr fits,
/// reports those consumed bytes in `msg_controllen`, and sets `MSG_CTRUNC`.
fn smoke_abi_inet6_dgram_recvmsg_tclass_cmsg() -> TestResult {
    const PORT: u16 = 47_334;
    const SOL_IPV6: i32 = 41;
    const IPV6_PKTINFO: i32 = 50;
    const IPV6_HOPLIMIT: i32 = 52;
    const IPV6_TCLASS: i32 = 67;
    const MSG_DONTWAIT: u64 = 0x40;
    const MSG_CTRUNC: u32 = 0x8;
    const SRC: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const DST: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn deliver(payload: &[u8]) -> Result<(), &'static str> {
        if crate::socket::deliver_wire_datagram(
            0,
            &SRC,
            47_335,
            &DST,
            PORT,
            payload,
            1,
            narf_net::udp_sock::RxIpMeta {
                ttl: 37,
                tos: 0x2e,
                options: Default::default(),
                sum: Default::default(),
            },
        ) {
            Ok(())
        } else {
            Err("IPv6 wire datagram did not reach the bound socket")
        }
    }

    /// Receive into `ctrl[..room]`; returns `(bytes consumed, msg_flags)`.
    fn recvmsg(
        fd: u64,
        data: &mut [u8],
        ctrl: &mut [u8],
        room: usize,
    ) -> Result<(usize, u32), &'static str> {
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(ctrl.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(room as u64).to_ne_bytes());
        match call(
            Syscall::SocketRecvMsg.raw(),
            a2(fd, msg.as_mut_ptr() as u64, MSG_DONTWAIT),
        ) {
            Some(n) if n >= 0 => Ok((
                u64::from_ne_bytes(msg[40..48].try_into().unwrap()) as usize,
                u32::from_ne_bytes(msg[48..52].try_into().unwrap()),
            )),
            _ => Err("recvmsg of the IPv6 datagram failed"),
        }
    }

    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        let rx = sockopt_socket(so::AF_INET6, SOCK_DGRAM)?;
        sockopt_bind(rx, &sockaddr_in6([0; 16], PORT, 0))?;
        let result = (|| -> Result<(), &'static str> {
            if sockopt_set_int(rx, so::IPPROTO_IPV6, so::IPV6_RECVTCLASS, 1)? != 0 {
                return Err("IPV6_RECVTCLASS failed");
            }
            deliver(b"full")?;
            let mut data = [0u8; 16];
            let mut ctrl = [0u8; 128];
            let room = ctrl.len();
            let (used, flags) = recvmsg(rx, &mut data, &mut ctrl, room)?;
            if flags & MSG_CTRUNC != 0 || used != 24 {
                return Err("the full IPV6_TCLASS cmsg had the wrong length or MSG_CTRUNC");
            }
            let cmsg_len = u64::from_ne_bytes(ctrl[0..8].try_into().unwrap()) as usize;
            let level = i32::from_ne_bytes(ctrl[8..12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[12..16].try_into().unwrap());
            let tclass = i32::from_ne_bytes(ctrl[16..20].try_into().unwrap());
            if cmsg_len != 20 || level != SOL_IPV6 || kind != IPV6_TCLASS || tclass != 0x2e {
                return Err("IPV6_RECVTCLASS did not return the received traffic class");
            }

            if sockopt_set_int(rx, so::IPPROTO_IPV6, so::IPV6_RECVPKTINFO, 1)? != 0
                || sockopt_set_int(rx, so::IPPROTO_IPV6, so::IPV6_RECVHOPLIMIT, 1)? != 0
            {
                return Err("enabling IPv6 PKTINFO/HOPLIMIT receive options failed");
            }
            deliver(b"partial")?;
            ctrl.fill(0xa5);
            let (used, flags) = recvmsg(rx, &mut data, &mut ctrl, 58)?;
            if used != 58 || flags & MSG_CTRUNC == 0 {
                return Err("a partial IPv6 cmsg did not consume the room and set MSG_CTRUNC");
            }
            let first_len = u64::from_ne_bytes(ctrl[0..8].try_into().unwrap()) as usize;
            let first_level = i32::from_ne_bytes(ctrl[8..12].try_into().unwrap());
            let first_kind = i32::from_ne_bytes(ctrl[12..16].try_into().unwrap());
            let second_len = u64::from_ne_bytes(ctrl[40..48].try_into().unwrap()) as usize;
            let second_level = i32::from_ne_bytes(ctrl[48..52].try_into().unwrap());
            let second_kind = i32::from_ne_bytes(ctrl[52..56].try_into().unwrap());
            if (first_len, first_level, first_kind) != (36, SOL_IPV6, IPV6_PKTINFO)
                || (second_len, second_level, second_kind) != (18, SOL_IPV6, IPV6_HOPLIMIT)
                || ctrl[56..58] != 37i32.to_ne_bytes()[..2]
            {
                return Err("IPv6 cmsgs did not follow Linux order/partial-copy semantics");
            }
            Ok(())
        })();
        sockopt_close(&[rx]);
        result
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_inet6_dgram_recvmsg_tclass_cmsg
);

// ── Generic netlink: unicast to a port, NETLINK_URELEASE, nl80211 ───

/// `getsockname` of a netlink socket: its `nl_pid`.
fn netlink_portid(fd: u64) -> Result<u32, &'static str> {
    let mut out = [0u8; 12];
    let mut len = (out.len() as u32).to_ne_bytes();
    if call(
        Syscall::SocketGetSockName.raw(),
        a2(fd, out.as_mut_ptr() as u64, len.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return Err("getsockname(AF_NETLINK) failed");
    }
    Ok(u32::from_ne_bytes(out[4..8].try_into().unwrap()))
}

/// One generic-netlink request (`CTRL_CMD_GETFAMILY` for "nl80211"):
/// assigns the socket's port id (`netlink_autobind`) and installs the
/// kernel's generic sinks.
fn genl_ping(fd: u64) -> Result<(), &'static str> {
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&32u32.to_ne_bytes());
    req[4..6].copy_from_slice(&16u16.to_ne_bytes());
    req[6..8].copy_from_slice(&1u16.to_ne_bytes());
    req[16] = 3;
    req[17] = 2;
    req[20..22].copy_from_slice(&12u16.to_ne_bytes());
    req[22..24].copy_from_slice(&2u16.to_ne_bytes());
    req[24..32].copy_from_slice(b"nl80211\0");
    if netlink_send(fd, &req) != Some(32) {
        return Err("GETFAMILY send");
    }
    let mut buf = [0u8; 2048];
    while netlink_recv(fd, &mut buf).is_some_and(|n| n > 0) {}
    Ok(())
}

/// `genlmsg_unicast` (nl80211's CONTROL_PORT_FRAME to the connection
/// owner) reaches exactly the socket bound to the port: `nlmsg_pid` 0
/// (kernel origin), `nl_groups` 0 in the source address; another socket
/// gets nothing, and a port no socket holds is -ECONNREFUSED.
fn smoke_abi_netlink_generic_unicast_to_port() -> TestResult {
    use narf_net::netlink_generic::{unicast_event, GenlReply};
    with_setup(|| {
        let a = open_netlink(NETLINK_GENERIC)?;
        let b = open_netlink(NETLINK_GENERIC)?;
        genl_ping(a)?;
        genl_ping(b)?;
        let port_a = netlink_portid(a)?;
        let port_b = netlink_portid(b)?;
        if port_a == 0 || port_b == 0 || port_a == port_b {
            return Err("autobound port ids");
        }
        if unicast_event(
            0x13,
            0,
            port_a,
            GenlReply {
                command: 129,
                attrs: alloc::vec![8, 0, 51, 0, 1, 3, 0, 0],
            },
        )
        .is_err()
        {
            return Err("unicast to a bound port failed");
        }
        let mut buf = [0u8; 256];
        let mut from = [0u8; 12];
        let mut from_len = (from.len() as u32).to_ne_bytes();
        let mut args = a3(a, buf.as_mut_ptr() as u64, buf.len() as u64, MSG_DONTWAIT);
        args.arg4 = from.as_mut_ptr() as u64;
        args.arg5 = from_len.as_mut_ptr() as u64;
        let n = call(Syscall::SocketRecv.raw(), args).ok_or("recv status")?;
        if n != 28
            || nlmsg_type_of(&buf) != 0x13
            || buf[12..16] != [0; 4]
            || buf[16] != 129
            || buf[20..28] != [8, 0, 51, 0, 1, 3, 0, 0]
        {
            return Err("unicast message layout");
        }
        if u32::from_ne_bytes(from[4..8].try_into().unwrap()) != 0
            || u32::from_ne_bytes(from[8..12].try_into().unwrap()) != 0
        {
            return Err("unicast source is not the kernel, no group");
        }
        if netlink_recv(b, &mut buf) != Some(-11) {
            return Err("the other socket received the unicast");
        }
        let gone = port_a.wrapping_add(port_b).wrapping_add(0x10_0000);
        if unicast_event(
            0x13,
            0,
            gone,
            GenlReply {
                command: 129,
                attrs: alloc::vec::Vec::new(),
            },
        ) != Err(111)
        {
            return Err("unicast to a missing port not ECONNREFUSED");
        }
        let _ = call(Syscall::Close.raw(), a0(a));
        let _ = call(Syscall::Close.raw(), a0(b));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_generic_unicast_to_port
);

static RELEASED_PORTS: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<u32>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

fn record_release(_ns: u64, portid: u32) {
    RELEASED_PORTS.lock().push(portid);
}

/// close(2) of a bound NETLINK_GENERIC socket runs the NETLINK_URELEASE
/// notifiers with its port (what nl80211 disconnects the connection owner
/// on); a socket that never got a port id notifies nothing.
fn smoke_abi_netlink_generic_close_notifies_release() -> TestResult {
    with_setup(|| {
        narf_net::netlink_generic::register_release_notifier(record_release);
        RELEASED_PORTS.lock().clear();
        let unbound = open_netlink(NETLINK_GENERIC)?;
        let _ = call(Syscall::Close.raw(), a0(unbound));
        if !RELEASED_PORTS.lock().is_empty() {
            return Err("an unbound socket's close notified");
        }
        let fd = open_netlink(NETLINK_GENERIC)?;
        genl_ping(fd)?;
        let port = netlink_portid(fd)?;
        if call(Syscall::Close.raw(), a0(fd)) != Some(0) {
            return Err("close");
        }
        if *RELEASED_PORTS.lock() != [port] {
            return Err("close did not notify NETLINK_URELEASE with the port");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_netlink_generic_close_notifies_release
);

/// nl80211 through the socket: GET_REG (no permission needed) returns the
/// global regulatory domain; NEW_KEY from an unprivileged task is the
/// generic layer's -EPERM; an unknown interface is -ENODEV once allowed.
fn smoke_abi_nl80211_get_reg_and_key_errnos() -> TestResult {
    with_setup(|| {
        let fd = open_netlink(NETLINK_GENERIC)?;
        let req = |cmd: u8, attrs: &[u8], seq: u32| {
            let mut m = alloc::vec::Vec::new();
            m.extend_from_slice(&((20 + attrs.len()) as u32).to_ne_bytes());
            m.extend_from_slice(&0x13u16.to_ne_bytes());
            m.extend_from_slice(&5u16.to_ne_bytes());
            m.extend_from_slice(&seq.to_ne_bytes());
            m.extend_from_slice(&0u32.to_ne_bytes());
            m.extend_from_slice(&[cmd, 1, 0, 0]);
            m.extend_from_slice(attrs);
            m
        };
        let m = req(31, &[], 7);
        if netlink_send(fd, &m) != Some(m.len() as i64) {
            return Err("GET_REG send");
        }
        let mut buf = [0u8; 1024];
        let n = netlink_recv(fd, &mut buf).ok_or("GET_REG recv")?;
        if n < 24 || nlmsg_type_of(&buf) != 0x13 || buf[16] != 31 {
            return Err("GET_REG reply");
        }
        if !window_contains(&buf[..n as usize], &[7, 0, 33, 0, b'0', b'0', 0]) {
            return Err("GET_REG lacks REG_ALPHA2 \"00\"");
        }
        while netlink_recv(fd, &mut buf).is_some_and(|n| n > 0) {}
        // NEW_KEY with IFINDEX 0x7fff: the permission check comes first.
        let mut attrs = alloc::vec::Vec::new();
        attrs.extend_from_slice(&8u16.to_ne_bytes());
        attrs.extend_from_slice(&3u16.to_ne_bytes());
        attrs.extend_from_slice(&0x7fffu32.to_ne_bytes());
        let m = req(11, &attrs, 8);
        const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
        const FULL: u64 = crate::handlers::CAP_FULL_SET;
        crate::handlers::__test_set_caps(FAKE_TASK, FULL & !CAP_NET_ADMIN_BIT, FULL);
        let sent = netlink_send(fd, &m);
        let n = netlink_recv(fd, &mut buf).ok_or("NEW_KEY recv")?;
        crate::handlers::__test_caps_reset();
        if sent != Some(m.len() as i64)
            || n < 20
            || nlmsg_type_of(&buf) != 2
            || i32::from_ne_bytes(buf[16..20].try_into().unwrap()) != -1
        {
            return Err("unprivileged NEW_KEY not EPERM");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_nl80211_get_reg_and_key_errnos
);

/// A blocking read(2) on a connected AF_UNIX stream takes the socket's own
/// path: it returns what is queued, no more than the buffer holds, leaves the
/// rest for the next call, and reports end of file once the peer has closed.
fn smoke_abi_socket_unix_stream_blocking_read_takes_queued_bytes() -> TestResult {
    with_setup(|| {
        let (tx, rx) = make_pair(SOCK_STREAM)?;
        let msg = b"hello world";
        if call(
            Syscall::Write.raw(),
            a2(tx, msg.as_ptr() as u64, msg.len() as u64),
        ) != Some(msg.len() as i64)
        {
            return Err("write to the stream pair failed");
        }
        let read = Syscall::Read.raw();
        let mut dst = [0u8; 16];
        if call(read, a2(rx, dst.as_mut_ptr() as u64, 5)) != Some(5) || &dst[..5] != b"hello" {
            return Err("a short read did not take the head of the stream");
        }
        if call(read, a2(rx, dst.as_mut_ptr() as u64, dst.len() as u64)) != Some(6)
            || &dst[..6] != b" world"
        {
            return Err("the next read did not take the rest of the stream");
        }
        let _ = call(Syscall::Close.raw(), a0(tx));
        if call(read, a2(rx, dst.as_mut_ptr() as u64, dst.len() as u64)) != Some(0) {
            return Err("read after the peer closed was not end of file");
        }
        let _ = call(Syscall::Close.raw(), a0(rx));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_stream_blocking_read_takes_queued_bytes
);

// ── read/write on a non-blocking AF_UNIX stream ─────────────────────
//
// read(2) and write(2) take the stream's own receive and send path whether
// or not the descriptor blocks. Linux `unix_stream_read_generic` and
// `unix_stream_sendmsg` with MSG_DONTWAIT (net/unix/af_unix.c): an empty
// queue is EAGAIN, a write queues what fits, a closed peer reads as end of
// file.
fn smoke_abi_socket_unix_stream_nonblocking_read_write() -> TestResult {
    with_setup(|| {
        const SOCK_NONBLOCK: u64 = 0o4000;
        const EAGAIN_RET: i64 = -11;
        let read = Syscall::Read.raw();
        let write = Syscall::Write.raw();
        let (a, b) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let mut out = [0u8; 600];
        if call(read, a2(b, out.as_mut_ptr() as u64, 16)) != Some(EAGAIN_RET) {
            return Err("reading an empty non-blocking stream was not EAGAIN");
        }
        // One message that is staged on the handler's stack, one that is not.
        let small = *b"ping";
        let large = [0x5au8; 600];
        if call(write, a2(a, small.as_ptr() as u64, 4)) != Some(4) {
            return Err("a small write was not taken whole");
        }
        if call(read, a2(b, out.as_mut_ptr() as u64, 16)) != Some(4) || out[..4] != small[..] {
            return Err("a small read did not return the bytes written");
        }
        if call(write, a2(a, large.as_ptr() as u64, 600)) != Some(600) {
            return Err("a 600-byte write was not taken whole");
        }
        // A short buffer takes the head, a long one what is left.
        if call(read, a2(b, out.as_mut_ptr() as u64, 100)) != Some(100)
            || out[..100] != large[..100]
        {
            return Err("a short read did not take the head of the queue");
        }
        if call(read, a2(b, out.as_mut_ptr() as u64, 600)) != Some(500)
            || out[..500] != large[..500]
        {
            return Err("a long read did not take the rest of the queue");
        }
        if call(read, a2(b, out.as_mut_ptr() as u64, 16)) != Some(EAGAIN_RET) {
            return Err("reading a drained stream was not EAGAIN");
        }
        let _ = call(Syscall::Close.raw(), a0(a));
        if call(read, a2(b, out.as_mut_ptr() as u64, 16)) != Some(0) {
            return Err("a closed peer did not read as end of file");
        }
        let _ = call(Syscall::Close.raw(), a0(b));

        // More than the send buffer holds: what fits is queued, then EAGAIN.
        let (a, b) = make_pair(SOCK_STREAM | SOCK_NONBLOCK)?;
        let bulk = alloc::vec![0x33u8; 512 * 1024];
        match call(write, a2(a, bulk.as_ptr() as u64, bulk.len() as u64)) {
            Some(n) if n > 0 && (n as usize) < bulk.len() => {}
            _ => return Err("a write larger than the send buffer was not cut to what fits"),
        }
        if call(write, a2(a, bulk.as_ptr() as u64, 16)) != Some(EAGAIN_RET) {
            return Err("a write to a full stream was not EAGAIN");
        }
        let _ = call(Syscall::Close.raw(), a0(a));
        let _ = call(Syscall::Close.raw(), a0(b));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_unix_stream_nonblocking_read_write
);

/// EPIPE from the calls that write to a socket as to a file comes with SIGPIPE
/// for a stream (`unix_stream_sendmsg`), and without it for datagrams and
/// records after the receiver's `shutdown(SHUT_RD)` (`unix_dgram_sendmsg`).
fn smoke_abi_socket_file_writes_raise_sigpipe_for_streams_only() -> TestResult {
    with_setup(|| {
        const SHUT_RD: u64 = 0;
        let task = crate::handlers::current_task_id();
        let byte = *b"x";
        let at = byte.as_ptr() as u64;
        let iov = [at, 1u64];
        let write = Syscall::Write.raw();

        let file = match call(Syscall::MemfdCreate.raw(), a1(c"source".as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("memfd_create failed"),
        };
        let mut ends = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(ends.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let (rd, wr) = (ends[0] as u64, ends[1] as u64);
        if call(write, a2(file, at, 1)) != Some(1) || call(write, a2(wr, at, 1)) != Some(1) {
            return Err("could not fill the sources");
        }

        for (kind, stream) in [
            (SOCK_STREAM, true),
            (SOCK_DGRAM, false),
            (SOCK_SEQPACKET, false),
        ] {
            let (tx, rx) = make_pair(kind | SOCK_NONBLOCK)?;
            let gone = if stream {
                call(Syscall::Close.raw(), a0(rx))
            } else {
                call(Syscall::SocketShutdown.raw(), a1(rx, SHUT_RD))
            };
            if gone != Some(0) {
                return Err("could not end the receiving side");
            }
            let mut offset = 0u64;
            for (number, args) in [
                (write, a2(tx, at, 1)),
                (Syscall::Writev.raw(), a2(tx, iov.as_ptr() as u64, 1)),
                (
                    Syscall::Sendfile.raw(),
                    a3(tx, file, &mut offset as *mut u64 as u64, 1),
                ),
                (Syscall::Splice.raw(), a5(rd, 0, tx, 0, 1, 0)),
            ] {
                crate::handlers::clear_signal_pending(task, 13);
                let result = call(number, args);
                let raised =
                    crate::handlers::signal_pending_bits(task) & crate::handlers::sig_bit(13) != 0;
                crate::handlers::clear_signal_pending(task, 13);
                if result != Some(EPIPE) {
                    return Err("a write without a receiver is not EPIPE");
                }
                if raised != stream {
                    return Err("SIGPIPE does not go by the type of the socket");
                }
            }
            let _ = call(Syscall::Close.raw(), a0(tx));
            if !stream {
                let _ = call(Syscall::Close.raw(), a0(rx));
            }
        }
        for fd in [file, rd, wr] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket",
    smoke_abi_socket_file_writes_raise_sigpipe_for_streams_only
);
