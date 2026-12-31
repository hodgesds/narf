// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — socket errno parity.
//!
//! Each case pins one errno path of the socket syscall layer against the
//! Linux function that produces it (named in the case's comment), including
//! the ORDER in which Linux runs its checks where two errors compete. The
//! companion `abi_socket_tests.rs` covers the AF_UNIX happy paths and the
//! descriptor errors (EBADF / ENOTSOCK) shared by every socket call; this
//! file covers what those do not: AF_INET / AF_INET6 / raw / netlink, the
//! address-validation order, connect(AF_UNSPEC), and the sockopt surface.
use crate::abi_test_support::*;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const AF_NETLINK: u64 = 16;
const AF_BLUETOOTH: u64 = 31;
const BTPROTO_HCI: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const SOCK_PACKET: u64 = 10;
const SOCK_NONBLOCK: u64 = 0o4000;
const IPPROTO_ICMP: u64 = 1;
const IPPROTO_TCP: u64 = 6;
const IPPROTO_IPV6: u64 = 41;
const IPPROTO_IP: u64 = 0;
const SOL_SOCKET: u64 = 1;
const SO_REUSEADDR: u64 = 2;
const SO_REUSEPORT: u64 = 15;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_ATTACH_FILTER: u64 = 26;
const SO_TIMESTAMP_OLD: u64 = 29;
const SO_ACCEPTCONN: u64 = 30;
const SO_SNDBUFFORCE: u64 = 32;
const SO_RCVBUFFORCE: u64 = 33;
const SO_TIMESTAMPNS_OLD: u64 = 35;
const SO_TIMESTAMP_NEW: u64 = 63;
const SO_TIMESTAMPNS_NEW: u64 = 64;
const IP_TOS: u64 = 1;
const IP_TTL: u64 = 2;
const IP_MTU: u64 = 14;
const IP_FREEBIND: u64 = 15;
const IP_MULTICAST_TTL: u64 = 33;
const TCP_MAXSEG: u64 = 2;
const TCP_KEEPIDLE: u64 = 4;
const TCP_KEEPINTVL: u64 = 5;
const TCP_KEEPCNT: u64 = 6;
const TCP_SYNCNT: u64 = 7;
const TCP_LINGER2: u64 = 8;
const TCP_DEFER_ACCEPT: u64 = 9;
const TCP_WINDOW_CLAMP: u64 = 10;
const TCP_INFO: u64 = 11;
const TCP_QUICKACK: u64 = 12;
const TCP_CONGESTION: u64 = 13;
const TCP_THIN_LINEAR_TIMEOUTS: u64 = 16;
const TCP_THIN_DUPACK: u64 = 17;
const TCP_USER_TIMEOUT: u64 = 18;
const TCP_NOTSENT_LOWAT: u64 = 25;
const TCP_FASTOPEN_NO_COOKIE: u64 = 34;
const TCP_INQ: u64 = 36;
const TCP_TX_DELAY: u64 = 37;
const TCP_IS_MPTCP: u64 = 43;
const TCP_RTO_MAX_MS: u64 = 44;
const TCP_RTO_MIN_US: u64 = 45;
const IPV6_V6ONLY: u64 = 26;
const MSG_OOB: u64 = 0x1;
const MSG_DONTWAIT: u64 = 0x40;
const SHUT_WR: u64 = 1;
const SHUT_RDWR: u64 = 2;
const LOOPBACK: u32 = 0x7F00_0001;
/// TEST-NET-3 (RFC 5737): assigned to no interface in the test image.
const NONLOCAL: u32 = 0xCB00_7107;
const BAD_USER_PTR: u64 = 1 << 47;
const ENOENT_ERR: i64 = -2;
const EDESTADDRREQ_ERR: i64 = -89;
const EPROTONOSUPPORT_ERR: i64 = -93;
const ESOCKTNOSUPPORT_ERR: i64 = -94;
const EADDRINUSE_ERR: i64 = -98;
const EADDRNOTAVAIL_ERR: i64 = -99;
const EINPROGRESS_ERR: i64 = -115;
const EALREADY_ERR: i64 = -114;
const EISCONN_ERR: i64 = -106;
const ENOTCONN_ERR: i64 = -107;
const EACCES_ERR: i64 = -13;
const ENOPROTOOPT_ERR: i64 = -92;

// ── helpers ─────────────────────────────────────────────────────────────────

fn sys(n: Syscall, args: SyscallArgs) -> Option<i64> {
    call(n.raw(), args)
}

/// All six argument slots — sendto/recvfrom take six.
fn a5(arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        arg2,
        arg3,
        arg4,
        arg5,
    }
}

fn open(domain: u64, kind: u64, proto: u64) -> Result<u64, &'static str> {
    match sys(Syscall::SocketOpen, a2(domain, kind, proto)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket() setup failed"),
    }
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

/// A full 16-byte `struct sockaddr_in`: family, port (BE), address (BE),
/// sin_zero.
fn sin(family: u64, ip: u32, port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(family as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip.to_be_bytes());
    b
}

/// A 28-byte `struct sockaddr_in6` for `::1` (or `::` when `any`).
fn sin6(family: u64, port: u16, any: bool) -> [u8; 28] {
    let mut b = [0u8; 28];
    b[0..2].copy_from_slice(&(family as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    if !any {
        b[23] = 1;
    }
    b
}

fn unix_addr(path: &[u8]) -> ([u8; 128], u64) {
    let mut buf = [0u8; 128];
    buf[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    let n = core::cmp::min(path.len(), 126);
    buf[2..2 + n].copy_from_slice(&path[..n]);
    (buf, (2 + n) as u64)
}

fn netlink_addr(pid: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    b[4..8].copy_from_slice(&pid.to_ne_bytes());
    b
}

fn bind(fd: u64, addr: &[u8]) -> Option<i64> {
    sys(
        Syscall::SocketBind,
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

fn connect(fd: u64, addr: &[u8]) -> Option<i64> {
    sys(
        Syscall::SocketConnect,
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

fn listen(fd: u64) -> Option<i64> {
    sys(Syscall::SocketListen, a1(fd, 8))
}

fn send(fd: u64, buf: &[u8], flags: u64) -> Option<i64> {
    sys(
        Syscall::SocketSend,
        a3(fd, buf.as_ptr() as u64, buf.len() as u64, flags),
    )
}

fn sendto(fd: u64, buf: &[u8], flags: u64, addr: &[u8]) -> Option<i64> {
    sys(
        Syscall::SocketSend,
        a5(
            fd,
            buf.as_ptr() as u64,
            buf.len() as u64,
            flags,
            addr.as_ptr() as u64,
            addr.len() as u64,
        ),
    )
}

fn recv(fd: u64, buf: &mut [u8], flags: u64) -> Option<i64> {
    sys(
        Syscall::SocketRecv,
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, flags),
    )
}

fn setsockopt(fd: u64, level: u64, name: u64, val: &[u8]) -> Option<i64> {
    sys(
        Syscall::SocketSetSockOpt,
        a4(fd, level, name, val.as_ptr() as u64, val.len() as u64),
    )
}

fn set_int(fd: u64, level: u64, name: u64, v: i32) -> Option<i64> {
    setsockopt(fd, level, name, &v.to_ne_bytes())
}

/// getsockopt into `out`; returns (result, reported optlen).
fn getsockopt(fd: u64, level: u64, name: u64, out: &mut [u8]) -> (Option<i64>, i32) {
    let mut len = (out.len() as i32).to_ne_bytes();
    let r = sys(
        Syscall::SocketGetSockOpt,
        a4(
            fd,
            level,
            name,
            out.as_mut_ptr() as u64,
            len.as_mut_ptr() as u64,
        ),
    );
    (r, i32::from_ne_bytes(len))
}

/// getsockname / getpeername into a 128-byte buffer; returns (result, len,
/// buffer).
fn get_name(fd: u64, peer: bool) -> (Option<i64>, i32, [u8; 128]) {
    let mut out = [0u8; 128];
    let mut len = 128i32.to_ne_bytes();
    let n = if peer {
        Syscall::SocketGetPeerName
    } else {
        Syscall::SocketGetSockName
    };
    let r = sys(n, a2(fd, out.as_mut_ptr() as u64, len.as_mut_ptr() as u64));
    (r, i32::from_ne_bytes(len), out)
}

fn local_port(fd: u64) -> Result<u16, &'static str> {
    let (r, len, out) = get_name(fd, false);
    if r != Some(0) || len != 16 {
        return Err("getsockname on an INET socket failed or was not 16 bytes");
    }
    Ok(u16::from_be_bytes([out[2], out[3]]))
}

/// A bound + listening loopback TCP socket on `port`.
fn tcp_listener(port: u16) -> Result<u64, &'static str> {
    let fd = open(AF_INET, SOCK_STREAM, 0)?;
    if bind(fd, &sin(AF_INET, LOOPBACK, port)) != Some(0) {
        return Err("TCP listener bind failed");
    }
    if listen(fd) != Some(0) {
        return Err("TCP listener listen failed");
    }
    Ok(fd)
}

// ───────────────────────────── socket(2) ─────────────────────────────

/// `net/socket.c::__sock_create`: PF_INET + SOCK_PACKET is redirected to
/// PF_PACKET before the family lookup. The family is checked as the full
/// `int`: a value that merely truncates to AF_INET in 16 bits is outside
/// [0, NPROTO).
fn smoke_abi_socket_errno_socket_family_type_order() -> TestResult {
    with_setup(|| {
        let packet = sys(Syscall::SocketOpen, a2(AF_INET, SOCK_PACKET, 0));
        if packet.is_none_or(|fd| fd < 0) {
            return Err("AF_INET/SOCK_PACKET must redirect to the registered PF_PACKET family");
        }
        close(packet.unwrap_or_default() as u64);
        if sys(Syscall::SocketOpen, a2(0x1_0002, SOCK_STREAM, 0)) != Some(EAFNOSUPPORT) {
            return Err("a family that only truncates to AF_INET must be EAFNOSUPPORT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_socket_family_type_order
);

/// AF_BLUETOOTH/BTPROTO_HCI create + bind error codes, matching Linux
/// `bt_sock_create` / `hci_sock_create` / `hci_sock_bind`.
fn smoke_abi_socket_errno_bluetooth_hci() -> TestResult {
    with_setup(|| {
        // A raw HCI socket is valid.
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        // Wrong socket type → ESOCKTNOSUPPORT (hci_sock_create accepts RAW).
        if sys(
            Syscall::SocketOpen,
            a2(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_HCI),
        ) != Some(ESOCKTNOSUPPORT)
        {
            return Err("AF_BLUETOOTH non-RAW type must be ESOCKTNOSUPPORT");
        }
        // protocol >= BT_MAX_PROTO → EINVAL (bt_sock_create range check).
        if sys(Syscall::SocketOpen, a2(AF_BLUETOOTH, SOCK_RAW, 99)) != Some(EINVAL) {
            return Err("AF_BLUETOOTH proto >= BT_MAX_PROTO must be EINVAL");
        }
        // In-range but unregistered protocol → EPROTONOSUPPORT. L2CAP (0) and
        // BNEP (4) are registered and take SOCK_RAW, so probe BTPROTO_CMTP (5).
        if sys(Syscall::SocketOpen, a2(AF_BLUETOOTH, SOCK_RAW, 5)) != Some(EPROTONOSUPPORT) {
            return Err("unimplemented BT protocol must be EPROTONOSUPPORT");
        }
        // bind(sockaddr_hci{dev=HCI_DEV_NONE, channel=CONTROL}) — the mgmt
        // channel binds device-independent.
        let mut control = [0u8; 6];
        control[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
        control[2..4].copy_from_slice(&0xffffu16.to_le_bytes()); // HCI_DEV_NONE
        control[4..6].copy_from_slice(&3u16.to_le_bytes()); // HCI_CHANNEL_CONTROL
        if bind(fd, &control) != Some(0) {
            return Err("bind to the mgmt control channel must succeed");
        }
        // An unknown channel is -EINVAL (hci_sock_bind).
        let mut bad = control;
        bad[4..6].copy_from_slice(&99u16.to_le_bytes());
        let fd2 = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        if bind(fd2, &bad) != Some(EINVAL) {
            return Err("bind to an unknown HCI channel must be EINVAL");
        }
        close(fd);
        close(fd2);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bluetooth_hci
);

/// BTPROTO_BNEP socket and its ioctls (`bnep_sock_create` /
/// `bnep_sock_ioctl`): argument and descriptor checks that need no
/// Bluetooth peer.
fn smoke_abi_socket_errno_bluetooth_bnep() -> TestResult {
    const BTPROTO_BNEP: u64 = 4;
    const BNEPCONNADD: u64 = 0x4004_42c8;
    const BNEPCONNDEL: u64 = 0x4004_42c9;
    const BNEPGETCONNLIST: u64 = 0x8004_42d2;
    const BNEPGETCONNINFO: u64 = 0x8004_42d3;
    const BNEPGETSUPPFEAT: u64 = 0x8004_42d4;
    const ENOENT_: i64 = -2;
    const EBADF_: i64 = -9;
    const EINVAL_: i64 = -22;
    const EBADFD_: i64 = -77;
    const EOPNOTSUPP_: i64 = -95;
    with_setup(|| {
        if !narf_filesystem::bluetooth::bnep_available() {
            // No Bluetooth stack in this image: BNEP is unregistered.
            if sys(
                Syscall::SocketOpen,
                a2(AF_BLUETOOTH, SOCK_RAW, BTPROTO_BNEP),
            ) != Some(EPROTONOSUPPORT)
            {
                return Err("BNEP without a stack must be EPROTONOSUPPORT");
            }
            return Ok(());
        }
        if sys(
            Syscall::SocketOpen,
            a2(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_BNEP),
        ) != Some(ESOCKTNOSUPPORT)
        {
            return Err("BNEP takes only SOCK_RAW");
        }
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_BNEP)?;
        let hci = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        let ioctl = |cmd: u64, arg: *mut u8| sys(Syscall::Ioctl, a2(fd, cmd, arg as u64));
        let mut feat = [0u8; 4];
        if ioctl(BNEPGETSUPPFEAT, feat.as_mut_ptr()) != Some(0) || u32::from_ne_bytes(feat) != 1 {
            return Err("BNEPGETSUPPFEAT must report BNEP_SETUP_RESPONSE");
        }
        let mut list = [0u8; 16];
        if ioctl(BNEPGETCONNLIST, list.as_mut_ptr()) != Some(EINVAL_) {
            return Err("BNEPGETCONNLIST with cnum 0 must be EINVAL");
        }
        let mut info = [0u8; 32];
        info[8..14].copy_from_slice(&[0x02, 0xBE, 0xEF, 0x00, 0x00, 0x01]);
        if ioctl(BNEPGETCONNINFO, info.as_mut_ptr()) != Some(ENOENT_) {
            return Err("BNEPGETCONNINFO for an unknown peer must be ENOENT");
        }
        let mut del = [0u8; 12];
        del[0] = 1;
        del[4..10].copy_from_slice(&[0x02, 0xBE, 0xEF, 0x00, 0x00, 0x01]);
        if ioctl(BNEPCONNDEL, del.as_mut_ptr()) != Some(EINVAL_) {
            return Err("BNEPCONNDEL with flags must be EINVAL");
        }
        del[0] = 0;
        if ioctl(BNEPCONNDEL, del.as_mut_ptr()) != Some(ENOENT_) {
            return Err("BNEPCONNDEL for an unknown peer must be ENOENT");
        }
        // BNEPCONNADD wants a connected classic L2CAP socket.
        let mut add = [0u8; 28];
        add[0..4].copy_from_slice(&(hci as i32).to_ne_bytes());
        if ioctl(BNEPCONNADD, add.as_mut_ptr()) != Some(EBADFD_) {
            return Err("BNEPCONNADD with a non-L2CAP socket must be EBADFD");
        }
        add[0..4].copy_from_slice(&4096i32.to_ne_bytes());
        if ioctl(BNEPCONNADD, add.as_mut_ptr()) != Some(EBADF_) {
            return Err("BNEPCONNADD with a closed descriptor must be EBADF");
        }
        // The socket itself carries no data path.
        let mut addr = [0u8; 8];
        addr[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_ne_bytes());
        if bind(fd, &addr) != Some(EOPNOTSUPP_) {
            return Err("bind on a BNEP socket must be EOPNOTSUPP");
        }
        // Adding and deleting sessions needs CAP_NET_ADMIN.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if ioctl(BNEPCONNADD, add.as_mut_ptr()) != Some(EPERM)
            || ioctl(BNEPCONNDEL, del.as_mut_ptr()) != Some(EPERM)
        {
            return Err("BNEPCONNADD/DEL without CAP_NET_ADMIN must be EPERM");
        }
        close(fd);
        close(hci);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bluetooth_bnep
);

/// End-to-end mgmt read API over an HCI_CHANNEL_CONTROL socket: a
/// READ_VERSION command returns a CMD_COMPLETE wrapping it. Exercises the
/// socket -> filesystem broker -> narf_bluetooth::mgmt path.
fn smoke_abi_socket_bluetooth_mgmt_read_version() -> TestResult {
    with_setup(|| {
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        let mut control = [0u8; 6];
        control[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
        control[2..4].copy_from_slice(&0xffffu16.to_le_bytes()); // HCI_DEV_NONE
        control[4..6].copy_from_slice(&3u16.to_le_bytes()); // HCI_CHANNEL_CONTROL
        if bind(fd, &control) != Some(0) {
            return Err("bind to mgmt control channel failed");
        }
        // mgmt_hdr{ opcode=READ_VERSION(1), index=MGMT_INDEX_NONE, len=0 }.
        let cmd = [0x01, 0x00, 0xff, 0xff, 0x00, 0x00];
        if send(fd, &cmd, 0) != Some(cmd.len() as i64) {
            return Err("mgmt READ_VERSION send failed");
        }
        let mut buf = [0u8; 64];
        let n = match recv(fd, &mut buf, 0) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("mgmt reply recv returned no data"),
        };
        // CMD_COMPLETE(0x0001), index NONE, body = READ_VERSION op + status 0.
        if n < 9
            || u16::from_le_bytes([buf[0], buf[1]]) != 0x0001
            || u16::from_le_bytes([buf[2], buf[3]]) != 0xffff
            || u16::from_le_bytes([buf[6], buf[7]]) != 0x0001
            || buf[8] != 0x00
        {
            return Err("mgmt READ_VERSION reply shape mismatch");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_mgmt_read_version
);

/// Raw HCI channel plumbing: bind RAW, install an HCI_FILTER, send a
/// type-prefixed command (accepted), and recv with no controller -> EAGAIN.
fn smoke_abi_socket_bluetooth_hci_raw() -> TestResult {
    with_setup(|| {
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        let mut raw = [0u8; 6];
        raw[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
        raw[2..4].copy_from_slice(&0u16.to_le_bytes()); // dev 0
        raw[4..6].copy_from_slice(&0u16.to_le_bytes()); // HCI_CHANNEL_RAW
        if bind(fd, &raw) != Some(0) {
            return Err("bind to the raw HCI channel failed");
        }
        // setsockopt(SOL_HCI=0, HCI_FILTER=2, struct hci_filter) is accepted.
        let filter = [0u8; 14];
        if setsockopt(fd, 0, 2, &filter) != Some(0) {
            return Err("HCI_FILTER setsockopt was rejected");
        }
        // A type-prefixed HCI_Reset command is accepted (no controller to run it).
        let cmd = [0x01u8, 0x03, 0x0c, 0x00];
        if send(fd, &cmd, 0) != Some(cmd.len() as i64) {
            return Err("raw HCI command send failed");
        }
        // With no controller bound there are no events: recv -> EAGAIN.
        let mut buf = [0u8; 32];
        if recv(fd, &mut buf, 0) != Some(EAGAIN) {
            return Err("raw HCI recv with no events must be EAGAIN");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_hci_raw
);

/// Legacy HCI ioctls on an AF_BLUETOOTH socket: HCIGETDEVLIST returns the
/// controller count (0 in QEMU), and HCIGETDEVINFO/HCIDEVUP on an absent
/// controller are ENODEV (matching hci_sock.c).
fn smoke_abi_socket_bluetooth_hci_ioctls() -> TestResult {
    with_setup(|| {
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        // HCIGETDEVLIST: dev_num capacity in, controller count out.
        let mut list = [0u8; 4 + 4 * 8];
        list[0..2].copy_from_slice(&4u16.to_le_bytes());
        if sys(
            Syscall::Ioctl,
            a2(fd, 0x8004_48d2, list.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("HCIGETDEVLIST failed");
        }
        if u16::from_le_bytes([list[0], list[1]]) != 0 {
            return Err("HCIGETDEVLIST count should be 0 with no controllers");
        }
        // HCIGETDEVINFO for dev 0 → ENODEV (no controller present).
        let mut info = [0u8; 92];
        if sys(
            Syscall::Ioctl,
            a2(fd, 0x8004_48d3, info.as_mut_ptr() as u64),
        ) != Some(ENODEV)
        {
            return Err("HCIGETDEVINFO on an absent controller must be ENODEV");
        }
        // HCIDEVUP with dev id 0 by value → ENODEV.
        if sys(Syscall::Ioctl, a2(fd, 0x4004_48c9, 0)) != Some(ENODEV) {
            return Err("HCIDEVUP on an absent controller must be ENODEV");
        }
        // HCISETLINKMODE takes a struct hci_dev_req: dev 0, HCI_LM_MASTER.
        let mut mode = [0u8, 0, 0, 0, 1, 0, 0, 0];
        if sys(
            Syscall::Ioctl,
            a2(fd, 0x4004_48e2, mode.as_mut_ptr() as u64),
        ) != Some(ENODEV)
        {
            return Err("HCISETLINKMODE on an absent controller must be ENODEV");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_hci_ioctls
);

/// Binding HCI_CHANNEL_MONITOR is accepted; with no controllers the replay is
/// empty so recv returns EAGAIN (the plumbing btmon drives).
fn smoke_abi_socket_bluetooth_monitor() -> TestResult {
    with_setup(|| {
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        let mut mon = [0u8; 6];
        mon[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
        mon[2..4].copy_from_slice(&0xffffu16.to_le_bytes()); // HCI_DEV_NONE
        mon[4..6].copy_from_slice(&2u16.to_le_bytes()); // HCI_CHANNEL_MONITOR
        if bind(fd, &mon) != Some(0) {
            return Err("bind to the monitor channel failed");
        }
        let mut buf = [0u8; 64];
        if recv(fd, &mut buf, 0) != Some(EAGAIN) {
            return Err("monitor recv with no controllers must be EAGAIN");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_monitor
);

const HCI_DEV_NONE: u16 = 0xffff;
const HCI_CHANNEL_RAW: u16 = 0;
const HCI_CHANNEL_USER: u16 = 1;
const HCI_CHANNEL_MONITOR: u16 = 2;
const HCI_CHANNEL_CONTROL: u16 = 3;
const HCI_CHANNEL_LOGGING: u16 = 4;

fn sockaddr_hci(dev: u16, channel: u16) -> [u8; 6] {
    let mut addr = [0u8; 6];
    addr[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
    addr[2..4].copy_from_slice(&dev.to_le_bytes());
    addr[4..6].copy_from_slice(&channel.to_le_bytes());
    addr
}

/// Leave the test task with exactly the capabilities `caps`.
fn hold_only(caps: &[u32]) {
    let set = caps.iter().fold(0u64, |set, cap| set | (1u64 << *cap));
    crate::handlers::__test_set_caps(FAKE_TASK, set, set);
}

/// Open an HCI socket and bind it: the descriptor, and what bind returned.
fn hci_bound(dev: u16, channel: u16) -> Result<(u64, Option<i64>), &'static str> {
    let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
    let bound = bind(fd, &sockaddr_hci(dev, channel));
    Ok((fd, bound))
}

/// `hci_sock_bind` / `hci_sock_ioctl`: USER, LOGGING and HCIDEVUP/HCIDEVDOWN
/// need CAP_NET_ADMIN, MONITOR needs CAP_NET_RAW, each after the address
/// checks. RAW, the restricted CONTROL channel, the read-only ioctls and the
/// L2CAP/RFCOMM/SCO sockets are open to any user.
fn smoke_abi_socket_bluetooth_hci_channel_caps() -> TestResult {
    use crate::handlers::{CAP_NET_ADMIN, CAP_NET_RAW};
    const HCIDEVUP: u64 = 0x4004_48c9;
    const HCIDEVDOWN: u64 = 0x4004_48ca;
    const HCIGETDEVLIST: u64 = 0x8004_48d2;
    let saved = narf_filesystem::bluetooth::__test_snapshot_providers();
    narf_filesystem::bluetooth::install_hci_user_channel_handler(fake_hci_user_channel);
    let result = with_setup(|| {
        let cases: [(&[u32], [i64; 5]); 3] = [
            // RAW, USER, MONITOR, CONTROL, LOGGING
            (&[], [0, EPERM, EPERM, 0, EPERM]),
            (&[CAP_NET_RAW], [0, EPERM, 0, 0, EPERM]),
            (&[CAP_NET_ADMIN], [0, 0, EPERM, 0, 0]),
        ];
        let channels = [
            (0, HCI_CHANNEL_RAW),
            (0, HCI_CHANNEL_USER),
            (HCI_DEV_NONE, HCI_CHANNEL_MONITOR),
            (HCI_DEV_NONE, HCI_CHANNEL_CONTROL),
            (HCI_DEV_NONE, HCI_CHANNEL_LOGGING),
        ];
        for (caps, want) in cases {
            hold_only(caps);
            for ((dev, channel), want) in channels.into_iter().zip(want) {
                let (fd, bound) = hci_bound(dev, channel)?;
                close(fd);
                if bound != Some(want) {
                    return Err("an HCI channel was not bound by the right capability");
                }
            }
        }

        hold_only(&[CAP_NET_RAW]);
        for (dev, channel) in [
            (HCI_DEV_NONE, HCI_CHANNEL_USER),
            (0, HCI_CHANNEL_MONITOR),
            (0, HCI_CHANNEL_LOGGING),
        ] {
            let (fd, bound) = hci_bound(dev, channel)?;
            close(fd);
            if bound != Some(EINVAL) {
                return Err("a wrong device is EINVAL before the capability check");
            }
        }
        let fd = open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?;
        for cmd in [HCIDEVUP, HCIDEVDOWN] {
            if sys(Syscall::Ioctl, a2(fd, cmd, 0)) != Some(EPERM) {
                return Err("HCIDEVUP/HCIDEVDOWN without CAP_NET_ADMIN must be EPERM");
            }
        }

        hold_only(&[]);
        let mut list = [0u8; 4 + 4 * 8];
        list[0..2].copy_from_slice(&4u16.to_le_bytes());
        let listed = sys(
            Syscall::Ioctl,
            a2(fd, HCIGETDEVLIST, list.as_mut_ptr() as u64),
        );
        close(fd);
        if listed != Some(0) {
            return Err("HCIGETDEVLIST must need no capability");
        }
        // L2CAP, RFCOMM, SCO.
        for (kind, proto) in [(SOCK_SEQPACKET, 0), (SOCK_STREAM, 3), (SOCK_SEQPACKET, 2)] {
            close(open(AF_BLUETOOTH, kind, proto)?);
        }
        Ok(())
    });
    narf_filesystem::bluetooth::__test_restore_providers(saved);
    HELD.lock().clear();
    result
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_hci_channel_caps
);

/// `hci_sock_sendmsg` on the raw channel: a command of the security filter
/// goes out for any user; every other command, and data, needs CAP_NET_RAW.
fn smoke_abi_socket_bluetooth_hci_raw_send_caps() -> TestResult {
    with_setup(|| {
        // Read BD_ADDR; Reset, a vendor command, ACL data.
        let query = [0x01u8, 0x09, 0x10, 0x00];
        let restricted = [
            [0x01u8, 0x03, 0x0c, 0x00],
            [0x01, 0x01, 0xfc, 0x00],
            [0x02, 0x00, 0x00, 0x00],
        ];
        hold_only(&[]);
        let (fd, bound) = hci_bound(0, HCI_CHANNEL_RAW)?;
        if bound != Some(0) {
            return Err("bind to the raw HCI channel failed");
        }
        if send(fd, &query, 0) != Some(4) {
            return Err("a query command must need no capability");
        }
        if restricted.iter().any(|p| send(fd, p, 0) != Some(EPERM)) {
            return Err("a restricted packet without CAP_NET_RAW must be EPERM");
        }
        let write = |p: &[u8]| sys(Syscall::Write, a2(fd, p.as_ptr() as u64, p.len() as u64));
        if write(&query) != Some(4) || write(&restricted[0]) != Some(EPERM) {
            return Err("write must answer for a packet as send does");
        }
        if send(fd, &query[..3], 0) != Some(EINVAL) {
            return Err("a packet shorter than 4 bytes must be EINVAL");
        }
        hold_only(&[crate::handlers::CAP_NET_RAW]);
        if restricted.iter().any(|p| send(fd, p, 0) != Some(4)) {
            return Err("CAP_NET_RAW must be enough to send any packet");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_hci_raw_send_caps
);

/// The controllers that a socket has for itself with [`fake_hci_user_channel`],
/// and which socket that is.
static HELD: narf_lib::sync::IrqSafeSpinLock<
    alloc::vec::Vec<(u16, narf_filesystem::bluetooth::MgmtSocket)>,
> = narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Controllers 0 and 1 are there, and off.
fn fake_hci_user_channel(
    dev: u16,
    socket: narf_filesystem::bluetooth::MgmtSocket,
    take: bool,
) -> Result<(), i64> {
    let mut held = HELD.lock();
    if !take {
        held.retain(|h| *h != (dev, socket));
        return Ok(());
    }
    if dev > 1 {
        return Err(narf_lib::errno::ENODEV);
    }
    if held.iter().any(|(d, _)| *d == dev) {
        return Err(narf_lib::errno::EBUSY);
    }
    held.push((dev, socket));
    Ok(())
}

/// What the fake controller 0 has queued for its sockets.
static HCI_PACKETS: narf_lib::sync::IrqSafeSpinLock<
    alloc::collections::VecDeque<alloc::vec::Vec<u8>>,
> = narf_lib::sync::IrqSafeSpinLock::new(alloc::collections::VecDeque::new());

fn fake_hci_send(_dev: u16, _packet: &[u8]) -> bool {
    true
}

fn fake_hci_drain(dev: u16) -> Option<alloc::vec::Vec<u8>> {
    if dev == 0 {
        HCI_PACKETS.lock().pop_front()
    } else {
        None
    }
}

/// `hci_send_to_sock`: every user socket of a controller, and every raw one
/// whose filter takes it, gets its own copy of a packet, whichever socket is
/// read or polled first. A raw socket with no filter gets nothing.
fn smoke_abi_socket_bluetooth_hci_raw_fan_out() -> TestResult {
    use crate::handlers::{CAP_NET_ADMIN, CAP_NET_RAW};
    const HCI_FILTER: u64 = 2;
    const POLLIN: u16 = 0x1;
    // Command Complete, Command Status.
    let complete = [0x04u8, 0x0e, 0x01, 0x00];
    let status = [0x04u8, 0x0f, 0x01, 0x00];
    let filter = |events: u64| {
        let mut filter = [0u8; 16];
        filter[0..4].copy_from_slice(&(1u32 << 4).to_le_bytes());
        filter[4..12].copy_from_slice(&events.to_le_bytes());
        filter
    };
    let next = |fd: u64| {
        let mut packet = [0u8; 4];
        match recv(fd, &mut packet, 0) {
            Some(4) => Ok(packet),
            other => Err(other),
        }
    };
    let readable = |fd: u64| {
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(fd as i32).to_ne_bytes());
        pfd[4..6].copy_from_slice(&POLLIN.to_ne_bytes());
        let _ = sys(Syscall::Poll, a2(pfd.as_mut_ptr() as u64, 1, 0));
        u16::from_ne_bytes([pfd[6], pfd[7]]) & POLLIN != 0
    };

    let saved = narf_filesystem::bluetooth::__test_snapshot_providers();
    narf_filesystem::bluetooth::install_hci_handlers(fake_hci_send, fake_hci_drain);
    narf_filesystem::bluetooth::install_hci_user_channel_handler(fake_hci_user_channel);
    let result = with_setup(|| {
        hold_only(&[CAP_NET_ADMIN, CAP_NET_RAW]);
        let (unset, unset_bound) = hci_bound(0, HCI_CHANNEL_RAW)?;
        let (all, all_bound) = hci_bound(0, HCI_CHANNEL_RAW)?;
        let (some, some_bound) = hci_bound(0, HCI_CHANNEL_RAW)?;
        let (user, user_bound) = hci_bound(0, HCI_CHANNEL_USER)?;
        let (other, other_bound) = hci_bound(1, HCI_CHANNEL_USER)?;
        if [unset_bound, all_bound, some_bound, user_bound, other_bound] != [Some(0); 5] {
            return Err("bind to a raw or user HCI channel failed");
        }
        if setsockopt(all, 0, HCI_FILTER, &filter(u64::MAX)) != Some(0)
            || setsockopt(some, 0, HCI_FILTER, &filter(1 << 0x0f)) != Some(0)
        {
            return Err("HCI_FILTER setsockopt was rejected");
        }
        let mut stored = [0u8; 16];
        if getsockopt(some, 0, HCI_FILTER, &mut stored) != (Some(0), 16)
            || stored != filter(1 << 0x0f)
        {
            return Err("HCI_FILTER getsockopt must give back the filter");
        }
        if getsockopt(user, 0, HCI_FILTER, &mut stored).0 != Some(EBADFD) {
            return Err("HCI_FILTER getsockopt off the raw channel must be EBADFD");
        }

        HCI_PACKETS
            .lock()
            .extend([complete.to_vec(), status.to_vec()]);
        if next(unset) != Err(Some(EAGAIN)) {
            return Err("a raw socket that set no filter received a packet");
        }
        for fd in [all, user] {
            if next(fd) != Ok(complete) || next(fd) != Ok(status) {
                return Err("a socket did not get every packet in order");
            }
        }
        if next(some) != Ok(status) {
            return Err("a raw socket must get the packet its filter takes");
        }
        if [unset, all, some, user, other]
            .iter()
            .any(|fd| readable(*fd) || next(*fd) != Err(Some(EAGAIN)))
        {
            return Err("a socket got a packet twice, or one it should not have");
        }

        HCI_PACKETS.lock().push_back(complete.to_vec());
        if readable(some) || !readable(all) || !readable(user) {
            return Err("poll must report the sockets that the packet is for");
        }
        if next(all) != Ok(complete) || next(user) != Ok(complete) {
            return Err("a packet that poll reported was not received");
        }

        // Five polls move 300 packets off the controller.
        HCI_PACKETS
            .lock()
            .extend((0..300).map(|_| complete.to_vec()));
        for _ in 0..5 {
            let _ = readable(unset);
        }
        let mut kept = 0;
        while next(all).is_ok() {
            kept += 1;
        }
        if kept != 256 {
            return Err("an HCI socket must keep at most 256 unread packets");
        }
        for fd in [unset, all, some, user, other] {
            close(fd);
        }
        Ok(())
    });
    HCI_PACKETS.lock().clear();
    HELD.lock().clear();
    narf_filesystem::bluetooth::__test_restore_providers(saved);
    result
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_hci_raw_fan_out
);

fn fake_hci_count() -> usize {
    1
}

fn fake_hci_info(dev: u16) -> Option<alloc::vec::Vec<u8>> {
    (dev == 0).then(|| alloc::vec![0; 92])
}

fn fake_hci_power(dev: u16, _on: bool) -> bool {
    dev == 0
}

fn fake_hci_link_mode(dev: u16, _mode: u32) -> Result<(), narf_filesystem::FsError> {
    if dev == 0 {
        Ok(())
    } else {
        Err(narf_filesystem::FsError::NoDevice)
    }
}

/// `hci_dev_cmd` / `hci_dev_close` / `hci_dev_open`: while a socket has a
/// controller for itself with the user channel, HCISETLINKMODE and HCIDEVDOWN
/// are EBUSY, and HCIDEVUP is EALREADY. One that is not there is ENODEV all the
/// same, and a raw socket takes nothing over. A bind to the user channel fails
/// with what the stack says, a socket that is bound is EALREADY, and closing it
/// gives the controller back (`hci_sock_bind`, `hci_sock_release`).
fn smoke_abi_socket_bluetooth_hci_user_channel_is_busy() -> TestResult {
    use crate::handlers::{CAP_NET_ADMIN, CAP_NET_RAW};
    const HCIDEVUP: u64 = 0x4004_48c9;
    const HCIDEVDOWN: u64 = 0x4004_48ca;
    const HCISETLINKMODE: u64 = 0x4004_48e2;
    const EBUSY: i64 = -16;
    const EALREADY: i64 = -114;
    let saved = narf_filesystem::bluetooth::__test_snapshot_providers();
    narf_filesystem::bluetooth::install_hci_ioctl_handlers(
        fake_hci_count,
        fake_hci_info,
        fake_hci_power,
    );
    narf_filesystem::bluetooth::install_hci_link_mode_handler(fake_hci_link_mode);
    narf_filesystem::bluetooth::install_hci_user_channel_handler(fake_hci_user_channel);
    let result = with_setup(|| {
        hold_only(&[CAP_NET_ADMIN, CAP_NET_RAW]);
        let (raw, raw_bound) = hci_bound(0, HCI_CHANNEL_RAW)?;
        let ask = |dev: u8| {
            // struct hci_dev_req: the controller, HCI_LM_MASTER.
            let mut mode = [dev, 0, 0, 0, 1, 0, 0, 0];
            let mode = mode.as_mut_ptr() as u64;
            [
                sys(Syscall::Ioctl, a2(raw, HCISETLINKMODE, mode)),
                sys(Syscall::Ioctl, a2(raw, HCIDEVDOWN, u64::from(dev))),
            ]
        };
        if raw_bound != Some(0) || ask(0) != [Some(0); 2] {
            return Err("a controller that nobody has taken over was refused");
        }
        let (user, user_bound) = hci_bound(0, HCI_CHANNEL_USER)?;
        let (absent, absent_bound) = hci_bound(2, HCI_CHANNEL_USER)?;
        if user_bound != Some(0) || absent_bound != Some(ENODEV) {
            return Err("bind to the user channel must be for a controller that is there");
        }
        let (second, second_bound) = hci_bound(0, HCI_CHANNEL_USER)?;
        if second_bound != Some(EBUSY) {
            return Err("a second user channel must be EBUSY");
        }
        if bind(user, &sockaddr_hci(0, HCI_CHANNEL_RAW)) != Some(EALREADY) {
            return Err("a socket that is bound must be EALREADY");
        }
        if ask(0) != [Some(EBUSY); 2] {
            return Err("a controller with a user channel must be EBUSY");
        }
        if sys(Syscall::Ioctl, a2(raw, HCIDEVUP, 0)) != Some(EALREADY) {
            return Err("a controller with a user channel must be on already");
        }
        if ask(1) != [Some(ENODEV); 2] {
            return Err("an absent controller must be ENODEV before that");
        }
        close(user);
        if ask(0) != [Some(0); 2] {
            return Err("the controller stayed busy without its user channel");
        }
        if bind(second, &sockaddr_hci(0, HCI_CHANNEL_USER)) != Some(0) {
            return Err("the closed socket did not give the controller back");
        }
        close(second);
        close(absent);
        close(raw);
        Ok(())
    });
    HELD.lock().clear();
    narf_filesystem::bluetooth::__test_restore_providers(saved);
    result
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_hci_user_channel_is_busy
);

/// The replies that wait unread on a mgmt socket are bounded; a socket that is
/// read again goes on working.
fn smoke_abi_socket_bluetooth_mgmt_reply_limit() -> TestResult {
    with_setup(|| {
        let (fd, bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        if bound != Some(0) {
            return Err("bind to the mgmt control channel must succeed");
        }
        // READ_VERSION: one reply each.
        let command = [0x01u8, 0x00, 0xff, 0xff, 0x00, 0x00];
        for _ in 0..300 {
            if send(fd, &command, 0) != Some(6) {
                return Err("mgmt READ_VERSION send failed");
            }
        }
        let mut reply = [0u8; 64];
        let mut kept = 0;
        while recv(fd, &mut reply, 0).is_some_and(|n| n > 0) {
            kept += 1;
        }
        if kept != 256 {
            return Err("a mgmt socket must keep at most 256 unread replies");
        }
        if send(fd, &command, 0) != Some(6) || matches!(recv(fd, &mut reply, 0), None | Some(..=0))
        {
            return Err("a mgmt socket that was read must get replies again");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_mgmt_reply_limit
);

/// A mgmt socket is trusted when it was bound with CAP_NET_ADMIN, and stays so
/// (`HCI_SOCK_TRUSTED`). An untrusted one is refused the commands that change
/// something and does not see the events that carry keys or name devices.
fn smoke_abi_socket_bluetooth_mgmt_trust() -> TestResult {
    with_setup(|| {
        hold_only(&[crate::handlers::CAP_NET_ADMIN]);
        let (trusted, trusted_bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        hold_only(&[]);
        let (other, other_bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        if trusted_bound != Some(0) || other_bound != Some(0) {
            return Err("bind to the mgmt control channel must succeed");
        }

        // SET_POWERED for no controller, without its parameter.
        let command = [0x05u8, 0x00, 0xfe, 0xff, 0x00, 0x00];
        let status = |fd: u64| {
            let mut reply = [0u8; 16];
            // CMD_STATUS: header, SET_POWERED, status.
            if send(fd, &command, 0) == Some(6)
                && recv(fd, &mut reply, 0) == Some(9)
                && reply[0..2] == [0x02, 0x00]
                && reply[6..8] == [0x05, 0x00]
            {
                Some(reply[8])
            } else {
                None
            }
        };
        if status(other) != Some(0x14) {
            return Err("SET_POWERED on an untrusted socket must be PERMISSION_DENIED");
        }
        if status(trusted) != Some(0x0d) {
            return Err("SET_POWERED on a trusted socket must reach its parameter check");
        }

        // NEW_LINK_KEY, then INDEX_ADDED.
        let key = [0x09u8, 0x00, 0xfe, 0xff, 0x01, 0x00, 0x00];
        let added = [0x04u8, 0x00, 0xfe, 0xff, 0x00, 0x00];
        narf_filesystem::bluetooth::publish_mgmt_event(&key);
        narf_filesystem::bluetooth::publish_mgmt_event(&added);
        let mut event = [0u8; 16];
        if recv(other, &mut event, 0) != Some(6) || event[..6] != added {
            return Err("an untrusted socket must get INDEX_ADDED and no key");
        }
        if recv(other, &mut event, 0) != Some(EAGAIN) {
            return Err("an untrusted socket got more than INDEX_ADDED");
        }
        if recv(trusted, &mut event, 0) != Some(7) || event[..7] != key {
            return Err("a trusted socket must get NEW_LINK_KEY");
        }
        if recv(trusted, &mut event, 0) != Some(6) || event[..6] != added {
            return Err("a trusted socket must get INDEX_ADDED");
        }
        close(trusted);
        close(other);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_mgmt_trust
);

/// NEW_SETTINGS, as [`setting_changed`] publishes it.
const NEW_SETTINGS: [u8; 10] = [0x06, 0x00, 0xfe, 0xff, 0x04, 0x00, 1, 0, 0, 0];

/// A mgmt handler whose every command changes a setting. It answers with a
/// Command Complete that has the number of the socket in it. A command
/// without parameters fails its write().
fn setting_changed(
    command: &[u8],
    _trusted: bool,
    from: narf_filesystem::bluetooth::MgmtSocket,
) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, narf_filesystem::FsError> {
    use narf_filesystem::bluetooth::{publish_mgmt_frame, MgmtAudience};
    if command.len() == 6 {
        return Err(narf_filesystem::FsError::AlreadyExists);
    }
    publish_mgmt_frame(&NEW_SETTINGS, MgmtAudience::AllBut(from));
    let mut reply = alloc::vec![0x01, 0x00, 0xfe, 0xff, 0x0b, 0x00, 0x09, 0x00, 0x00];
    reply.extend_from_slice(&from.0.to_le_bytes());
    Ok(alloc::vec![reply])
}

/// A mgmt socket reads of what it has changed in the answer to its command
/// and in no event, which the other sockets get. The late end of a command
/// goes to its own socket alone, trusted or not (Linux `mgmt_event` with
/// `skip_sk`, `mgmt_cmd_complete`).
fn smoke_abi_socket_bluetooth_mgmt_asker() -> TestResult {
    use narf_filesystem::bluetooth::{
        install_mgmt_handler, publish_mgmt_frame, MgmtAudience, MgmtSocket,
    };

    let previous = install_mgmt_handler(setting_changed);
    let result = with_setup(|| {
        hold_only(&[crate::handlers::CAP_NET_ADMIN]);
        let (asker, asker_bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        let (other, other_bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        if asker_bound != Some(0) || other_bound != Some(0) {
            return Err("bind to the mgmt control channel must succeed");
        }
        let command = [0x09u8, 0x00, 0xfe, 0xff, 0x01, 0x00, 0x01];
        let mut frame = [0u8; 24];
        if send(asker, &command, 0) != Some(7)
            || recv(asker, &mut frame, 0) != Some(17)
            || frame[..2] != [0x01, 0x00]
        {
            return Err("the asker must get the answer to its command first");
        }
        let mut number = [0u8; 8];
        number.copy_from_slice(&frame[9..17]);
        let from = MgmtSocket(u64::from_le_bytes(number));
        if recv(asker, &mut frame, 0) != Some(EAGAIN) {
            return Err("the asker must not get the event for its own change");
        }
        if recv(other, &mut frame, 0) != Some(10) || frame[..10] != NEW_SETTINGS {
            return Err("the other socket must get the event");
        }
        if send(asker, &command[..6], 0) != Some(EEXIST)
            || recv(asker, &mut frame, 0) != Some(EAGAIN)
        {
            return Err("a command must fail its write() with what the stack says, unanswered");
        }
        let late = [0x01u8, 0x00, 0xfe, 0xff, 0x03, 0x00, 0x14, 0x00, 0x00];
        publish_mgmt_frame(&late, MgmtAudience::Only(from));
        if recv(other, &mut frame, 0) != Some(EAGAIN) {
            return Err("the end of a command must go to its own socket alone");
        }
        if recv(asker, &mut frame, 0) != Some(9) || frame[..9] != late {
            return Err("the asker must get the late end of its command");
        }
        close(asker);
        close(other);
        Ok(())
    });
    if let Some(previous) = previous {
        install_mgmt_handler(previous);
    }
    result
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_mgmt_asker
);

/// A mgmt handler that answers every command with SUCCESS.
fn command_done(
    command: &[u8],
    _trusted: bool,
    _from: narf_filesystem::bluetooth::MgmtSocket,
) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, narf_filesystem::FsError> {
    let reply = [
        0x01, 0x00, 0x00, 0x00, 0x03, 0x00, command[0], command[1], 0x00,
    ];
    Ok(alloc::vec![reply.to_vec()])
}

/// A mgmt socket that has used READ_EXT_INFO gets EXT_INFO_CHANGED, and no
/// CLASS_OF_DEV_CHANGED or LOCAL_NAME_CHANGED any more; for the others it is
/// the other way round (Linux `read_ext_controller_info`).
fn smoke_abi_socket_bluetooth_mgmt_ext_info() -> TestResult {
    use narf_filesystem::bluetooth::{install_mgmt_handler, publish_mgmt_event};

    let previous = install_mgmt_handler(command_done);
    let result = with_setup(|| {
        hold_only(&[crate::handlers::CAP_NET_ADMIN]);
        let (reader, reader_bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        let (other, other_bound) = hci_bound(HCI_DEV_NONE, HCI_CHANNEL_CONTROL)?;
        if reader_bound != Some(0) || other_bound != Some(0) {
            return Err("bind to the mgmt control channel must succeed");
        }
        let mut frame = [0u8; 24];
        if send(reader, &[0x42u8, 0x00, 0x00, 0x00, 0x00, 0x00], 0) != Some(6)
            || recv(reader, &mut frame, 0) != Some(9)
        {
            return Err("READ_EXT_INFO must be answered");
        }
        // Class, name, extended information, settings.
        for event in [0x07u8, 0x08, 0x25, 0x06] {
            publish_mgmt_event(&[event, 0x00, 0x00, 0x00, 0x00, 0x00]);
        }
        for (socket, expected) in [(reader, [0x25u8, 0x06, 0]), (other, [0x07, 0x08, 0x06])] {
            for event in expected {
                let got = recv(socket, &mut frame, 0);
                let right = match event {
                    0 => got == Some(EAGAIN),
                    _ => got == Some(6) && frame[0] == event,
                };
                if !right {
                    return Err("the events must follow whether READ_EXT_INFO was used");
                }
            }
        }
        close(reader);
        close(other);
        Ok(())
    });
    if let Some(previous) = previous {
        install_mgmt_handler(previous);
    }
    result
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_mgmt_ext_info
);

/// `bt_sock_create`: outside the initial network namespace the family is
/// EAFNOSUPPORT, before the protocol is looked at.
#[cfg(feature = "container")]
fn smoke_abi_socket_bluetooth_needs_initial_netns() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    with_setup(|| {
        close(open(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)?);
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        // HCI, L2CAP, a protocol past BT_MAX_PROTO.
        for (kind, proto) in [(SOCK_RAW, BTPROTO_HCI), (SOCK_SEQPACKET, 0), (SOCK_RAW, 99)] {
            if sys(Syscall::SocketOpen, a2(AF_BLUETOOTH, kind, proto)) != Some(EAFNOSUPPORT) {
                return Err("AF_BLUETOOTH in a new network namespace must be EAFNOSUPPORT");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_needs_initial_netns
);

/// L2CAP/RFCOMM/SCO protocol-family surface: per-protocol socket-type rules
/// (ESOCKTNOSUPPORT), sockaddr bind, and a hardware-gated connect that fails.
fn smoke_abi_socket_bluetooth_conn_family() -> TestResult {
    with_setup(|| {
        // L2CAP (proto 0) accepts SOCK_SEQPACKET.
        let l2 = open(AF_BLUETOOTH, SOCK_SEQPACKET, 0)?;
        // RFCOMM (proto 3) requires SOCK_STREAM.
        if sys(Syscall::SocketOpen, a2(AF_BLUETOOTH, SOCK_SEQPACKET, 3)) != Some(ESOCKTNOSUPPORT) {
            return Err("RFCOMM non-STREAM must be ESOCKTNOSUPPORT");
        }
        let rc = open(AF_BLUETOOTH, SOCK_STREAM, 3)?;
        // SCO (proto 2) requires SOCK_SEQPACKET.
        if sys(Syscall::SocketOpen, a2(AF_BLUETOOTH, SOCK_STREAM, 2)) != Some(ESOCKTNOSUPPORT) {
            return Err("SCO non-SEQPACKET must be ESOCKTNOSUPPORT");
        }
        let sco = open(AF_BLUETOOTH, SOCK_SEQPACKET, 2)?;
        // bind a sockaddr_l2 (family + psm + bdaddr + cid + bdaddr_type = 13).
        let mut addr = [0u8; 13];
        addr[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
        addr[2..4].copy_from_slice(&0x1001u16.to_le_bytes()); // l2_psm
        if bind(l2, &addr) != Some(0) {
            return Err("L2CAP bind failed");
        }
        // connect needs a controller + reachable peer: it must fail here.
        if connect(l2, &addr).is_none_or(|r| r >= 0) {
            return Err("hardware-gated L2CAP connect should fail");
        }
        close(l2);
        close(rc);
        close(sco);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bluetooth_conn_family
);

/// `inet_create`: SOCK_RAW without CAP_NET_RAW → EPERM (after the protocol
/// lookup, so a bad protocol is still EPROTONOSUPPORT).
/// `__inet_bind`: a port below 1024 without CAP_NET_BIND_SERVICE → EACCES.
fn smoke_abi_socket_errno_unprivileged_raw_and_low_port() -> TestResult {
    with_setup(|| {
        let tcp = open(AF_INET, SOCK_STREAM, 0)?;
        drop_to_unprivileged_uid()?;
        if sys(Syscall::SocketOpen, a2(AF_INET, SOCK_RAW, IPPROTO_ICMP)) != Some(EPERM) {
            return Err("SOCK_RAW without CAP_NET_RAW must be EPERM");
        }
        if sys(Syscall::SocketOpen, a2(AF_INET, SOCK_RAW, 0)) != Some(EPROTONOSUPPORT_ERR) {
            return Err("the protocol lookup must precede the CAP_NET_RAW check");
        }
        if bind(tcp, &sin(AF_INET, LOOPBACK, 80)) != Some(EACCES_ERR) {
            return Err("binding port 80 without CAP_NET_BIND_SERVICE must be EACCES");
        }
        if bind(tcp, &sin(AF_INET, LOOPBACK, 31001)) != Some(0) {
            return Err("an unprivileged bind to a high port must succeed");
        }
        close(tcp);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_unprivileged_raw_and_low_port
);

// ─────────────────────────── socketpair(2) ───────────────────────────

/// `net/socket.c::__sys_socketpair` stores the descriptors to `usockvec`
/// (EFAULT) BEFORE `sock_create` runs, so a bad `sv` beats every family /
/// type / protocol error; then `sock_create`'s own checks apply, and only a
/// family without ->socketpair reaches EOPNOTSUPP.
fn smoke_abi_socket_errno_socketpair_order() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        let svp = sv.as_mut_ptr() as u64;
        if sys(Syscall::SocketPair, a3(9999, SOCK_STREAM, 0, BAD_USER_PTR)) != Some(EFAULT) {
            return Err("a faulting sv must be EFAULT before the family check");
        }
        if sys(
            Syscall::SocketPair,
            a3(AF_INET, SOCK_STREAM, 0, BAD_USER_PTR),
        ) != Some(EFAULT)
        {
            return Err("a faulting sv must be EFAULT before EOPNOTSUPP");
        }
        if sys(Syscall::SocketPair, a3(AF_INET, 12, 0, svp)) != Some(EINVAL) {
            return Err("socketpair type >= SOCK_MAX must be EINVAL");
        }
        const SOCK_RDM: u64 = 4;
        if sys(Syscall::SocketPair, a3(AF_INET, SOCK_RDM, 0, svp)) != Some(ESOCKTNOSUPPORT_ERR) {
            return Err("socketpair(AF_INET, RDM) must fail inet_create first");
        }
        if sys(Syscall::SocketPair, a3(AF_UNIX, SOCK_STREAM, 2, svp)) != Some(EPROTONOSUPPORT_ERR) {
            return Err("socketpair(AF_UNIX) with a foreign protocol must be EPROTONOSUPPORT");
        }
        if sys(Syscall::SocketPair, a3(AF_UNIX, SOCK_RAW, 0, svp)) != Some(0) {
            return Err("socketpair(AF_UNIX, SOCK_RAW) must succeed as a datagram pair");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_socketpair_order
);

// ────────────────────────────── bind(2) ──────────────────────────────

/// `net/ipv4/af_inet.c::__inet_bind` on a TCP socket, after the addrlen /
/// family checks: an address no interface owns → EADDRNOTAVAIL (before the
/// already-bound EINVAL), unless IP_FREEBIND is set — for UDP too.
fn smoke_abi_socket_errno_bind_inet_validation_order() -> TestResult {
    with_setup(|| {
        let fd = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(fd, &sin(AF_INET, NONLOCAL, 31002)) != Some(EADDRNOTAVAIL_ERR) {
            return Err("a TCP bind to a non-local address must be EADDRNOTAVAIL");
        }
        if bind(fd, &sin(AF_INET, LOOPBACK, 31002)) != Some(0) {
            return Err("a valid loopback bind must succeed");
        }
        if bind(fd, &sin(AF_INET, NONLOCAL, 31102)) != Some(EADDRNOTAVAIL_ERR) {
            return Err("EADDRNOTAVAIL must precede the already-bound EINVAL");
        }
        if bind(fd, &sin(AF_INET, LOOPBACK, 31102)) != Some(EINVAL) {
            return Err("a second TCP bind must be EINVAL");
        }
        close(fd);
        for (kind, port) in [(SOCK_STREAM, 31302u16), (SOCK_DGRAM, 31303u16)] {
            let free = open(AF_INET, kind, 0)?;
            if set_int(free, IPPROTO_IP, IP_FREEBIND, 1) != Some(0)
                || bind(free, &sin(AF_INET, NONLOCAL, port)) != Some(0)
            {
                return Err("IP_FREEBIND must permit a non-local bind");
            }
            close(free);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bind_inet_validation_order
);

/// `inet_csk_get_port` / `inet_bind_conflict`: a TCP port stays reserved from
/// bind(2) whether or not the owner listens, a wildcard bind conflicts with
/// a specific one, and SO_REUSEADDR on both sides shares the port only while
/// the holder is not listening.
fn smoke_abi_socket_errno_bind_tcp_port_conflicts() -> TestResult {
    with_setup(|| {
        let port = 31010;
        let a = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(a, &sin(AF_INET, LOOPBACK, port)) != Some(0) {
            return Err("first bind failed");
        }
        let b = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(b, &sin(AF_INET, LOOPBACK, port)) != Some(EADDRINUSE_ERR) {
            return Err("a second bind of a bound (not listening) port must be EADDRINUSE");
        }
        if bind(b, &sin(AF_INET, 0, port)) != Some(EADDRINUSE_ERR) {
            return Err("a wildcard bind must conflict with a specific one");
        }
        close(a);
        close(b);

        let port = 31011;
        let a = open(AF_INET, SOCK_STREAM, 0)?;
        let b = open(AF_INET, SOCK_STREAM, 0)?;
        let c = open(AF_INET, SOCK_STREAM, 0)?;
        for fd in [a, b, c] {
            if set_int(fd, SOL_SOCKET, SO_REUSEADDR, 1) != Some(0) {
                return Err("SO_REUSEADDR set failed");
            }
        }
        if bind(a, &sin(AF_INET, LOOPBACK, port)) != Some(0)
            || bind(b, &sin(AF_INET, LOOPBACK, port)) != Some(0)
        {
            return Err("SO_REUSEADDR on both non-listening sockets must share the port");
        }
        if listen(a) != Some(0) {
            return Err("listen failed");
        }
        if bind(c, &sin(AF_INET, LOOPBACK, port)) != Some(EADDRINUSE_ERR) {
            return Err("SO_REUSEADDR must not share a port with a listener");
        }
        close(a);
        close(b);
        close(c);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bind_tcp_port_conflicts
);

/// `inet_csk_listen_start` asks `get_port` again: of two sockets that share a
/// port with SO_REUSEADDR only one listens at a time. The other stays bound
/// and may listen after the first is closed. A listener may call listen(2)
/// again. AF_INET and AF_INET6.
fn smoke_abi_socket_errno_listen_checks_the_port_again() -> TestResult {
    with_setup(|| {
        let v4 = [sin(AF_INET, LOOPBACK, 31012), sin(AF_INET, 0, 31012)];
        let v6 = [sin6(AF_INET6, 31015, false), sin6(AF_INET6, 31015, true)];
        for (family, local, any) in [
            (AF_INET, &v4[0][..], &v4[1][..]),
            (AF_INET6, &v6[0][..], &v6[1][..]),
        ] {
            let first = open(family, SOCK_STREAM, 0)?;
            let service = open(family, SOCK_STREAM, 0)?;
            for (fd, addr) in [(first, local), (service, any)] {
                if set_int(fd, SOL_SOCKET, SO_REUSEADDR, 1) != Some(0) || bind(fd, addr) != Some(0)
                {
                    return Err("SO_REUSEADDR on both sockets must share the port");
                }
            }
            if listen(service) != Some(0) || listen(service) != Some(0) {
                return Err("listen failed, or did when the socket listened already");
            }
            if listen(first) != Some(EADDRINUSE_ERR) {
                return Err("a second listener of a port with SO_REUSEADDR must be EADDRINUSE");
            }
            let client = open(family, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
            let _ = connect(client, local);
            match sys(Syscall::SocketAccept4, a3(service, 0, 0, SOCK_NONBLOCK)) {
                Some(fd) if fd >= 0 => close(fd as u64),
                _ => return Err("the connection did not go to the socket that listens"),
            }
            close(client);
            close(service);
            if listen(first) != Some(0) {
                return Err("a bound socket could not listen after the other was closed");
            }
            close(first);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_listen_checks_the_port_again
);

/// `sk_acceptq_is_full`: a listener takes one connection more than its backlog
/// over loopback, and the next one when there is room again. AF_INET and
/// AF_INET6.
fn smoke_abi_socket_errno_backlog_limits_loopback_connects() -> TestResult {
    with_setup(|| {
        let v4 = sin(AF_INET, LOOPBACK, 31018);
        let v6 = sin6(AF_INET6, 31019, false);
        for (family, addr) in [(AF_INET, &v4[..]), (AF_INET6, &v6[..])] {
            let service = open(family, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
            if bind(service, addr) != Some(0)
                || sys(Syscall::SocketListen, a1(service, 1)) != Some(0)
            {
                return Err("bind or listen failed");
            }
            let mut clients = [0u64; 3];
            for client in &mut clients {
                *client = open(family, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
            }
            if connect(clients[0], addr) != Some(0) || connect(clients[1], addr) != Some(0) {
                return Err("a connection within the backlog was refused");
            }
            if connect(clients[2], addr) != Some(EINPROGRESS_ERR) {
                return Err("a full accept queue did not keep a connection waiting");
            }
            match sys(Syscall::SocketAccept4, a3(service, 0, 0, SOCK_NONBLOCK)) {
                Some(fd) if fd >= 0 => close(fd as u64),
                _ => return Err("accept failed"),
            }
            // It goes on with the next SYN; another one has room at once.
            if connect(clients[2], addr) != Some(EALREADY_ERR) {
                return Err("a connect that waits is not in progress any more");
            }
            close(clients[2]);
            clients[2] = open(family, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
            if connect(clients[2], addr) != Some(0) {
                return Err("a connect after an accept found no room");
            }
            for fd in clients {
                close(fd);
            }
            close(service);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_backlog_limits_loopback_connects
);

/// `inet_bind_conflict` reads SO_REUSEADDR of both sockets as it is at the
/// time, whatever it was when the first one bound the port.
fn smoke_abi_socket_errno_reuseaddr_counts_after_the_bind() -> TestResult {
    with_setup(|| {
        let v4 = sin(AF_INET, LOOPBACK, 31016);
        let v6 = sin6(AF_INET6, 31017, false);
        for (family, addr) in [(AF_INET, &v4[..]), (AF_INET6, &v6[..])] {
            let holder = open(family, SOCK_STREAM, 0)?;
            let other = open(family, SOCK_STREAM, 0)?;
            if bind(holder, addr) != Some(0)
                || set_int(other, SOL_SOCKET, SO_REUSEADDR, 1) != Some(0)
            {
                return Err("bind or SO_REUSEADDR failed");
            }
            if bind(other, addr) != Some(EADDRINUSE_ERR) {
                return Err("SO_REUSEADDR of one socket only must not share the port");
            }
            if set_int(holder, SOL_SOCKET, SO_REUSEADDR, 1) != Some(0)
                || bind(other, addr) != Some(0)
            {
                return Err("SO_REUSEADDR set after the bind did not count");
            }
            let late = open(family, SOCK_STREAM, 0)?;
            if set_int(late, SOL_SOCKET, SO_REUSEADDR, 1) != Some(0)
                || set_int(holder, SOL_SOCKET, SO_REUSEADDR, 0) != Some(0)
                || bind(late, addr) != Some(EADDRINUSE_ERR)
            {
                return Err("SO_REUSEADDR cleared after the bind still counted");
            }
            for fd in [holder, other, late] {
                close(fd);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_reuseaddr_counts_after_the_bind
);

/// `inet_bind_conflict`: SO_REUSEPORT shares a TCP port between the sockets of
/// one user (`uid_eq(uid, sk_uid(sk2))`), for AF_INET and AF_INET6.
fn smoke_abi_socket_errno_reuseport_is_for_one_user() -> TestResult {
    with_setup(|| {
        let v4 = sin(AF_INET, LOOPBACK, 31013);
        let v6 = sin6(AF_INET6, 31014, false);
        for (family, addr) in [(AF_INET, &v4[..]), (AF_INET6, &v6[..])] {
            // `sk_uid` is the file system uid of who made the socket.
            let made_by = |uid: u64| -> Result<u64, &'static str> {
                let _ = sys(Syscall::Setfsuid, a0(uid));
                let fd = open(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
                let _ = sys(Syscall::Setfsuid, a0(0));
                let fd = fd?;
                if set_int(fd, SOL_SOCKET, SO_REUSEPORT, 1) != Some(0) {
                    return Err("SO_REUSEPORT set failed");
                }
                Ok(fd)
            };
            let (service, other, same) = (made_by(1000)?, made_by(1001)?, made_by(1000)?);
            if bind(service, addr) != Some(0) || listen(service) != Some(0) {
                return Err("the first bind and listen failed");
            }
            if bind(other, addr) != Some(EADDRINUSE_ERR) {
                return Err("another user's socket joined an SO_REUSEPORT group");
            }
            if bind(same, addr) != Some(0) || listen(same) != Some(0) {
                return Err("the same user's socket could not join an SO_REUSEPORT group");
            }
            // `reuseport_select_sock`: both get connections, one time or other.
            let mut accepted = [0u32; 2];
            for _ in 0..40 {
                let client = open(family, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
                let _ = connect(client, addr);
                for (count, fd) in accepted.iter_mut().zip([service, same]) {
                    let new = sys(Syscall::SocketAccept4, a3(fd, 0, 0, SOCK_NONBLOCK));
                    if let Some(new) = new.filter(|new| *new >= 0) {
                        *count += 1;
                        close(new as u64);
                    }
                }
                close(client);
            }
            if accepted[0] == 0 || accepted[1] == 0 || accepted[0] + accepted[1] != 40 {
                return Err("an SO_REUSEPORT group does not share the connections");
            }
            for fd in [service, other, same] {
                close(fd);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_reuseport_is_for_one_user
);

/// `inet_csk_get_port` with snum == 0 (TCP): port 0 selects a distinct
/// ephemeral port per socket instead of literally binding port 0 (which made
/// the second wildcard bind EADDRINUSE).
fn smoke_abi_socket_errno_bind_port_zero_is_ephemeral() -> TestResult {
    with_setup(|| {
        {
            let a = open(AF_INET, SOCK_STREAM, 0)?;
            let b = open(AF_INET, SOCK_STREAM, 0)?;
            if bind(a, &sin(AF_INET, LOOPBACK, 0)) != Some(0)
                || bind(b, &sin(AF_INET, LOOPBACK, 0)) != Some(0)
            {
                return Err("two port-0 binds must both succeed");
            }
            let (pa, pb) = (local_port(a)?, local_port(b)?);
            if pa == 0 || pb == 0 || pa == pb {
                return Err("port-0 binds must report distinct non-zero ports");
            }
            close(a);
            close(b);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bind_port_zero_is_ephemeral
);

/// `net/unix/af_unix.c::unix_bind_bsd`: `vfs_mknod` runs before the
/// already-bound test and an existing name is EEXIST → EADDRINUSE — even for
/// an already-bound socket — while a fresh name on a bound socket is EINVAL.
/// `unix_validate_addr`: a sun_path longer than 108 bytes is EINVAL.
fn smoke_abi_socket_errno_bind_unix_existing_path() -> TestResult {
    with_memfs("/ue", "ue", &[], || {
        let a = open(AF_UNIX, SOCK_STREAM, 0)?;
        let (addr, alen) = unix_addr(b"/ue/sock");
        if sys(Syscall::SocketBind, a2(a, addr.as_ptr() as u64, alen)) != Some(0) {
            return Err("first pathname bind failed");
        }
        close(a); // the node outlives the socket, exactly as on Linux
        let b = open(AF_UNIX, SOCK_DGRAM, 0)?;
        if sys(Syscall::SocketBind, a2(b, addr.as_ptr() as u64, alen)) != Some(EADDRINUSE_ERR) {
            return Err("binding an existing pathname must be EADDRINUSE");
        }
        let (fresh, flen) = unix_addr(b"/ue/other");
        if sys(Syscall::SocketBind, a2(b, fresh.as_ptr() as u64, flen)) != Some(0) {
            return Err("binding a fresh pathname failed");
        }
        if sys(Syscall::SocketBind, a2(b, addr.as_ptr() as u64, alen)) != Some(EADDRINUSE_ERR) {
            return Err("an existing pathname is EADDRINUSE even on a bound socket");
        }
        let (third, tlen) = unix_addr(b"/ue/third");
        if sys(Syscall::SocketBind, a2(b, third.as_ptr() as u64, tlen)) != Some(EINVAL) {
            return Err("a fresh pathname on a bound socket must be EINVAL");
        }
        let c = open(AF_UNIX, SOCK_STREAM, 0)?;
        let long = [b'x'; 109];
        let (laddr, llen) = unix_addr(&long);
        if sys(Syscall::SocketBind, a2(c, laddr.as_ptr() as u64, llen)) != Some(EINVAL) {
            return Err("a sun_path over 108 bytes must be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bind_unix_existing_path
);

/// sysklogd binds a full sockaddr_un, then chmods its NUL-terminated path.
/// Linux unix_mkname_bsd ignores the unused bytes after the first NUL.
fn smoke_abi_socket_bind_unix_padded_path() -> TestResult {
    with_memfs("/pad", "pad", &[], || {
        let path = c"/pad/log";
        let (mut padded, used) = unix_addr(path.to_bytes_with_nul());
        padded[used as usize..110].fill(0xff);
        let server = open(AF_UNIX, SOCK_DGRAM, 0)?;
        if bind(server, &padded[..110]) != Some(0)
            || call_chmod(path.as_ptr() as u64, 0o660) != Some(0)
        {
            return Err("bind with non-UTF-8 padding did not create the socket at its pathname");
        }
        let client = open(AF_UNIX, SOCK_DGRAM, 0)?;
        if connect(client, &padded[..used as usize]) != Some(0) {
            return Err("a client using the short address did not find the socket");
        }
        close(client);
        close(server);
        padded[used as usize..110].fill(b'x');
        let second = open(AF_UNIX, SOCK_DGRAM, 0)?;
        if bind(second, &padded[..110]) != Some(EADDRINUSE_ERR) {
            return Err("printable address padding hid the existing socket inode");
        }
        close(second);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_bind_unix_padded_path
);

/// systemd's `socket_address_listen` + `socket_apply_socket_options`
/// (v261, src/shared/socket-label.c / src/core/socket.c) for a user unit like
/// `pipewire.socket` — two `ListenStream=` paths, the second named with the
/// first as its prefix, and `Priority=6`. Every step succeeds on Linux; the
/// fatal ones are socket, SO_REUSEADDR, the umask(~SocketMode) bind and
/// listen(SOMAXCONN). On NARF the unit failed ("Failed to listen on PipeWire
/// Multimedia System Sockets"), so PipeWire never started.
fn smoke_abi_socket_errno_systemd_listen_stream_sequence() -> TestResult {
    const SOCK_NONBLOCK: u64 = 0o4000;
    const SOCK_CLOEXEC: u64 = 0o2000000;
    const SO_REUSEADDR: u64 = 2;
    const SO_PRIORITY: u64 = 12;
    const SO_PASSRIGHTS: u64 = 83;
    with_memfs("/rt", "rt", &[], || {
        let old = call(Syscall::Umask.raw(), a0(0o111)).ok_or("umask failed")?;
        let mut outcome = Ok(());
        for path in [&b"/rt/pipewire-0"[..], &b"/rt/pipewire-0-manager"[..]] {
            let fd = match sys(
                Syscall::SocketOpen,
                a2(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => {
                    outcome = Err("socket(AF_UNIX, STREAM|NONBLOCK|CLOEXEC) failed");
                    break;
                }
            };
            if setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &1i32.to_ne_bytes()) != Some(0) {
                outcome = Err("SO_REUSEADDR on an AF_UNIX stream socket failed");
                break;
            }
            let (addr, alen) = unix_addr(path);
            if sys(Syscall::SocketBind, a2(fd, addr.as_ptr() as u64, alen)) != Some(0) {
                outcome = Err("bind of a ListenStream= path failed");
                break;
            }
            if sys(Syscall::SocketListen, a1(fd, 4096)) != Some(0) {
                outcome = Err("listen(fd, SOMAXCONN) failed");
                break;
            }
            if setsockopt(fd, SOL_SOCKET, SO_PASSRIGHTS, &0i32.to_ne_bytes()) != Some(0) {
                outcome = Err("SO_PASSRIGHTS=0 failed");
                break;
            }
            if setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &6i32.to_ne_bytes()) != Some(0) {
                outcome = Err("SO_PRIORITY=6 failed");
                break;
            }
        }
        let _ = call(Syscall::Umask.raw(), a0(old as u64));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_systemd_listen_stream_sequence
);

/// A socket-activated service recognises the listening socket systemd passed
/// it by checking it the way PipeWire's `is_socket_unix()` does
/// (src/modules/network-utils.h; libsystemd's `sd_is_socket_unix` is the same
/// shape): SO_TYPE, SO_ACCEPTCONN, then getsockname() must name the bound
/// path with a length that INCLUDES its terminating NUL
/// (`len >= offsetof(sun_path) + strlen(path) + 1`). Linux guarantees that:
/// `unix_bind_bsd` -> `unix_mkname_bsd` stores a pathname address as
/// `offsetof + strlen + 1` however the caller sized it. pipewire-pulse
/// failed this check, so it ignored the inherited
/// `/run/user/<uid>/pulse/native`, tried to bind the path itself ("socket ...
/// is in use"), exited, and systemd stopped it ("start-limit-hit"): no
/// PulseAudio server, a muted Plasma volume icon.
fn smoke_abi_socket_errno_unix_listener_is_recognisable_after_activation() -> TestResult {
    const SO_TYPE: u64 = 3;
    with_memfs("/act", "act", &[], || {
        // Bound with the NUL counted (systemd's sockaddr_un_set_path) and
        // without it (a caller passing offsetof + strlen): Linux reports the
        // same address for both.
        for (path, count_nul) in [(&b"/act/native"[..], true), (&b"/act/other"[..], false)] {
            let fd = open(AF_UNIX, SOCK_STREAM, 0)?;
            let (addr, alen) = unix_addr(path);
            let alen = if count_nul { alen + 1 } else { alen };
            if sys(Syscall::SocketBind, a2(fd, addr.as_ptr() as u64, alen)) != Some(0) {
                return Err("bind failed");
            }
            if listen(fd) != Some(0) {
                return Err("listen failed");
            }
            let mut val = [0u8; 4];
            if getsockopt(fd, SOL_SOCKET, SO_TYPE, &mut val).0 != Some(0)
                || i32::from_ne_bytes(val) != SOCK_STREAM as i32
            {
                return Err("SO_TYPE of a listening AF_UNIX stream socket must be SOCK_STREAM");
            }
            if getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &mut val).0 != Some(0)
                || i32::from_ne_bytes(val) != 1
            {
                return Err("SO_ACCEPTCONN of a listening socket must be 1");
            }
            let (r, len, out) = get_name(fd, false);
            if r != Some(0) || u16::from_ne_bytes([out[0], out[1]]) != AF_UNIX as u16 {
                return Err("getsockname of a bound AF_UNIX socket must report AF_UNIX");
            }
            if (len as usize) < 2 + path.len() + 1 {
                return Err("getsockname length must include the path's terminating NUL");
            }
            if &out[2..2 + path.len()] != path || out[2 + path.len()] != 0 {
                return Err("getsockname must return the bound path, NUL-terminated");
            }
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_unix_listener_is_recognisable_after_activation
);

/// SCO sockets as `net/bluetooth/sco.c` defines them, in the sequence
/// PipeWire's HFP/HSP backend uses to listen for headset audio
/// (`sco_listen` in spa/plugins/bluez5/backend-native.c): socket, bind to
/// BDADDR_ANY, `setsockopt(SOL_BLUETOOTH, BT_DEFER_SETUP, 1)`, listen. NARF
/// had no SCO socket options at all — every one was ENOPROTOOPT — and
/// refused `listen` with EOPNOTSUPP. Linux needs no controller for any of
/// that; only the options that route to one (BT_VOICE, BT_CODEC) answer
/// EBADFD without a controller that is up, and the kernel-test image has
/// none.
fn smoke_abi_socket_errno_bluetooth_sco_listen_and_options() -> TestResult {
    const BTPROTO_SCO: u64 = 2;
    const SOL_BLUETOOTH: u64 = 274;
    const SOL_SCO: u64 = 17;
    const SCO_OPTIONS: u64 = 1;
    const BT_DEFER_SETUP: u64 = 7;
    const BT_VOICE: u64 = 11;
    const BT_PKT_STATUS: u64 = 16;
    const SOCK_NONBLOCK: u64 = 0o4000;
    with_setup(|| {
        let fd = open(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_NONBLOCK, BTPROTO_SCO)?;
        let one = 1u32.to_ne_bytes();
        // BT_DEFER_SETUP needs BT_BOUND or BT_LISTEN.
        if setsockopt(fd, SOL_BLUETOOTH, BT_DEFER_SETUP, &one) != Some(EINVAL) {
            return Err("BT_DEFER_SETUP on an unbound SCO socket must be EINVAL");
        }
        // struct sockaddr_sco { sa_family_t; bdaddr_t } bound to BDADDR_ANY.
        let mut sco = [0u8; 8];
        sco[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_ne_bytes());
        if bind(fd, &sco) != Some(0) {
            return Err("binding an SCO socket to BDADDR_ANY must succeed");
        }
        if bind(fd, &sco) != Some(EBADFD) {
            return Err("binding an already-bound SCO socket must be EBADFD");
        }
        if setsockopt(fd, SOL_BLUETOOTH, BT_DEFER_SETUP, &one[..2]) != Some(EINVAL) {
            return Err("a value shorter than the option must be EINVAL");
        }
        if setsockopt(fd, SOL_BLUETOOTH, BT_DEFER_SETUP, &one) != Some(0) {
            return Err("BT_DEFER_SETUP on a bound SCO socket must succeed");
        }
        let mut val = [0u8; 4];
        if getsockopt(fd, SOL_BLUETOOTH, BT_DEFER_SETUP, &mut val).0 != Some(0)
            || u32::from_ne_bytes(val) != 1
        {
            return Err("BT_DEFER_SETUP must read back as set");
        }
        if setsockopt(fd, SOL_BLUETOOTH, BT_PKT_STATUS, &one) != Some(0) {
            return Err("BT_PKT_STATUS must be settable in any state");
        }
        let mut voice = [0u8; 2];
        if getsockopt(fd, SOL_BLUETOOTH, BT_VOICE, &mut voice).0 != Some(0)
            || u16::from_ne_bytes(voice) != 0x0060
        {
            return Err("BT_VOICE must start as BT_VOICE_CVSD_16BIT");
        }
        if setsockopt(fd, SOL_BLUETOOTH, BT_VOICE, &0x0003u16.to_ne_bytes()) != Some(EBADFD) {
            return Err("BT_VOICE with no controller up must be EBADFD (hci_get_route)");
        }
        if setsockopt(fd, SOL_BLUETOOTH, 0x7f, &one) != Some(ENOPROTOOPT) {
            return Err("an unknown SCO option must be ENOPROTOOPT");
        }
        if getsockopt(fd, SOL_SCO, SCO_OPTIONS, &mut val).0 != Some(ENOTCONN) {
            return Err("SCO_OPTIONS on an unconnected socket must be ENOTCONN");
        }
        // Accept needs a listener; listen needs no controller.
        if sys(Syscall::SocketAccept, a2(fd, 0, 0)) != Some(EBADFD) {
            return Err("accept on a non-listening SCO socket must be EBADFD");
        }
        if listen(fd) != Some(0) {
            return Err("listen on a bound SCO socket must succeed");
        }
        if sys(Syscall::SocketAccept, a2(fd, 0, 0)) != Some(EAGAIN) {
            return Err(
                "accept on a non-blocking SCO listener with nothing pending must be EAGAIN",
            );
        }
        // A second listener on the same local address.
        let other = open(AF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_SCO)?;
        let r = (|| {
            if bind(other, &sco) != Some(0) {
                return Err("binding a second SCO socket failed");
            }
            if listen(other) != Some(EADDRINUSE_ERR) {
                return Err("a second SCO listener on the same address must be EADDRINUSE");
            }
            Ok(())
        })();
        close(other);
        close(fd);
        r
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bluetooth_sco_listen_and_options
);

/// `net/ipv6/af_inet6.c::inet6_bind_sk` / `__inet6_bind`: addrlen <
/// SIN6_LEN_RFC2133 → EINVAL, then a foreign family → EAFNOSUPPORT.
fn smoke_abi_socket_errno_bind_inet6_validation() -> TestResult {
    with_setup(|| {
        let fd = open(AF_INET6, SOCK_STREAM, 0)?;
        let full = sin6(AF_INET6, 31020, false);
        if bind(fd, &full[..16]) != Some(EINVAL) {
            return Err("a 16-byte sockaddr_in6 must be EINVAL");
        }
        if bind(fd, &sin6(AF_INET, 31020, false)) != Some(EAFNOSUPPORT) {
            return Err("an AF_INET family on an AF_INET6 bind must be EAFNOSUPPORT");
        }
        if bind(fd, &full[..24]) != Some(0) {
            return Err("a SIN6_LEN_RFC2133 (24-byte) address must bind");
        }
        let (r, len, _) = get_name(fd, false);
        if r != Some(0) || len != 28 {
            return Err("getsockname on AF_INET6 must report sizeof(sockaddr_in6)");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bind_inet6_validation
);

// ───────────────────────────── listen(2) ─────────────────────────────

/// `__inet_listen_sk` → `inet_csk_listen_start` → `get_port(sk, 0)`: listen
/// on a never-bound TCP socket autobinds an ephemeral port (it is not
/// EINVAL); a second listen is fine; a connected socket is EINVAL.
/// SO_ACCEPTCONN (`sk_getsockopt`) is `sk_state == TCP_LISTEN`, so a
/// merely-bound socket reports 0.
fn smoke_abi_socket_errno_listen_tcp_autobind_and_state() -> TestResult {
    with_setup(|| {
        let fd = open(AF_INET, SOCK_STREAM, 0)?;
        if listen(fd) != Some(0) {
            return Err("listen on an unbound TCP socket must autobind and succeed");
        }
        if local_port(fd)? == 0 {
            return Err("the autobound listener must report a non-zero port");
        }
        if listen(fd) != Some(0) {
            return Err("a second TCP listen must succeed");
        }
        let mut out = [0u8; 4];
        if getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 1
        {
            return Err("SO_ACCEPTCONN must be 1 on a listener");
        }
        let bound = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(bound, &sin(AF_INET, LOOPBACK, 31030)) != Some(0) {
            return Err("bind failed");
        }
        if getsockopt(bound, SOL_SOCKET, SO_ACCEPTCONN, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 0
        {
            return Err("SO_ACCEPTCONN must be 0 on a bound, non-listening socket");
        }
        let srv = tcp_listener(31031)?;
        let cli = open(AF_INET, SOCK_STREAM, 0)?;
        if connect(cli, &sin(AF_INET, LOOPBACK, 31031)) != Some(0) {
            return Err("loopback connect failed");
        }
        if listen(cli) != Some(EINVAL) {
            return Err("listen on a connected TCP socket must be EINVAL");
        }
        close(fd);
        close(bound);
        close(srv);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_listen_tcp_autobind_and_state
);

// ───────────────────────────── accept(2) ─────────────────────────────

/// `inet_csk_accept`: a socket that is bound but not listening is EINVAL, not
/// an empty listener's EAGAIN. `sock_no_accept`: datagram sockets →
/// EOPNOTSUPP.
fn smoke_abi_socket_errno_accept_not_listening() -> TestResult {
    with_setup(|| {
        let fd = open(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if bind(fd, &sin(AF_INET, LOOPBACK, 31040)) != Some(0) {
            return Err("bind failed");
        }
        if sys(Syscall::SocketAccept4, a3(fd, 0, 0, 0)) != Some(EINVAL) {
            return Err("accept on a bound, non-listening TCP socket must be EINVAL");
        }
        let fresh = open(AF_INET, SOCK_STREAM, 0)?;
        if sys(Syscall::SocketAccept, a2(fresh, 0, 0)) != Some(EINVAL) {
            return Err("accept on a fresh TCP socket must be EINVAL");
        }
        for (d, t) in [(AF_INET, SOCK_DGRAM), (AF_UNIX, SOCK_DGRAM)] {
            let s = open(d, t, 0)?;
            if sys(Syscall::SocketAccept, a2(s, 0, 0)) != Some(EOPNOTSUPP) {
                return Err("accept on a datagram socket must be EOPNOTSUPP");
            }
            close(s);
        }
        close(fd);
        close(fresh);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_accept_not_listening
);

// ───────────────────────────── connect(2) ────────────────────────────

/// `net/ipv4/af_inet.c::__inet_stream_connect`: the socket-state switch runs
/// before `tcp_v4_connect` looks at the address, so a connected (or
/// listening) socket is EISCONN whatever address follows, while a bound but
/// non-listening socket is still TCP_CLOSE and may connect.
fn smoke_abi_socket_errno_connect_tcp_order() -> TestResult {
    with_setup(|| {
        let srv = tcp_listener(31051)?;
        let cli = open(AF_INET, SOCK_STREAM, 0)?;
        if connect(cli, &sin(AF_INET, LOOPBACK, 31051)) != Some(0) {
            return Err("loopback connect failed");
        }
        if connect(cli, &sin(AF_UNIX, LOOPBACK, 1)[..8]) != Some(EISCONN_ERR) {
            return Err("a connected socket must be EISCONN before the address is checked");
        }
        if connect(srv, &sin(AF_INET, LOOPBACK, 31051)) != Some(EISCONN_ERR) {
            return Err("connect on a listener must be EISCONN");
        }
        // A bound, non-listening socket is still TCP_CLOSE and may connect.
        let bound = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(bound, &sin(AF_INET, LOOPBACK, 31052)) != Some(0)
            || connect(bound, &sin(AF_INET, LOOPBACK, 31051)) != Some(0)
        {
            return Err("a bound client must be able to connect");
        }
        close(cli);
        close(bound);
        close(srv);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_connect_tcp_order
);

/// connect(AF_UNSPEC) dissolves an association and succeeds on every family:
/// `__inet_stream_connect` → `tcp_disconnect`, `unix_dgram_connect`
/// ("1003.1g breaking connected state with AF_UNSPEC"), `inet_dgram_connect`
/// on a raw socket, and `netlink_connect`. (UDP: abi_udp_tests.)
fn smoke_abi_socket_errno_connect_af_unspec_disconnects() -> TestResult {
    with_memfs("/uu", "uu", &[], || {
        let unspec = [0u8; 16];
        let tcp = open(AF_INET, SOCK_STREAM, 0)?;
        let udg = open(AF_UNIX, SOCK_DGRAM, 0)?;
        let raw = open(AF_INET, SOCK_RAW, IPPROTO_ICMP)?;
        let nl = open(AF_NETLINK, SOCK_RAW, 0)?;
        for fd in [tcp, udg, raw, nl] {
            if connect(fd, &unspec) != Some(0) {
                return Err("connect(AF_UNSPEC) must succeed on every family");
            }
        }
        // A connected unix datagram socket really forgets its peer.
        let srv = open(AF_UNIX, SOCK_DGRAM, 0)?;
        let (addr, alen) = unix_addr(b"/uu/d");
        if sys(Syscall::SocketBind, a2(srv, addr.as_ptr() as u64, alen)) != Some(0)
            || sys(Syscall::SocketConnect, a2(udg, addr.as_ptr() as u64, alen)) != Some(0)
            || send(udg, b"x", 0) != Some(1)
        {
            return Err("unix datagram connect/send setup failed");
        }
        if connect(udg, &unspec) != Some(0) || send(udg, b"x", 0) != Some(ENOTCONN_ERR) {
            return Err("after AF_UNSPEC a unix datagram send must be ENOTCONN");
        }
        // A connected TCP socket is back to TCP_CLOSE and may connect again.
        let lst = tcp_listener(31061)?;
        if connect(tcp, &sin(AF_INET, LOOPBACK, 31061)) != Some(0)
            || connect(tcp, &unspec) != Some(0)
            || get_name(tcp, true).0 != Some(ENOTCONN_ERR)
        {
            return Err("TCP connect(AF_UNSPEC) must dissolve the connection");
        }
        close(lst);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_connect_af_unspec_disconnects
);

/// `unix_stream_connect`: after the peer lookup, only TCP_ESTABLISHED is
/// EISCONN — a listening socket is EINVAL.
fn smoke_abi_socket_errno_connect_unix_listener_einval() -> TestResult {
    with_memfs("/uc", "uc", &[], || {
        let a = open(AF_UNIX, SOCK_STREAM, 0)?;
        let b = open(AF_UNIX, SOCK_STREAM, 0)?;
        let (aa, al) = unix_addr(b"/uc/a");
        let (ba, bl) = unix_addr(b"/uc/b");
        if sys(Syscall::SocketBind, a2(a, aa.as_ptr() as u64, al)) != Some(0)
            || sys(Syscall::SocketBind, a2(b, ba.as_ptr() as u64, bl)) != Some(0)
            || listen(a) != Some(0)
            || listen(b) != Some(0)
        {
            return Err("unix listener setup failed");
        }
        if sys(Syscall::SocketConnect, a2(a, ba.as_ptr() as u64, bl)) != Some(EINVAL) {
            return Err("connect from a unix listener must be EINVAL");
        }
        close(a);
        close(b);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_connect_unix_listener_einval
);

// ────────────────────────────── send(2) ──────────────────────────────

/// `unix_stream_sendmsg`: a destination address on a stream socket is
/// EISCONN when connected and EOPNOTSUPP otherwise.
/// `unix_dgram_sendmsg` → `unix_validate_addr`: a non-AF_UNIX name → EINVAL.
fn smoke_abi_socket_errno_send_unix_with_address() -> TestResult {
    with_setup(|| {
        let mut sv = [0u8; 8];
        if sys(
            Syscall::SocketPair,
            a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("socketpair setup failed");
        }
        let end = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
        let (addr, alen) = unix_addr(b"/nowhere");
        if sendto(end, b"x", 0, &addr[..alen as usize]) != Some(EISCONN_ERR) {
            return Err("sendto with an address on a connected stream must be EISCONN");
        }
        let lone = open(AF_UNIX, SOCK_STREAM, 0)?;
        if sendto(lone, b"x", 0, &addr[..alen as usize]) != Some(EOPNOTSUPP) {
            return Err("sendto with an address on an unconnected stream must be EOPNOTSUPP");
        }
        let dg = open(AF_UNIX, SOCK_DGRAM, 0)?;
        if sendto(dg, b"x", 0, &sin(AF_INET, LOOPBACK, 1)) != Some(EINVAL) {
            return Err("a unix datagram sendto with a non-AF_UNIX name must be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_send_unix_with_address
);

/// `net/ipv4/raw.c::raw_sendmsg`: MSG_OOB → EOPNOTSUPP; no name and not
/// connected → EDESTADDRREQ. `raw_recvmsg`: MSG_OOB → EOPNOTSUPP.
/// `inet_shutdown`: an unconnected raw socket is TCP_CLOSE → ENOTCONN.
fn smoke_abi_socket_errno_raw_socket_rules() -> TestResult {
    with_setup(|| {
        let raw = open(AF_INET, SOCK_RAW, IPPROTO_ICMP)?;
        if send(raw, b"x", MSG_OOB) != Some(EOPNOTSUPP) {
            return Err("raw MSG_OOB send must be EOPNOTSUPP");
        }
        if send(raw, b"x", 0) != Some(EDESTADDRREQ_ERR) {
            return Err("an unconnected raw send with no name must be EDESTADDRREQ");
        }
        let mut buf = [0u8; 8];
        if recv(raw, &mut buf, MSG_OOB) != Some(EOPNOTSUPP) {
            return Err("raw MSG_OOB recv must be EOPNOTSUPP");
        }
        if sys(Syscall::SocketShutdown, a1(raw, SHUT_RDWR)) != Some(ENOTCONN_ERR) {
            return Err("shutdown on an unconnected raw socket must be ENOTCONN");
        }
        if bind(raw, &sin(AF_INET, NONLOCAL, 0)) != Some(EADDRNOTAVAIL_ERR) {
            return Err("raw_bind to a non-local address must be EADDRNOTAVAIL");
        }
        close(raw);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_raw_socket_rules
);

// ────────────────────────────── recv(2) ──────────────────────────────

/// `tcp_recvmsg_locked`: a never-connected socket is ENOTCONN, as is a
/// listener; with MSG_OOB a listener is still ENOTCONN, anything else finds
/// no urgent byte in `tcp_recv_urg` → EINVAL.
fn smoke_abi_socket_errno_recv_tcp_rules() -> TestResult {
    with_setup(|| {
        let fresh = open(AF_INET, SOCK_STREAM, 0)?;
        let listener = tcp_listener(31110)?;
        let mut buf = [0u8; 8];
        if recv(fresh, &mut buf, MSG_DONTWAIT) != Some(ENOTCONN_ERR) {
            return Err("recv on a fresh TCP socket must be ENOTCONN");
        }
        if recv(listener, &mut buf, MSG_DONTWAIT) != Some(ENOTCONN_ERR) {
            return Err("recv on a TCP listener must be ENOTCONN");
        }
        if recv(fresh, &mut buf, MSG_OOB) != Some(EINVAL) {
            return Err("MSG_OOB recv without urgent data must be EINVAL");
        }
        if recv(listener, &mut buf, MSG_OOB) != Some(ENOTCONN_ERR) {
            return Err("MSG_OOB recv on a listener must be ENOTCONN");
        }
        close(fresh);
        close(listener);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_recv_tcp_rules
);

/// `unix_dgram_recvmsg` needs neither a name nor a peer: an unbound AF_UNIX
/// datagram socket simply has nothing queued → EAGAIN under MSG_DONTWAIT
/// (not ENOTCONN).
fn smoke_abi_socket_errno_recv_unbound_dgram_eagain() -> TestResult {
    with_setup(|| {
        {
            let fd = open(AF_UNIX, SOCK_DGRAM, 0)?;
            let mut buf = [0u8; 8];
            if recv(fd, &mut buf, MSG_DONTWAIT) != Some(EAGAIN) {
                return Err("recv on an unbound datagram socket must be EAGAIN");
            }
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_recv_unbound_dgram_eagain
);

// ──────────────────────────── shutdown(2) ────────────────────────────

/// `net/ipv4/af_inet.c::inet_shutdown`: a TCP listener is not ENOTCONN — the
/// TCP_LISTEN arm succeeds, and a shutdown including the receive side stops
/// listening (`tcp_disconnect`), after which accept is EINVAL. A bound but
/// never-listening TCP socket is TCP_CLOSE → ENOTCONN.
/// `unix_shutdown`: a `how` outside SHUT_RD..=SHUT_RDWR is EINVAL for
/// datagram sockets too. `sock_no_shutdown` (netlink) → EOPNOTSUPP.
fn smoke_abi_socket_errno_shutdown_rules() -> TestResult {
    with_setup(|| {
        let listener = tcp_listener(31130)?;
        if sys(Syscall::SocketShutdown, a1(listener, SHUT_WR)) != Some(0) {
            return Err("shutdown(SHUT_WR) on a listener must succeed");
        }
        if sys(Syscall::SocketShutdown, a1(listener, SHUT_RDWR)) != Some(0) {
            return Err("shutdown(SHUT_RDWR) on a listener must succeed");
        }
        if sys(Syscall::SocketAccept, a2(listener, 0, 0)) != Some(EINVAL) {
            return Err("a listener shut down for reading must stop listening");
        }
        let bound = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(bound, &sin(AF_INET, LOOPBACK, 31131)) != Some(0)
            || sys(Syscall::SocketShutdown, a1(bound, SHUT_RDWR)) != Some(ENOTCONN_ERR)
        {
            return Err("shutdown on a bound, non-listening TCP socket must be ENOTCONN");
        }
        let udg = open(AF_UNIX, SOCK_DGRAM, 0)?;
        if sys(Syscall::SocketShutdown, a1(udg, 3)) != Some(EINVAL) {
            return Err("a bad how on a unix datagram socket must be EINVAL");
        }
        let nl = open(AF_NETLINK, SOCK_RAW, 0)?;
        if sys(Syscall::SocketShutdown, a1(nl, SHUT_RDWR)) != Some(EOPNOTSUPP) {
            return Err("shutdown on a netlink socket must be EOPNOTSUPP");
        }
        close(listener);
        close(bound);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_shutdown_rules
);

// ─────────────────────── getsockname / getpeername ───────────────────────

/// `inet6_getname` reports a full `struct sockaddr_in6` (28 bytes, with
/// sin6_scope_id), bound or not.
fn smoke_abi_socket_errno_getname_inet6_length() -> TestResult {
    with_setup(|| {
        let v6 = open(AF_INET6, SOCK_STREAM, 0)?;
        let (r, len, _) = get_name(v6, false);
        if r != Some(0) || len != 28 {
            return Err("getsockname on an unbound AF_INET6 socket must report 28 bytes");
        }
        close(v6);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_getname_inet6_length
);

/// `(address, port)` of a 16-byte `sockaddr_in` reported by get_name/accept.
fn sin_parts(r: Option<i64>, len: i32, out: &[u8]) -> Result<(u32, u16), &'static str> {
    if r != Some(0) || len != 16 {
        return Err("an AF_INET name was not reported as a 16-byte sockaddr_in");
    }
    if u16::from_ne_bytes([out[0], out[1]]) != AF_INET as u16 {
        return Err("an AF_INET name did not carry sin_family AF_INET");
    }
    Ok((
        u32::from_be_bytes([out[4], out[5], out[6], out[7]]),
        u16::from_be_bytes([out[2], out[3]]),
    ))
}

/// accept(2) with a peer-address buffer: the new fd and the reported name.
fn accept_named(listener: u64) -> Result<(u64, (u32, u16)), &'static str> {
    let mut out = [0u8; 128];
    let mut len = 128i32.to_ne_bytes();
    let fd = match sys(
        Syscall::SocketAccept,
        a2(listener, out.as_mut_ptr() as u64, len.as_mut_ptr() as u64),
    ) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("accept() of a completed loopback connection failed"),
    };
    let peer = sin_parts(Some(0), i32::from_ne_bytes(len), &out)?;
    Ok((fd, peer))
}

/// The four names of one loopback TCP connection, as sshd reads them
/// (`get_peer_ipaddr`/`get_local_ipaddr`): `tcp_v4_connect` gives the client
/// a source address and an ephemeral port, and the accepted child carries
/// the mirror image — `inet_getname` reports `inet_rcv_saddr`/`inet_sport`
/// locally and `inet_daddr`/`inet_dport` for the peer, and `accept` returns
/// the child's peer. None of them is 0.0.0.0:0.
fn smoke_abi_socket_names_tcp_loopback_accept() -> TestResult {
    with_setup(|| {
        const PORT: u16 = 42_622;
        let listener = tcp_listener(PORT)?;
        let client = open(AF_INET, SOCK_STREAM, 0)?;
        if connect(client, &sin(AF_INET, LOOPBACK, PORT)) != Some(0) {
            return Err("loopback TCP connect failed");
        }
        let (server, accepted_peer) = accept_named(listener)?;
        let (r, len, out) = get_name(client, false);
        let client_local = sin_parts(r, len, &out)?;
        let (r, len, out) = get_name(client, true);
        let client_peer = sin_parts(r, len, &out)?;
        let (r, len, out) = get_name(server, false);
        let server_local = sin_parts(r, len, &out)?;
        let (r, len, out) = get_name(server, true);
        let server_peer = sin_parts(r, len, &out)?;
        close(server);
        close(client);
        close(listener);
        if client_peer != (LOOPBACK, PORT) {
            return Err("client getpeername is not the address it connected to");
        }
        if client_local.0 != LOOPBACK || client_local.1 == 0 {
            return Err("client getsockname is not 127.0.0.1 with an ephemeral port");
        }
        if server_local != (LOOPBACK, PORT) {
            return Err("accepted socket getsockname is not the listening address");
        }
        if server_peer != client_local {
            return Err("accepted socket getpeername is not the client's local name");
        }
        if accepted_peer != client_local {
            return Err("accept() did not report the client's local name");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_names",
    smoke_abi_socket_names_tcp_loopback_accept
);

/// A client that binds before connecting keeps that name (`inet_sport` is
/// the bound port), and it is what the server's accept/getpeername report.
/// The port stays reserved while the connection lives and is free after it.
fn smoke_abi_socket_names_tcp_loopback_bound_client() -> TestResult {
    with_setup(|| {
        const PORT: u16 = 42_623;
        const CLIENT_PORT: u16 = 42_624;
        let listener = tcp_listener(PORT)?;
        let client = open(AF_INET, SOCK_STREAM, 0)?;
        if bind(client, &sin(AF_INET, LOOPBACK, CLIENT_PORT)) != Some(0) {
            return Err("client bind failed");
        }
        if connect(client, &sin(AF_INET, LOOPBACK, PORT)) != Some(0) {
            return Err("loopback TCP connect from a bound socket failed");
        }
        let (server, accepted_peer) = accept_named(listener)?;
        let (r, len, out) = get_name(client, false);
        let client_local = sin_parts(r, len, &out)?;
        let (r, len, out) = get_name(server, true);
        let server_peer = sin_parts(r, len, &out)?;
        // `inet_csk_get_port`: the connected socket still owns its port.
        let other = open(AF_INET, SOCK_STREAM, 0)?;
        let busy = bind(other, &sin(AF_INET, LOOPBACK, CLIENT_PORT));
        close(server);
        close(client);
        let free = bind(other, &sin(AF_INET, LOOPBACK, CLIENT_PORT));
        close(other);
        close(listener);
        if client_local != (LOOPBACK, CLIENT_PORT) {
            return Err("a bound client's getsockname lost its name on connect");
        }
        if server_peer != (LOOPBACK, CLIENT_PORT) || accepted_peer != (LOOPBACK, CLIENT_PORT) {
            return Err("the server does not see the client's bound name as its peer");
        }
        if busy != Some(EADDRINUSE_ERR) {
            return Err("a connected socket's local port must stay reserved (EADDRINUSE)");
        }
        if free != Some(0) {
            return Err("the client's port was not released when it closed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_names",
    smoke_abi_socket_names_tcp_loopback_bound_client
);

/// The IPv6 loopback four-tuple, as for IPv4: `tcp_v6_connect` sources the
/// connection from `::1` with an ephemeral port and `inet6_getname` reports
/// it from both ends.
fn smoke_abi_socket_names_tcp6_loopback_accept() -> TestResult {
    with_setup(|| {
        const PORT: u16 = 42_625;
        let name6 = |fd: u64, peer: bool| -> Result<([u8; 16], u16), &'static str> {
            let (r, len, out) = get_name(fd, peer);
            if r != Some(0) || len != 28 {
                return Err("an AF_INET6 name was not reported as a 28-byte sockaddr_in6");
            }
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&out[8..24]);
            Ok((addr, u16::from_be_bytes([out[2], out[3]])))
        };
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        let listener = open(AF_INET6, SOCK_STREAM, 0)?;
        if bind(listener, &sin6(AF_INET6, PORT, false)) != Some(0) || listen(listener) != Some(0) {
            return Err("IPv6 loopback listener setup failed");
        }
        let client = open(AF_INET6, SOCK_STREAM, 0)?;
        if connect(client, &sin6(AF_INET6, PORT, false)) != Some(0) {
            return Err("IPv6 loopback TCP connect failed");
        }
        let server = match sys(Syscall::SocketAccept, a2(listener, 0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("accept() of a completed IPv6 loopback connection failed"),
        };
        let client_local = name6(client, false)?;
        let client_peer = name6(client, true)?;
        let server_local = name6(server, false)?;
        let server_peer = name6(server, true)?;
        close(server);
        close(client);
        close(listener);
        if client_peer != (loopback, PORT) || server_local != (loopback, PORT) {
            return Err("the listening end of an IPv6 loopback connection is not [::1]:port");
        }
        if client_local.0 != loopback || client_local.1 == 0 {
            return Err("IPv6 client getsockname is not ::1 with an ephemeral port");
        }
        if server_peer != client_local {
            return Err("IPv6 accepted socket getpeername is not the client's local name");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_names",
    smoke_abi_socket_names_tcp6_loopback_accept
);

// ──────────────────────── getsockopt / setsockopt ────────────────────────

/// INET getsockopt levels: `do_ip_getsockopt` / `do_tcp_getsockopt` default
/// → ENOPROTOOPT, but a level that is neither the transport's own nor SOL_IP
/// (incl. IPPROTO_TCP on a UDP socket) reaches `do_ip_getsockopt`'s
/// `if (level != SOL_IP) return -EOPNOTSUPP;`.
fn smoke_abi_socket_errno_getsockopt_unknown_by_level() -> TestResult {
    with_setup(|| {
        let tcp = open(AF_INET, SOCK_STREAM, 0)?;
        let udp = open(AF_INET, SOCK_DGRAM, 0)?;
        let mut out = [0u8; 4];
        let cases: &[(u64, u64, u64, i64)] = &[
            (tcp, IPPROTO_IP, 9999, ENOPROTOOPT_ERR),
            (tcp, IPPROTO_TCP, 9999, ENOPROTOOPT_ERR),
            (tcp, 9999, 1, EOPNOTSUPP),
            (udp, IPPROTO_TCP, TCP_MAXSEG, EOPNOTSUPP),
        ];
        for &(fd, level, name, want) in cases {
            if getsockopt(fd, level, name, &mut out).0 != Some(want) {
                return Err("getsockopt unknown-option errno mismatch");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_getsockopt_unknown_by_level
);

fn smoke_abi_socket_errno_setsockopt_unknown_is_enoprotoopt() -> TestResult {
    with_setup(|| {
        let tcp = open(AF_INET, SOCK_STREAM, 0)?;
        let udp = open(AF_INET, SOCK_DGRAM, 0)?;
        let value = 1i32.to_ne_bytes();
        for &(fd, level, name) in &[
            (tcp, IPPROTO_TCP, 9999),
            (tcp, IPPROTO_IP, 9999),
            (udp, IPPROTO_TCP, TCP_MAXSEG),
        ] {
            if setsockopt(fd, level, name, &value) != Some(ENOPROTOOPT_ERR) {
                return Err("unknown setsockopt must return ENOPROTOOPT");
            }
        }
        close(tcp);
        close(udp);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_setsockopt_unknown_is_enoprotoopt
);

/// Linux `net/core/sock.c::{sk_setsockopt,sk_getsockopt}` accepts all four
/// receive-timestamp ABI names on every socket family.  Enabling one selects
/// the same SOCK_RCVTSTAMP/SOCK_RCVTSTAMPNS/SOCK_TSTAMP_NEW state; disabling
/// any one clears SOCK_RCVTSTAMP, and a short set value is EINVAL before
/// option dispatch. Linux's compatibility quirk makes SO_TIMESTAMP_NEW read
/// true for the SO_TIMESTAMPNS_NEW state as well.
fn smoke_abi_socket_timestamp_options_match_linux() -> TestResult {
    with_setup(|| {
        let fd = open(AF_UNIX, SOCK_DGRAM, 0)?;
        let variants = [
            SO_TIMESTAMP_OLD,
            SO_TIMESTAMPNS_OLD,
            SO_TIMESTAMP_NEW,
            SO_TIMESTAMPNS_NEW,
        ];
        let mut out = [0u8; 4];
        for &selected in &variants {
            if set_int(fd, SOL_SOCKET, selected, 1) != Some(0) {
                return Err("Linux SO_TIMESTAMP variant must be accepted");
            }
            for &name in &variants {
                out.fill(0);
                let (result, len) = getsockopt(fd, SOL_SOCKET, name, &mut out);
                let expected = u32::from(
                    name == selected
                        || (selected == SO_TIMESTAMPNS_NEW && name == SO_TIMESTAMP_NEW),
                );
                if result != Some(0) || len != 4 || u32::from_ne_bytes(out) != expected {
                    return Err("SO_TIMESTAMP variants did not expose Linux's state mapping");
                }
            }
        }
        if setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP_OLD, &[1, 0, 0]) != Some(EINVAL) {
            return Err("short SO_TIMESTAMP optval must be EINVAL");
        }
        if set_int(fd, SOL_SOCKET, SO_TIMESTAMP_OLD, 0) != Some(0) {
            return Err("disabling SO_TIMESTAMP must succeed");
        }
        for &name in &variants {
            out.fill(0xA5);
            if getsockopt(fd, SOL_SOCKET, name, &mut out).0 != Some(0)
                || u32::from_ne_bytes(out) != 0
            {
                return Err("disabling one timestamp variant must clear receive timestamping");
            }
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_timestamp_options_match_linux
);

/// `sk_setsockopt` gives CAP_NET_ADMIN holders the forced buffer variants,
/// doubles their signed-int request exactly as Linux does, and validates a
/// native `sock_fprog` before attaching SO_ATTACH_FILTER. These are the three
/// options systemd-logind installs while bringing up its uevent monitors.
fn smoke_abi_socket_logind_sockopts_match_linux() -> TestResult {
    with_setup(|| {
        let fd = open(AF_UNIX, SOCK_DGRAM, 0)?;

        if set_int(fd, SOL_SOCKET, SO_SNDBUFFORCE, 65_536) != Some(0)
            || set_int(fd, SOL_SOCKET, SO_RCVBUFFORCE, 32_768) != Some(0)
        {
            return Err("privileged forced socket buffers must be accepted");
        }
        let mut out = [0u8; 4];
        if getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 131_072
        {
            return Err("SO_SNDBUFFORCE must use Linux's doubled value");
        }
        out.fill(0);
        if getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 65_536
        {
            return Err("SO_RCVBUFFORCE must use Linux's doubled value");
        }

        // BPF_RET | BPF_K, return all bytes.
        let mut filter = [0u8; 8];
        filter[0..2].copy_from_slice(&0x06u16.to_ne_bytes());
        filter[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
        let mut fprog = [0u8; 16];
        fprog[0..2].copy_from_slice(&1u16.to_ne_bytes());
        fprog[8..16].copy_from_slice(&(filter.as_ptr() as u64).to_ne_bytes());
        if setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog) != Some(0) {
            return Err("valid one-instruction classic filter must attach");
        }
        if setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog[..15]) != Some(EINVAL) {
            return Err("non-native sock_fprog size must be EINVAL");
        }
        fprog[0..2].copy_from_slice(&0u16.to_ne_bytes());
        if setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog) != Some(EINVAL) {
            return Err("zero-length classic filter must be EINVAL");
        }
        let invalid_filter = [0u8; 8]; // BPF_LD | BPF_IMM, not a final RET.
        fprog[0..2].copy_from_slice(&1u16.to_ne_bytes());
        fprog[8..16].copy_from_slice(&(invalid_filter.as_ptr() as u64).to_ne_bytes());
        if setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog) != Some(EINVAL) {
            return Err("invalid classic-filter image must be EINVAL");
        }
        // `bpf_check_basics_ok` looks for an image before one is read.
        for (image, errno) in [(0, EINVAL), (BAD_USER_PTR, EFAULT)] {
            fprog[8..16].copy_from_slice(&image.to_ne_bytes());
            if setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog) != Some(errno) {
                return Err("no classic-filter image must be EINVAL, and an unreadable one EFAULT");
            }
        }

        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if set_int(fd, SOL_SOCKET, SO_SNDBUFFORCE, 4096) != Some(EPERM)
            || set_int(fd, SOL_SOCKET, SO_RCVBUFFORCE, 4096) != Some(EPERM)
        {
            return Err("unprivileged forced socket buffer must be EPERM");
        }
        if setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &[0; 3]) != Some(EINVAL) {
            return Err("short forced-buffer value must be EINVAL before capability check");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_logind_sockopts_match_linux
);

fn smoke_abi_socket_errno_ipv6_v6only_is_explicitly_supported() -> TestResult {
    with_setup(|| {
        let v6 = open(AF_INET6, SOCK_STREAM, 0)?;
        let v4 = open(AF_INET, SOCK_STREAM, 0)?;
        if set_int(v6, IPPROTO_IPV6, IPV6_V6ONLY, 1) != Some(0) {
            return Err("IPV6_V6ONLY must be accepted on AF_INET6");
        }
        let mut out = [0u8; 4];
        if getsockopt(v6, IPPROTO_IPV6, IPV6_V6ONLY, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 1
        {
            return Err("IPV6_V6ONLY round-trip mismatch");
        }
        if set_int(v4, IPPROTO_IPV6, IPV6_V6ONLY, 1) != Some(ENOPROTOOPT_ERR) {
            return Err("IPV6_V6ONLY on AF_INET must be ENOPROTOOPT");
        }
        close(v6);
        close(v4);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_ipv6_v6only_is_explicitly_supported
);

/// `do_tcp_setsockopt` value ranges: TCP_MAXSEG 0 or 88..=32767
/// (`tcp_sock_set_maxseg`), TCP_KEEPIDLE / TCP_KEEPINTVL 1..=32767, TCP_KEEPCNT
/// 1..=127, TCP_USER_TIMEOUT >= 0; an unregistered TCP_CONGESTION algorithm is
/// ENOENT (`tcp_set_congestion_control`).
fn smoke_abi_socket_errno_setsockopt_tcp_ranges() -> TestResult {
    with_setup(|| {
        let fd = open(AF_INET, SOCK_STREAM, 0)?;
        let cases: &[(u64, i32, i64)] = &[
            (TCP_MAXSEG, 87, EINVAL),
            (TCP_MAXSEG, 32_768, EINVAL),
            (TCP_MAXSEG, 0, 0),
            (TCP_MAXSEG, 536, 0),
            (TCP_KEEPIDLE, 0, EINVAL),
            (TCP_KEEPIDLE, 32_768, EINVAL),
            (TCP_KEEPIDLE, 60, 0),
            (TCP_KEEPINTVL, 0, EINVAL),
            (TCP_KEEPINTVL, 32_768, EINVAL),
            (TCP_KEEPCNT, 0, EINVAL),
            (TCP_KEEPCNT, 128, EINVAL),
            (TCP_KEEPCNT, 127, 0),
            (TCP_USER_TIMEOUT, -1, EINVAL),
            (TCP_USER_TIMEOUT, 0, 0),
        ];
        for &(name, v, want) in cases {
            if set_int(fd, IPPROTO_TCP, name, v) != Some(want) {
                return Err("TCP option range check mismatch");
            }
        }
        if setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, b"no-such-cc\0") != Some(ENOENT_ERR) {
            return Err("an unknown TCP_CONGESTION must be ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_setsockopt_tcp_ranges
);

fn smoke_abi_socket_errno_tcp_extended_options() -> TestResult {
    with_setup(|| {
        let fd = open(AF_INET, SOCK_STREAM, 0)?;
        let invalid: &[(u64, i32)] = &[
            (TCP_SYNCNT, 0),
            (TCP_SYNCNT, 128),
            (TCP_THIN_LINEAR_TIMEOUTS, -1),
            (TCP_THIN_LINEAR_TIMEOUTS, 2),
            (TCP_THIN_DUPACK, -1),
            (TCP_INQ, 2),
            (TCP_FASTOPEN_NO_COOKIE, -1),
            (TCP_TX_DELAY, 1 << 28),
            (TCP_RTO_MAX_MS, 999),
            (TCP_RTO_MAX_MS, 120_001),
            (TCP_RTO_MIN_US, 1_999),
            (TCP_RTO_MIN_US, 200_001),
        ];
        for &(name, value) in invalid {
            if set_int(fd, IPPROTO_TCP, name, value) != Some(EINVAL) {
                return Err("extended TCP option range errno mismatch");
            }
        }
        let accepted: &[(u64, i32, u32)] = &[
            (TCP_SYNCNT, 127, 127),
            (TCP_LINGER2, 999, 120),
            (TCP_LINGER2, -1, u32::MAX),
            (TCP_DEFER_ACCEPT, 2, 3),
            (TCP_DEFER_ACCEPT, 60, 63),
            (TCP_DEFER_ACCEPT, -1, 0),
            (TCP_WINDOW_CLAMP, 1, 1152),
            (TCP_QUICKACK, 0, 0),
            (TCP_QUICKACK, 2, 1),
            // `mss_cache`, unless there is something of the user's.
            (TCP_MAXSEG, 1000, 1000),
            (TCP_MAXSEG, 0, 536),
            (TCP_THIN_LINEAR_TIMEOUTS, 1, 1),
            // Current Linux accepts this legacy knob as a no-op.
            (TCP_THIN_DUPACK, 1, 0),
            (TCP_NOTSENT_LOWAT, 4096, 4096),
            (TCP_FASTOPEN_NO_COOKIE, 1, 1),
            (TCP_INQ, 1, 1),
            (TCP_TX_DELAY, 999, 999),
            (TCP_RTO_MAX_MS, 5_000, 5_000),
            (TCP_RTO_MIN_US, 50_000, 50_000),
        ];
        let mut out = [0u8; 4];
        // `!inet_csk_in_pingpong_mode(sk)`.
        if getsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 1
        {
            return Err("a new socket is not out of ping-pong mode");
        }
        for &(name, value, want) in accepted {
            if set_int(fd, IPPROTO_TCP, name, value) != Some(0)
                || getsockopt(fd, IPPROTO_TCP, name, &mut out).0 != Some(0)
                || u32::from_ne_bytes(out) != want
            {
                return Err("extended TCP option round-trip mismatch");
            }
        }
        if getsockopt(fd, IPPROTO_TCP, TCP_IS_MPTCP, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 0
        {
            return Err("ordinary TCP socket must report TCP_IS_MPTCP=0");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_tcp_extended_options
);

fn smoke_abi_socket_tcp_info_linux_layout() -> TestResult {
    with_setup(|| {
        let fresh = open(AF_INET, SOCK_STREAM, 0)?;
        let listener = tcp_listener(31240)?;
        let mut info = [0xA5u8; 288];
        let (r, len) = getsockopt(fresh, IPPROTO_TCP, TCP_INFO, &mut info);
        if r != Some(0) || len != 288 || info[0] != 0x07 {
            return Err("fresh TCP_INFO must report TCP_CLOSE in full Linux layout");
        }
        // `tcp_init_sock`: the timeout, segment size, variance, threshold, window,
        // reordering and shortest round trip that a connection begins with.
        let word = |info: &[u8; 288], at: usize| {
            u32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]])
        };
        let start = [8, 16, 72, 76, 80, 88, 148].map(|at| word(&info, at));
        if start != [1_000_000, 536, 250_000, 0x7fff_ffff, 10, 3, u32::MAX] {
            return Err("a fresh socket does not show what its connection begins with");
        }
        // Nothing limits the pacing, and the program is what limits the rate.
        if info[7] != 1 || info[104..120].iter().any(|&byte| byte != 0xff) {
            return Err("a fresh socket has a pacing rate");
        }
        if info[24..44]
            .iter()
            .chain(&info[48..52])
            .chain(&info[60..72])
            .chain(&info[120..148])
            .any(|&byte| byte != 0)
        {
            return Err("a fresh socket has counted something");
        }
        // The times since it sent or got something last, which it never did, are those
        // since the clock started.
        let now = narf_scheduler::narf_time::monotonic_ns();
        let never = narf_net::tcp::traffic::since_never_ms(now);
        let passed = [44, 52, 56].map(|at| never.wrapping_sub(word(&info, at)));
        if passed.iter().any(|&ms| ms > 60_000) {
            return Err("a fresh socket says that it has sent or got something");
        }
        let (r, _) = getsockopt(listener, IPPROTO_TCP, TCP_INFO, &mut info);
        let start = [8, 16, 72, 76, 80, 88, 148].map(|at| word(&info, at));
        if r != Some(0) || start != [0, 0, 0, 0, 10, 3, 0] {
            return Err("a listener shows more than its window and reordering");
        }
        let mut short = [0u8; 8];
        let (r, len) = getsockopt(listener, IPPROTO_TCP, TCP_INFO, &mut short);
        if r != Some(0) || len != 8 || short[0] != 0x0A {
            return Err("short TCP_INFO must truncate and report TCP_LISTEN");
        }
        close(fresh);
        close(listener);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_tcp_info_linux_layout
);

/// `do_ip_setsockopt`: IP_TTL -1 restores the default (64), a 1-byte optval is
/// accepted, 0 is EINVAL; IP_TOS has no range check (a u8 is kept);
/// IP_MULTICAST_TTL -1 means 1 and is EINVAL on a stream socket.
/// `do_ip_getsockopt` IP_MTU: no route (unconnected) → ENOTCONN.
fn smoke_abi_socket_errno_setsockopt_ip_values() -> TestResult {
    with_setup(|| {
        let udp = open(AF_INET, SOCK_DGRAM, 0)?;
        let tcp = open(AF_INET, SOCK_STREAM, 0)?;
        let mut out = [0u8; 4];
        if set_int(udp, IPPROTO_IP, IP_TTL, 0) != Some(EINVAL) {
            return Err("IP_TTL 0 must be EINVAL");
        }
        if setsockopt(udp, IPPROTO_IP, IP_TTL, &[9u8]) != Some(0) {
            return Err("a 1-byte IP_TTL must be accepted");
        }
        if set_int(udp, IPPROTO_IP, IP_TTL, -1) != Some(0) {
            return Err("IP_TTL -1 must be accepted");
        }
        if getsockopt(udp, IPPROTO_IP, IP_TTL, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 64
        {
            return Err("IP_TTL -1 must restore the default 64");
        }
        if set_int(udp, IPPROTO_IP, IP_TOS, 0x1B8) != Some(0) {
            return Err("IP_TOS has no range check");
        }
        if getsockopt(udp, IPPROTO_IP, IP_TOS, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 0xB8
        {
            return Err("IP_TOS must keep the low byte");
        }
        if set_int(udp, IPPROTO_IP, IP_MULTICAST_TTL, -1) != Some(0) {
            return Err("IP_MULTICAST_TTL -1 must be accepted");
        }
        if getsockopt(udp, IPPROTO_IP, IP_MULTICAST_TTL, &mut out).0 != Some(0)
            || u32::from_ne_bytes(out) != 1
        {
            return Err("IP_MULTICAST_TTL -1 must read back as 1");
        }
        if set_int(tcp, IPPROTO_IP, IP_MULTICAST_TTL, 4) != Some(EINVAL) {
            return Err("IP_MULTICAST_TTL on a stream socket must be EINVAL");
        }
        if getsockopt(udp, IPPROTO_IP, IP_MTU, &mut out).0 != Some(ENOTCONN_ERR) {
            return Err("IP_MTU on an unconnected socket must be ENOTCONN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_setsockopt_ip_values
);

// ────────────────────────────── netlink ──────────────────────────────

/// `net/netlink/af_netlink.c::netlink_bind`: a bound socket may bind again to
/// its own portid (updating groups) but any other nl_pid is EINVAL.
fn smoke_abi_socket_errno_netlink_rebind() -> TestResult {
    with_setup(|| {
        let nl = open(AF_NETLINK, SOCK_RAW, 0)?;
        if bind(nl, &netlink_addr(0)) != Some(0) {
            return Err("netlink autobind failed");
        }
        let (r, len, out) = get_name(nl, false);
        if r != Some(0) || len != 12 {
            return Err("netlink getsockname failed");
        }
        let pid = u32::from_ne_bytes([out[4], out[5], out[6], out[7]]);
        if bind(nl, &netlink_addr(pid)) != Some(0) {
            return Err("re-binding a netlink socket to its own portid must succeed");
        }
        if bind(nl, &netlink_addr(pid.wrapping_add(7))) != Some(EINVAL) {
            return Err("re-binding a netlink socket to another portid must be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_netlink_rebind
);

/// Descriptor, socket type, and argument precedence for shutdown(2).
/// Linux net/socket.c::__sys_shutdown:
/// 1. fd_empty(f) -> -EBADF
/// 2. !sock -> -ENOTSOCK
/// 3. how > SHUT_RDWR -> -EINVAL
/// 4. unconnected stream -> -ENOTCONN
fn smoke_abi_socket_errno_shutdown_precedence() -> TestResult {
    with_setup(|| {
        const BAD_FD: u64 = 4096;
        let mut pipefd = [0u8; 8];
        if sys(Syscall::Pipe2, a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let pipe = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;

        // 1. Bad fd beats invalid how:
        if sys(Syscall::SocketShutdown, a1(BAD_FD, 99)) != Some(EBADF) {
            return Err("shutdown(BAD_FD, 99) must return -EBADF");
        }

        // 2. Non-socket fd beats invalid how:
        if sys(Syscall::SocketShutdown, a1(pipe, 99)) != Some(ENOTSOCK) {
            return Err("shutdown(pipe, 99) must return -ENOTSOCK");
        }

        // 3. Socket with invalid how returns -EINVAL:
        let sock = open(AF_INET, SOCK_STREAM, 0)?;
        if sys(Syscall::SocketShutdown, a1(sock, 99)) != Some(EINVAL) {
            return Err("shutdown(sock, 99) must return -EINVAL");
        }

        // 4. Unconnected TCP socket with valid how returns -ENOTCONN:
        if sys(Syscall::SocketShutdown, a1(sock, SHUT_RDWR)) != Some(ENOTCONN_ERR) {
            return Err("shutdown(unconnected, SHUT_RDWR) must return -ENOTCONN");
        }

        close(pipe);
        close(sock);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_shutdown_precedence
);

/// Descriptor and buffer validation precedence for setsockopt(2) and getsockopt(2).
/// Linux net/socket.c:
/// __sys_setsockopt:
///   1. EBADF (bad fd)
///   2. ENOTSOCK (non-socket file)
///   3. EINVAL (optlen < 0)
///   4. EFAULT (optval pointer copy fails)
///   5. ENOPROTOOPT (unknown option)
///
/// __sys_getsockopt:
///   1. EBADF (bad fd)
///   2. ENOTSOCK (non-socket file)
///   3. EFAULT (optlen pointer read fails)
///   4. EINVAL (*optlen < 0)
///   5. ENOPROTOOPT (unknown option)
fn smoke_abi_socket_errno_sockopt_precedence() -> TestResult {
    with_setup(|| {
        const BAD_FD: u64 = 4096;
        let mut pipefd = [0u8; 8];
        if sys(Syscall::Pipe2, a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let pipe = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        let sock = open(AF_INET, SOCK_STREAM, 0)?;

        // --- setsockopt precedence ---
        // 1. EBADF beats negative optlen and bad pointer:
        if sys(
            Syscall::SocketSetSockOpt,
            a4(
                BAD_FD,
                SOL_SOCKET,
                SO_REUSEADDR,
                BAD_USER_PTR,
                (-1i32) as u64,
            ),
        ) != Some(EBADF)
        {
            return Err("setsockopt(BAD_FD) must return -EBADF");
        }

        // 2. ENOTSOCK beats negative optlen and bad pointer:
        if sys(
            Syscall::SocketSetSockOpt,
            a4(pipe, SOL_SOCKET, SO_REUSEADDR, BAD_USER_PTR, (-1i32) as u64),
        ) != Some(ENOTSOCK)
        {
            return Err("setsockopt(pipe) must return -ENOTSOCK");
        }

        // 3. Negative optlen beats bad optval pointer:
        if sys(
            Syscall::SocketSetSockOpt,
            a4(sock, SOL_SOCKET, SO_REUSEADDR, BAD_USER_PTR, (-1i32) as u64),
        ) != Some(EINVAL)
        {
            return Err("setsockopt(negative optlen) must return -EINVAL");
        }

        // 4. Bad optval pointer with valid optlen gives -EFAULT:
        if sys(
            Syscall::SocketSetSockOpt,
            a4(sock, SOL_SOCKET, SO_REUSEADDR, BAD_USER_PTR, 4),
        ) != Some(EFAULT)
        {
            return Err("setsockopt(BAD_USER_PTR, 4) must return -EFAULT");
        }

        // 5. Unknown option with valid value gives -ENOPROTOOPT:
        let one = 1i32.to_ne_bytes();
        if sys(
            Syscall::SocketSetSockOpt,
            a4(sock, SOL_SOCKET, 0x7FFF, one.as_ptr() as u64, 4),
        ) != Some(ENOPROTOOPT_ERR)
        {
            return Err("setsockopt(unknown option) must return -ENOPROTOOPT");
        }

        // --- getsockopt precedence ---
        // 1. EBADF beats bad len_ptr:
        if sys(
            Syscall::SocketGetSockOpt,
            a4(BAD_FD, SOL_SOCKET, SO_REUSEADDR, BAD_USER_PTR, BAD_USER_PTR),
        ) != Some(EBADF)
        {
            return Err("getsockopt(BAD_FD) must return -EBADF");
        }

        // 2. ENOTSOCK beats bad len_ptr:
        if sys(
            Syscall::SocketGetSockOpt,
            a4(pipe, SOL_SOCKET, SO_REUSEADDR, BAD_USER_PTR, BAD_USER_PTR),
        ) != Some(ENOTSOCK)
        {
            return Err("getsockopt(pipe) must return -ENOTSOCK");
        }

        // 3. Bad len_ptr on socket gives -EFAULT:
        if sys(
            Syscall::SocketGetSockOpt,
            a4(sock, SOL_SOCKET, SO_REUSEADDR, BAD_USER_PTR, BAD_USER_PTR),
        ) != Some(EFAULT)
        {
            return Err("getsockopt(BAD_USER_PTR len) must return -EFAULT");
        }

        // 4. Negative *len_ptr gives -EINVAL:
        let mut neg_len = (-1i32).to_ne_bytes();
        let mut out_val = [0u8; 4];
        if sys(
            Syscall::SocketGetSockOpt,
            a4(
                sock,
                SOL_SOCKET,
                SO_REUSEADDR,
                out_val.as_mut_ptr() as u64,
                neg_len.as_mut_ptr() as u64,
            ),
        ) != Some(EINVAL)
        {
            return Err("getsockopt(negative *len) must return -EINVAL");
        }

        // 5. Unknown option gives -ENOPROTOOPT:
        let mut four = 4i32.to_ne_bytes();
        if sys(
            Syscall::SocketGetSockOpt,
            a4(
                sock,
                SOL_SOCKET,
                0x7FFF,
                out_val.as_mut_ptr() as u64,
                four.as_mut_ptr() as u64,
            ),
        ) != Some(ENOPROTOOPT_ERR)
        {
            return Err("getsockopt(unknown option) must return -ENOPROTOOPT");
        }

        close(pipe);
        close(sock);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_sockopt_precedence
);

/// Descriptor and address-validation precedence for bind(2) and connect(2).
/// Linux net/socket.c:
/// __sys_bind:
///   1. EBADF (bad fd)
///   2. ENOTSOCK (non-socket file)
///   3. move_addr_to_kernel: ulen < 0 || ulen > 128 -> -EINVAL
///   4. move_addr_to_kernel: copy_from_user -> -EFAULT
///   5. ulen < 2 -> -EINVAL
///
/// __sys_connect:
///   1. EBADF (bad fd)
///   2. move_addr_to_kernel: ulen < 0 || ulen > 128 -> -EINVAL
///   3. move_addr_to_kernel: copy_from_user -> -EFAULT
///   4. ENOTSOCK (non-socket file checked in __sys_connect_file)
///   5. ulen < 2 -> -EINVAL
fn smoke_abi_socket_errno_bind_connect_precedence() -> TestResult {
    with_setup(|| {
        const BAD_FD: u64 = 4096;
        let mut pipefd = [0u8; 8];
        if sys(Syscall::Pipe2, a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let pipe = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        let sock = open(AF_INET, SOCK_STREAM, 0)?;
        let valid_sin = sin(AF_INET, LOOPBACK, 31099);

        // --- bind precedence ---
        // 1. EBADF beats bad addrlen and bad pointer:
        if sys(Syscall::SocketBind, a2(BAD_FD, BAD_USER_PTR, 1000)) != Some(EBADF) {
            return Err("bind(BAD_FD) must return -EBADF");
        }

        // 2. In bind, ENOTSOCK precedes move_addr_to_kernel:
        if sys(Syscall::SocketBind, a2(pipe, BAD_USER_PTR, 1000)) != Some(ENOTSOCK) {
            return Err("bind(pipe) must return -ENOTSOCK before address checks");
        }

        // 3. Addrlen > 128 beats bad address pointer:
        if sys(Syscall::SocketBind, a2(sock, BAD_USER_PTR, 1000)) != Some(EINVAL) {
            return Err("bind(addrlen > 128) must return -EINVAL");
        }

        // 4. Negative addrlen beats bad address pointer:
        if sys(Syscall::SocketBind, a2(sock, BAD_USER_PTR, (-1i32) as u64)) != Some(EINVAL) {
            return Err("bind(addrlen < 0) must return -EINVAL");
        }

        // 5. Valid length with bad pointer gives -EFAULT:
        if sys(Syscall::SocketBind, a2(sock, BAD_USER_PTR, 16)) != Some(EFAULT) {
            return Err("bind(BAD_USER_PTR, 16) must return -EFAULT");
        }

        // 6. Addrlen < 2 gives -EINVAL:
        if sys(Syscall::SocketBind, a2(sock, valid_sin.as_ptr() as u64, 1)) != Some(EINVAL) {
            return Err("bind(addrlen < 2) must return -EINVAL");
        }

        // --- connect precedence ---
        // 1. EBADF beats bad addrlen and bad pointer:
        if sys(Syscall::SocketConnect, a2(BAD_FD, BAD_USER_PTR, 1000)) != Some(EBADF) {
            return Err("connect(BAD_FD) must return -EBADF");
        }

        // 2. In connect, move_addr_to_kernel precedes ENOTSOCK:
        // Addrlen > 128 returns -EINVAL even on a non-socket file:
        if sys(Syscall::SocketConnect, a2(pipe, BAD_USER_PTR, 1000)) != Some(EINVAL) {
            return Err("connect(pipe, len=1000) must return -EINVAL before ENOTSOCK");
        }

        // 3. Bad pointer returns -EFAULT even on a non-socket file:
        if sys(Syscall::SocketConnect, a2(pipe, BAD_USER_PTR, 16)) != Some(EFAULT) {
            return Err("connect(pipe, BAD_USER_PTR) must return -EFAULT before ENOTSOCK");
        }

        // 4. Only after valid address copy does a non-socket file return -ENOTSOCK:
        if sys(
            Syscall::SocketConnect,
            a2(pipe, valid_sin.as_ptr() as u64, 16),
        ) != Some(ENOTSOCK)
        {
            return Err("connect(pipe, valid_addr) must return -ENOTSOCK");
        }

        // 5. On a socket: addrlen > 128 gives -EINVAL:
        if sys(Syscall::SocketConnect, a2(sock, BAD_USER_PTR, 1000)) != Some(EINVAL) {
            return Err("connect(sock, len=1000) must return -EINVAL");
        }

        // 6. On a socket: addrlen < 0 gives -EINVAL:
        if sys(
            Syscall::SocketConnect,
            a2(sock, BAD_USER_PTR, (-1i32) as u64),
        ) != Some(EINVAL)
        {
            return Err("connect(sock, len < 0) must return -EINVAL");
        }

        // 7. On a socket: bad pointer gives -EFAULT:
        if sys(Syscall::SocketConnect, a2(sock, BAD_USER_PTR, 16)) != Some(EFAULT) {
            return Err("connect(sock, BAD_USER_PTR) must return -EFAULT");
        }

        // 8. On a socket: addrlen < 2 gives -EINVAL:
        if sys(
            Syscall::SocketConnect,
            a2(sock, valid_sin.as_ptr() as u64, 1),
        ) != Some(EINVAL)
        {
            return Err("connect(sock, len < 2) must return -EINVAL");
        }

        close(pipe);
        close(sock);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_errno_bind_connect_precedence
);

// ──────────────────────── /proc/net socket identity ────────────────────────

/// `/proc/net/{udp,tcp}` rows carry the owning socket's uid and sockfs inode
/// (Linux `sock_i_uid` / `sock_i_ino`), the same inode `/proc/<pid>/fd/<n>`
/// names as `socket:[ino]`; `ss -p` and lsof join on it. Every row used to
/// report 0/0, and user AF_INET datagram sockets were missing from
/// `/proc/net/udp` entirely. A TCB that outlives its socket reports 0/0.
fn smoke_abi_socket_proc_net_rows_carry_socket_identity() -> TestResult {
    with_setup(|| {
        let task = crate::handlers::current_task_id();
        let prev = crate::handlers::current_fsuid();
        // A non-root creator, so the uid column cannot pass by defaulting to 0.
        crate::handlers::__test_set_fsids(task, 4242, 4242);
        let result = proc_net_identity_rows(task);
        crate::handlers::__test_set_fsids(task, prev, prev);
        result
    })
}

fn proc_net_identity_rows(task: u64) -> Result<(), &'static str> {
    let ino = |fd: u64| {
        crate::fd::with_table(task, |t| t.get(fd as u32).map(|e| e.ops.ino()))
            .flatten()
            .unwrap_or(0)
    };
    // Ephemeral ports, and rows matched by inode: a fixed port can still be
    // held by a socket another test in the suite left open.
    let udp = open(AF_INET, SOCK_DGRAM, 0)?;
    if bind(udp, &sin(AF_INET, 0, 0)) != Some(0) {
        close(udp);
        return Err("udp bind setup failed");
    }
    let udp_ino = ino(udp);
    let row = crate::socket::udp_snapshot_in(0)
        .into_iter()
        .find(|u| u.inode == udp_ino);
    close(udp);
    let row = row.ok_or("bound AF_INET datagram socket missing from /proc/net/udp")?;
    if udp_ino == 0 || row.uid != 4242 || row.local_port == 0 {
        return Err("/proc/net/udp row must carry the socket's uid, inode and port");
    }

    let tcp = open(AF_INET, SOCK_STREAM, 0)?;
    if bind(tcp, &sin(AF_INET, 0, 0)) != Some(0) || listen(tcp) != Some(0) {
        close(tcp);
        return Err("tcp bind/listen setup failed");
    }
    let tcp_ino = ino(tcp);
    let found = narf_net::tcp::core::snapshot_in(0)
        .into_iter()
        .find_map(|t| {
            crate::handlers::tcb_socket(t.id)
                .filter(|(_, inode)| *inode == tcp_ino)
                .map(|owner| (t.id, owner))
        });
    let Some((id, (uid, _))) = found else {
        close(tcp);
        return Err("wildcard listener TCB must carry the socket's inode");
    };
    if tcp_ino == 0 || uid != 4242 {
        close(tcp);
        return Err("/proc/net/tcp row must carry the listener's uid");
    }
    close(tcp);
    if crate::handlers::tcb_socket(id).is_some() {
        return Err("closing the socket must drop the TCB's socket identity");
    }
    Ok(())
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_proc_net_rows_carry_socket_identity
);

/// Linux unix_bind_bsd -> vfs_mknod -> inode_init_owner. Codex binds its
/// control socket as uid 1000, then chmods it to 0600 before publication.
fn smoke_abi_socket_unprivileged_owner_can_chmod_bound_path() -> TestResult {
    for variant in 0..3 {
        let result = with_memfs("/sockowner", "sockowner", &[("foreign", b"")], || {
            let parent = b"/sockowner\0";
            if call_chmod(
                parent.as_ptr() as u64,
                if variant == 2 { 0o2777 } else { 0o777 },
            ) != Some(0)
                || call_chown(parent.as_ptr() as u64, 0, 2000) != Some(0)
                || call(Syscall::SetGid.raw(), a0(1000)) != Some(0)
                || call(Syscall::SetUid.raw(), a0(1000)) != Some(0)
            {
                return Err("socket owner fixture failed");
            }
            // FS identity can differ from the process's uid/gid. It is the
            // former that inode_init_owner and chmod's owner check consume.
            if variant != 0 {
                crate::handlers::__test_set_fsids(crate::handlers::current_task_id(), 1001, 1002);
            }
            let old = call(Syscall::Umask.raw(), a0(0o077)).ok_or("umask failed")?;
            let outcome = (|| {
                let path = b"/sockowner/control\0";
                let fd = open(AF_UNIX, SOCK_STREAM, 0)?;
                let (addr, len) = unix_addr(&path[..path.len() - 1]);
                if sys(Syscall::SocketBind, a2(fd, addr.as_ptr() as u64, len)) != Some(0) {
                    return Err("unprivileged socket bind failed");
                }
                let mut st = [0u8; STAT_SIZE];
                if call_stat(path.as_ptr() as u64, st.as_mut_ptr() as u64) != Some(0)
                    || stat_uid(&st) != if variant == 0 { 1000 } else { 1001 }
                    || stat_gid(&st)
                        != match variant {
                            0 => 1000,
                            1 => 1002,
                            _ => 2000,
                        }
                    || stat_mode(&st) != 0o140700
                {
                    return Err("bound socket did not inherit fsids, setgid group, or umask");
                }
                if call_chmod(path.as_ptr() as u64, 0o600) != Some(0)
                    || call_stat(path.as_ptr() as u64, st.as_mut_ptr() as u64) != Some(0)
                    || stat_mode(&st) != 0o140600
                {
                    return Err("socket creator could not persist chmod(0600)");
                }
                if call_chmod(c"/sockowner/foreign".as_ptr() as u64, 0o600) != Some(-1) {
                    return Err("socket fix bypassed ownership for another user's inode");
                }
                Ok(())
            })();
            let _ = call(Syscall::Umask.raw(), a0(old as u64));
            outcome
        });
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/socket_errno",
    smoke_abi_socket_unprivileged_owner_can_chmod_bound_path
);
