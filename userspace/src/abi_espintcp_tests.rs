// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/ipv4/tcp_ulp.c, net/xfrm/espintcp.c
// Linux kernel credits: see LICENSES.md.

//! `setsockopt(IPPROTO_TCP, TCP_ULP, "espintcp")` through the socket layer
//! (`net/ipsec/espintcp`): the attach rules of `socket/ulp.rs` and how the
//! registry sits beside the kTLS `"tls"` ULP. The ESP-in-TCP data path is
//! tested on kernel-TCP connections in `narf_net`'s `espintcp_tests.rs`.

use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_NONBLOCK: u64 = 0o4000;
const IPPROTO_TCP: u64 = 6;
const TCP_ULP: u64 = 31;
const LO: [u8; 4] = [127, 0, 0, 1];

struct Fd(u64);

impl Drop for Fd {
    fn drop(&mut self) {
        let _ = call(Syscall::Close.raw(), a0(self.0));
    }
}

fn open_tcp() -> Result<Fd, &'static str> {
    match call(
        Syscall::SocketOpen.raw(),
        a2(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0),
    ) {
        Some(fd) if fd >= 0 => Ok(Fd(fd as u64)),
        _ => Err("socket(AF_INET, SOCK_STREAM) failed"),
    }
}

fn sa(port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&LO);
    b
}

fn ulp(fd: &Fd, name: &[u8]) -> Option<i64> {
    call(
        Syscall::SocketSetSockOpt.raw(),
        a4(
            fd.0,
            IPPROTO_TCP,
            TCP_ULP,
            name.as_ptr() as u64,
            name.len() as u64,
        ),
    )
}

/// `getsockopt(TCP_ULP)`: `(result, optlen, name bytes)`.
fn ulp_name(fd: &Fd) -> (Option<i64>, i32, [u8; 16]) {
    let mut out = [0u8; 16];
    let mut olen = 16i32.to_ne_bytes();
    let r = call(
        Syscall::SocketGetSockOpt.raw(),
        a4(
            fd.0,
            IPPROTO_TCP,
            TCP_ULP,
            out.as_mut_ptr() as u64,
            olen.as_mut_ptr() as u64,
        ),
    );
    (r, i32::from_ne_bytes(olen), out)
}

/// The attach rules: unconnected or a listener `-ENOTCONN`, an
/// in-process loopback connection `-EOPNOTSUPP` (no TCP stream to frame),
/// and one ULP per socket across the registry and kTLS.
fn smoke_espintcp_ulp_attach_rules() -> TestResult {
    with_setup(|| {
        let fresh = open_tcp()?;
        if ulp(&fresh, b"espintcp\0") != Some(ENOTCONN) {
            return Err("espintcp on an unconnected socket is not -ENOTCONN");
        }
        let listener = open_tcp()?;
        let a = sa(47411);
        if call(
            Syscall::SocketBind.raw(),
            a2(listener.0, a.as_ptr() as u64, 16),
        ) != Some(0)
            || call(Syscall::SocketListen.raw(), a1(listener.0, 4)) != Some(0)
        {
            return Err("bind/listen failed");
        }
        if ulp(&listener, b"espintcp") != Some(ENOTCONN) {
            return Err("espintcp on a listener is not -ENOTCONN");
        }
        let client = open_tcp()?;
        let _ = call(
            Syscall::SocketConnect.raw(),
            a2(client.0, a.as_ptr() as u64, 16),
        );
        let server = call(
            Syscall::SocketAccept4.raw(),
            a3(listener.0, 0, 0, SOCK_NONBLOCK),
        )
        .filter(|fd| *fd >= 0)
        .map(|fd| Fd(fd as u64))
        .ok_or("accept failed")?;
        if ulp(&client, b"espintcp") != Some(EOPNOTSUPP) {
            return Err("espintcp on a loopback ring connection is not -EOPNOTSUPP");
        }
        if ulp(&client, b"espintcpx") != Some(ENOENT) {
            return Err("an unknown ULP is not -ENOENT");
        }
        let (r, len, _) = ulp_name(&client);
        if r != Some(0) || len != 0 {
            return Err("getsockopt(TCP_ULP) without a ULP is not empty");
        }
        // kTLS holds the socket: espintcp is a second ULP.
        if ulp(&server, b"tls\0") != Some(0) {
            return Err("TCP_ULP tls failed");
        }
        if ulp(&server, b"espintcp\0") != Some(EEXIST) {
            return Err("espintcp after tls is not -EEXIST");
        }
        let (r, len, name) = ulp_name(&server);
        if r != Some(0) || len != 16 || &name[..4] != b"tls\0" {
            return Err("getsockopt(TCP_ULP) does not read back \"tls\"");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipsec/espintcp", smoke_espintcp_ulp_attach_rules);
