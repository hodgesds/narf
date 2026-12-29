// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/core/sock_map.c, net/core/skmsg.c,
// net/ipv4/tcp_bpf.c, net/tls/tls_main.c, net/tls/tls_sw.c,
// net/xfrm/espintcp.c, include/uapi/linux/bpf.h,
// Documentation/bpf/map_sockmap.rst.
// Linux kernel credits: see LICENSES.md.

//! Sockmap over loopback TCP through `bpf(2)` and the socket syscalls
//! (group `net/sockmap`), with hand-assembled programs: element updates and
//! their errnos, removal on close, SK_MSG pass / drop / redirect with apply
//! and cork bytes, SK_SKB parser and verdict redirects between two
//! connections, and the exclusion of TLS and ESP-in-TCP sockets.

use alloc::vec;
use alloc::vec::Vec;

use crate::abi_test_support::*;
use narf_net::ktls as k;

use super::{SocketFile, SocketOpResult, SocketState};

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const IPPROTO_TCP: u64 = 6;
const TCP_ULP: u64 = 31;
const SOL_TLS: u64 = 282;
const SOL_SOCKET: u64 = 1;
const SO_COOKIE: u64 = 57;
const LO: [u8; 4] = [127, 0, 0, 1];

const BPF_MAP_CREATE: u64 = 0;
const BPF_MAP_LOOKUP_ELEM: u64 = 1;
const BPF_MAP_UPDATE_ELEM: u64 = 2;
const BPF_MAP_DELETE_ELEM: u64 = 3;
const BPF_MAP_GET_NEXT_KEY: u64 = 4;
const BPF_PROG_LOAD: u64 = 5;
const BPF_PROG_ATTACH: u64 = 8;
const BPF_OBJ_GET_INFO_BY_FD: u64 = 15;
const BPF_LINK_CREATE: u64 = 28;
const BPF_MAP_TYPE_SOCKMAP: u32 = 15;
const BPF_MAP_TYPE_SOCKHASH: u32 = 18;
const BPF_PROG_TYPE_SK_SKB: u32 = 14;
const BPF_PROG_TYPE_SK_MSG: u32 = 16;
const BPF_SK_SKB_STREAM_PARSER: u32 = 4;
const BPF_SK_SKB_STREAM_VERDICT: u32 = 5;
const BPF_SK_MSG_VERDICT: u32 = 7;
const BPF_SK_SKB_VERDICT: u32 = 38;
const BPF_LINK_TYPE_SOCKMAP: u32 = 14;
const ATTR_LEN: usize = 128;

struct Fd(u64);

impl Drop for Fd {
    fn drop(&mut self) {
        let _ = call(Syscall::Close.raw(), a0(self.0));
    }
}

fn fd_of(r: Option<i64>, what: &'static str) -> Result<Fd, &'static str> {
    r.filter(|v| *v >= 0).map(|v| Fd(v as u64)).ok_or(what)
}

// ── sockets ────────────────────────────────────────────────────────

fn open(kind: u64) -> Result<Fd, &'static str> {
    fd_of(
        call(
            Syscall::SocketOpen.raw(),
            a2(AF_INET, kind | SOCK_NONBLOCK, 0),
        ),
        "socket() failed",
    )
}

fn sa(port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&LO);
    b
}

/// A loopback connection: `(listener, client, server)`.
fn tcp_pair(port: u16) -> Result<(Fd, Fd, Fd), &'static str> {
    let listener = open(SOCK_STREAM)?;
    let a = sa(port);
    if call(
        Syscall::SocketBind.raw(),
        a2(listener.0, a.as_ptr() as u64, 16),
    ) != Some(0)
        || call(Syscall::SocketListen.raw(), a1(listener.0, 4)) != Some(0)
    {
        return Err("bind/listen failed");
    }
    let client = open(SOCK_STREAM)?;
    let _ = call(
        Syscall::SocketConnect.raw(),
        a2(client.0, a.as_ptr() as u64, 16),
    );
    let server = fd_of(
        call(
            Syscall::SocketAccept4.raw(),
            a3(listener.0, 0, 0, SOCK_NONBLOCK),
        ),
        "accept failed",
    )?;
    Ok((listener, client, server))
}

fn send(fd: &Fd, buf: &[u8]) -> Option<i64> {
    call(
        Syscall::SocketSend.raw(),
        a4(fd.0, buf.as_ptr() as u64, buf.len() as u64, 0, 0),
    )
}

/// Everything waiting on `fd`, or the errno when nothing is.
fn recv_all(fd: &Fd) -> Result<Vec<u8>, i64> {
    let mut buf = [0u8; 256];
    let r = call(
        Syscall::SocketRecv.raw(),
        a4(fd.0, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0),
    )
    .unwrap_or(EIO);
    if r < 0 {
        return Err(r);
    }
    Ok(buf[..r as usize].to_vec())
}

fn setopt(fd: &Fd, level: u64, name: u64, val: &[u8]) -> Option<i64> {
    call(
        Syscall::SocketSetSockOpt.raw(),
        a4(fd.0, level, name, val.as_ptr() as u64, val.len() as u64),
    )
}

fn cookie(fd: &Fd) -> u64 {
    let mut out = [0u8; 8];
    let mut len = 8i32.to_ne_bytes();
    let _ = call(
        Syscall::SocketGetSockOpt.raw(),
        a4(
            fd.0,
            SOL_SOCKET,
            SO_COOKIE,
            out.as_mut_ptr() as u64,
            len.as_mut_ptr() as u64,
        ),
    );
    u64::from_ne_bytes(out)
}

/// `tls_crypto_info_init`-shaped key material for TLS 1.2 AES-GCM-128.
fn tls_info() -> Vec<u8> {
    let cipher = k::TLS_CIPHER_AES_GCM_128;
    let len = k::cipher_desc(cipher).map_or(40, |d| d.info_len);
    let mut b = vec![1u8; len];
    b[..2].copy_from_slice(&k::TLS_1_2_VERSION.to_ne_bytes());
    b[2..4].copy_from_slice(&cipher.to_ne_bytes());
    b
}

// ── bpf(2) ─────────────────────────────────────────────────────────

fn put32(a: &mut [u8; ATTR_LEN], off: usize, v: u32) {
    a[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(a: &mut [u8; ATTR_LEN], off: usize, v: u64) {
    a[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn bpf(cmd: u64, attr: &mut [u8; ATTR_LEN]) -> Option<i64> {
    call(
        Syscall::Bpf.raw(),
        a2(cmd, attr.as_mut_ptr() as u64, ATTR_LEN as u64),
    )
}

fn map_create(kind: u32, key: u32, value: u32, max: u32, flags: u32) -> Option<i64> {
    let mut a = [0u8; ATTR_LEN];
    put32(&mut a, 0, kind);
    put32(&mut a, 4, key);
    put32(&mut a, 8, value);
    put32(&mut a, 12, max);
    put32(&mut a, 16, flags);
    bpf(BPF_MAP_CREATE, &mut a)
}

fn sockmap(value: u32, max: u32) -> Result<Fd, &'static str> {
    fd_of(
        map_create(BPF_MAP_TYPE_SOCKMAP, 4, value, max, 0),
        "sockmap create failed",
    )
}

/// One element command. An empty `key` is a NULL one: the address of an empty
/// slice is not zero, and the kernel would read a key there.
fn elem(cmd: u64, map: &Fd, key: &[u8], value: u64, flags: u64) -> Option<i64> {
    let key = if key.is_empty() {
        0
    } else {
        key.as_ptr() as u64
    };
    let mut a = [0u8; ATTR_LEN];
    put32(&mut a, 0, map.0 as u32);
    put64(&mut a, 8, key);
    put64(&mut a, 16, value);
    put64(&mut a, 24, flags);
    bpf(cmd, &mut a)
}

/// `BPF_MAP_UPDATE_ELEM` with the socket fd `sock` as an 8-byte value.
fn update(map: &Fd, key: u32, sock: u64, flags: u64) -> Option<i64> {
    let v = sock;
    elem(
        BPF_MAP_UPDATE_ELEM,
        map,
        &key.to_le_bytes(),
        &v as *const u64 as u64,
        flags,
    )
}

fn lookup(map: &Fd, key: u32) -> Result<u64, i64> {
    let mut out = [0u8; 8];
    match elem(
        BPF_MAP_LOOKUP_ELEM,
        map,
        &key.to_le_bytes(),
        out.as_mut_ptr() as u64,
        0,
    ) {
        Some(0) => Ok(u64::from_ne_bytes(out)),
        r => Err(r.unwrap_or(EIO)),
    }
}

fn delete(map: &Fd, key: u32) -> Option<i64> {
    elem(BPF_MAP_DELETE_ELEM, map, &key.to_le_bytes(), 0, 0)
}

/// One BPF instruction in the uapi encoding.
fn ins(out: &mut Vec<u8>, code: u8, dst: u8, src: u8, off: i16, imm: i32) {
    out.push(code);
    out.push((src << 4) | dst);
    out.extend_from_slice(&off.to_le_bytes());
    out.extend_from_slice(&imm.to_le_bytes());
}

fn mov_imm(p: &mut Vec<u8>, dst: u8, v: i32) {
    ins(p, 0xb7, dst, 0, 0, v);
}

fn ld_map(p: &mut Vec<u8>, dst: u8, map: &Fd) {
    ins(p, 0x18, dst, 1, 0, map.0 as i32);
    ins(p, 0, 0, 0, 0, 0);
}

fn kcall(p: &mut Vec<u8>, name: &str) {
    ins(p, 0x85, 0, 2, 0, narf_bpf::kfunc::id_for(name));
}

fn exit(p: &mut Vec<u8>) {
    ins(p, 0x95, 0, 0, 0, 0);
}

/// `return v`.
fn ret(v: i32) -> Vec<u8> {
    let mut p = Vec::new();
    mov_imm(&mut p, 0, v);
    exit(&mut p);
    p
}

/// `return helper(ctx, map, key, flags)`.
fn redirect(helper: &str, map: &Fd, key: i32, flags: i32) -> Vec<u8> {
    let mut p = Vec::new();
    ld_map(&mut p, 2, map);
    mov_imm(&mut p, 3, key);
    mov_imm(&mut p, 4, flags);
    kcall(&mut p, helper);
    exit(&mut p);
    p
}

fn load(kind: u32, insns: &[u8]) -> Result<Fd, &'static str> {
    let license = b"GPL\0";
    let mut a = [0u8; ATTR_LEN];
    put32(&mut a, 0, kind);
    put32(&mut a, 4, (insns.len() / 8) as u32);
    put64(&mut a, 8, insns.as_ptr() as u64);
    put64(&mut a, 16, license.as_ptr() as u64);
    fd_of(
        bpf(BPF_PROG_LOAD, &mut a),
        "BPF_PROG_LOAD of a sockmap program failed",
    )
}

/// `BPF_PROG_ATTACH` of `prog` to `map`.
fn attach(map: &Fd, prog: &Fd, attach_type: u32) -> Option<i64> {
    let mut a = [0u8; ATTR_LEN];
    put32(&mut a, 0, map.0 as u32);
    put32(&mut a, 4, prog.0 as u32);
    put32(&mut a, 8, attach_type);
    bpf(BPF_PROG_ATTACH, &mut a)
}

/// A sockmap with `prog` attached as `attach_type`, then `socks` at keys
/// 0, 1, ….
fn map_with(map: &Fd, prog: &[(u32, &[u8])], socks: &[&Fd]) -> Result<Vec<Fd>, &'static str> {
    let mut progs = Vec::new();
    for (attach_type, insns) in prog {
        let kind = if *attach_type == BPF_SK_MSG_VERDICT {
            BPF_PROG_TYPE_SK_MSG
        } else {
            BPF_PROG_TYPE_SK_SKB
        };
        let p = load(kind, insns)?;
        if attach(map, &p, *attach_type) != Some(0) {
            return Err("BPF_PROG_ATTACH to a sockmap failed");
        }
        progs.push(p);
    }
    for (i, s) in socks.iter().enumerate() {
        if update(map, i as u32, s.0, 0) != Some(0) {
            return Err("adding a connected TCP socket to a sockmap failed");
        }
    }
    Ok(progs)
}

// ── tests ──────────────────────────────────────────────────────────

/// Element updates and their errnos in `sock_map_update_elem_sys` order,
/// cookie lookups, `get_next_key`, delete, and removal on close.
fn smoke_sockmap_update_lookup_delete() -> TestResult {
    with_setup(|| {
        if map_create(BPF_MAP_TYPE_SOCKMAP, 8, 8, 4, 0) != Some(EINVAL)
            || map_create(BPF_MAP_TYPE_SOCKMAP, 4, 8, 4, 1) != Some(EINVAL)
            || map_create(BPF_MAP_TYPE_SOCKHASH, 4, 3, 4, 0) != Some(EINVAL)
        {
            return Err("a sockmap shape Linux refuses was created");
        }
        let map = sockmap(8, 4)?;
        let narrow = sockmap(4, 4)?;
        let (_l, client, server) = tcp_pair(47_610)?;
        if update(&map, 0, 999, 0) != Some(EBADF) || update(&map, 0, map.0, 0) != Some(ENOTSOCK) {
            return Err("a bad fd or a non-socket was not EBADF / ENOTSOCK");
        }
        let fresh = open(SOCK_STREAM)?;
        let udp = open(SOCK_DGRAM)?;
        if update(&map, 0, fresh.0, 0) != Some(EOPNOTSUPP)
            || update(&map, 0, udp.0, 0) != Some(EOPNOTSUPP)
        {
            return Err("an unconnected TCP or a UDP socket was not EOPNOTSUPP");
        }
        if update(&map, 4, server.0, 0) != Some(E2BIG)
            || update(&map, 0, server.0, 4) != Some(EINVAL)
            || update(&map, 0, server.0, 2) != Some(ENOENT)
        {
            return Err("sockmap key / flags checks are wrong");
        }
        if update(&map, 0, server.0, 0) != Some(0)
            || update(&map, 0, client.0, 1) != Some(EEXIST)
            || update(&map, 1, client.0, 1) != Some(0)
        {
            return Err("adding connected sockets failed");
        }
        if lookup(&map, 0) != Ok(cookie(&server)) || lookup(&map, 1) != Ok(cookie(&client)) {
            return Err("lookup did not return the socket cookie");
        }
        if lookup(&map, 2) != Err(ENOENT) {
            return Err("lookup of an empty slot was not ENOENT");
        }
        let v = server.0 as u32;
        if elem(
            BPF_MAP_UPDATE_ELEM,
            &narrow,
            &0u32.to_le_bytes(),
            &v as *const u32 as u64,
            0,
        ) != Some(0)
            || lookup(&narrow, 0) != Err(ENOSPC)
        {
            return Err("a 4-byte value map did not take an fd or refuse lookup with ENOSPC");
        }
        // get_next_key: from no key, 0; from 0, 1; from 3, the end.
        let mut next = [0u8; 4];
        if elem(BPF_MAP_GET_NEXT_KEY, &map, &[], next.as_mut_ptr() as u64, 0) != Some(0)
            || next != 0u32.to_le_bytes()
        {
            return Err("get_next_key from no key did not give 0");
        }
        let _ = elem(
            BPF_MAP_GET_NEXT_KEY,
            &map,
            &0u32.to_le_bytes(),
            next.as_mut_ptr() as u64,
            0,
        );
        if next != 1u32.to_le_bytes()
            || elem(
                BPF_MAP_GET_NEXT_KEY,
                &map,
                &3u32.to_le_bytes(),
                next.as_mut_ptr() as u64,
                0,
            ) != Some(ENOENT)
        {
            return Err("get_next_key did not walk the indices");
        }
        // Delete: an empty sockmap slot is EINVAL (__sock_map_delete).
        if delete(&map, 1) != Some(0) || delete(&map, 1) != Some(EINVAL) {
            return Err("sockmap delete errnos are wrong");
        }
        // Closing the socket takes it out of every map.
        drop(server);
        if lookup(&map, 0) != Err(ENOENT) || delete(&narrow, 0) != Some(EINVAL) {
            return Err("a closed socket stayed in its sockmap");
        }
        // Sockhash: a missing key is ENOENT. The peer's close left `client` in
        // CLOSE_WAIT, which a map does not take (`sock_map_sk_state_allowed`).
        let hash = fd_of(
            map_create(BPF_MAP_TYPE_SOCKHASH, 4, 8, 2, 0),
            "sockhash create failed",
        )?;
        if update(&hash, 7, client.0, 0) != Some(EOPNOTSUPP) {
            return Err("a socket in CLOSE_WAIT went into a sockhash");
        }
        let (_l2, client, _server) = tcp_pair(47_611)?;
        if update(&hash, 7, client.0, 0) != Some(0)
            || lookup(&hash, 7) != Ok(cookie(&client))
            || delete(&hash, 8) != Some(ENOENT)
            || delete(&hash, 7) != Some(0)
        {
            return Err("sockhash update / lookup / delete are wrong");
        }
        Ok(())
    })
}
kernel_test_in!("net/sockmap", smoke_sockmap_update_lookup_delete);

/// `sock_map_unhash`: sockets that stay open leave their map when their
/// connection ends (both FINs sent, or `connect(AF_UNSPEC)` and a close with
/// unread data, which reset the peer), and a listener when it is shut
/// down. One FIN is not enough.
fn smoke_sockmap_leaves_map_at_tcp_close() -> TestResult {
    const SHUT_RD: u64 = 0;
    const SHUT_WR: u64 = 1;
    let shut = |fd: &Fd, how: u64| call(Syscall::SocketShutdown.raw(), a1(fd.0, how));
    with_setup(|| {
        let map = sockmap(8, 4)?;
        let in_map = |k: u32| lookup(&map, k).is_ok();
        let (listener, client, server) = tcp_pair(47_612)?;
        if update(&map, 0, client.0, 0) != Some(0)
            || update(&map, 1, server.0, 0) != Some(0)
            || update(&map, 2, listener.0, 0) != Some(0)
        {
            return Err("setup failed");
        }
        if shut(&client, SHUT_WR) != Some(0) || !in_map(0) || !in_map(1) {
            return Err("a half-closed connection left its map");
        }
        if shut(&server, SHUT_WR) != Some(0) || in_map(0) || in_map(1) {
            return Err("a connection both ends finished stayed in its map");
        }
        if shut(&listener, SHUT_WR) != Some(0) || !in_map(2) {
            return Err("shutdown(SHUT_WR) of a listener took it out of its map");
        }
        if shut(&listener, SHUT_RD) != Some(0) || in_map(2) {
            return Err("a stopped listener stayed in its map");
        }

        let (_l, client, server) = tcp_pair(47_613)?;
        if update(&map, 0, client.0, 0) != Some(0) || update(&map, 1, server.0, 0) != Some(0) {
            return Err("setup of the disconnected pair failed");
        }
        let unspec = [0u8; 16];
        let _ = call(
            Syscall::SocketConnect.raw(),
            a2(client.0, unspec.as_ptr() as u64, 16),
        );
        if in_map(0) || in_map(1) {
            return Err("connect(AF_UNSPEC) left a socket in its map");
        }

        let (_l, client, server) = tcp_pair(47_614)?;
        if update(&map, 1, server.0, 0) != Some(0) || send(&server, b"unread") != Some(6) {
            return Err("setup of the reset pair failed");
        }
        drop(client);
        if in_map(1) {
            return Err("a socket reset by its peer stayed in its map");
        }
        Ok(())
    })
}
kernel_test_in!("net/sockmap", smoke_sockmap_leaves_map_at_tcp_close);

/// The SK_MSG verdict on `send`: pass, drop (`EACCES`), redirect to another
/// socket's egress and ingress, `bpf_msg_apply_bytes` and
/// `bpf_msg_cork_bytes`, each on a fresh connection.
fn smoke_sockmap_msg_verdicts_over_tcp() -> TestResult {
    with_setup(|| {
        // Pass.
        let (_l, c, s) = tcp_pair(47_620)?;
        let map = sockmap(8, 4)?;
        let _p = map_with(&map, &[(BPF_SK_MSG_VERDICT, &ret(1))], &[&c])?;
        if send(&c, b"hello") != Some(5) || recv_all(&s).as_deref() != Ok(&b"hello"[..]) {
            return Err("an SK_PASS verdict did not deliver the message");
        }

        // Drop.
        let (_l, c, s) = tcp_pair(47_621)?;
        let map = sockmap(8, 4)?;
        let _p = map_with(&map, &[(BPF_SK_MSG_VERDICT, &ret(0))], &[&c])?;
        if send(&c, b"hello") != Some(EACCES) || recv_all(&s) != Err(EAGAIN) {
            return Err("an SK_DROP verdict was not EACCES with nothing delivered");
        }

        // Redirect to key 1's egress, then to its ingress.
        for (port, flags) in [(47_622u16, 0), (47_624, 1)] {
            let (_l1, c1, s1) = tcp_pair(port)?;
            let (_l2, c2, s2) = tcp_pair(port + 1)?;
            let map = sockmap(8, 4)?;
            let prog = redirect("bpf_msg_redirect_map", &map, 1, flags);
            let _p = map_with(&map, &[(BPF_SK_MSG_VERDICT, &prog)], &[&c1, &c2])?;
            if send(&c1, b"moved") != Some(5) {
                return Err("a redirected send was not counted as sent");
            }
            if recv_all(&s1) != Err(EAGAIN) {
                return Err("a redirected message also reached its own peer");
            }
            let got = if flags == 0 {
                recv_all(&s2)
            } else {
                recv_all(&c2)
            };
            if got.as_deref() != Ok(&b"moved"[..]) {
                return Err("a redirected message did not reach the target");
            }
        }

        // apply_bytes: the verdict covers 4 bytes; the program runs again on
        // the rest, which starts with 'D' and is dropped.
        let mut apply = Vec::new();
        ins(&mut apply, 0xbf, 6, 1, 0, 0); // r6 = ctx
        mov_imm(&mut apply, 2, 4);
        kcall(&mut apply, "bpf_msg_apply_bytes");
        ins(&mut apply, 0x79, 2, 6, 0, 0); // r2 = data
        ins(&mut apply, 0x79, 3, 6, 8, 0); // r3 = data_end
        mov_imm(&mut apply, 0, 1);
        ins(&mut apply, 0xbf, 4, 2, 0, 0); // r4 = data
        ins(&mut apply, 0x07, 4, 0, 0, 1); // r4 += 1
        ins(&mut apply, 0x2d, 4, 3, 3, 0); // if r4 > data_end goto exit
        ins(&mut apply, 0x71, 5, 2, 0, 0); // r5 = data[0]
        ins(&mut apply, 0x55, 5, 0, 1, i32::from(b'D')); // != 'D' -> exit
        mov_imm(&mut apply, 0, 0);
        exit(&mut apply);
        let (_l, c, s) = tcp_pair(47_626)?;
        let map = sockmap(8, 4)?;
        let _p = map_with(&map, &[(BPF_SK_MSG_VERDICT, &apply)], &[&c])?;
        if send(&c, b"PxxxDyyy") != Some(4) || recv_all(&s).as_deref() != Ok(&b"Pxxx"[..]) {
            return Err("apply_bytes did not split the verdict after 4 bytes");
        }

        // cork_bytes: 8 bytes held back across two 4-byte sends.
        let mut cork = Vec::new();
        mov_imm(&mut cork, 2, 8);
        kcall(&mut cork, "bpf_msg_cork_bytes");
        mov_imm(&mut cork, 0, 1);
        exit(&mut cork);
        let (_l, c, s) = tcp_pair(47_627)?;
        let map = sockmap(8, 4)?;
        let _p = map_with(&map, &[(BPF_SK_MSG_VERDICT, &cork)], &[&c])?;
        if send(&c, b"abcd") != Some(4) || recv_all(&s) != Err(EAGAIN) {
            return Err("a corked message went out before the cork filled");
        }
        if send(&c, b"efgh") != Some(4) || recv_all(&s).as_deref() != Ok(&b"abcdefgh"[..]) {
            return Err("a filled cork did not go out as one message");
        }
        Ok(())
    })
}
kernel_test_in!("net/sockmap", smoke_sockmap_msg_verdicts_over_tcp);

/// Whether poll(2) reports `fd` writable now.
fn pollout(fd: &Fd) -> bool {
    const POLLOUT: u16 = 4;
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(fd.0 as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&POLLOUT.to_ne_bytes());
    let r = call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0));
    r == Some(1) && u16::from_ne_bytes([pfd[6], pfd[7]]) & POLLOUT != 0
}

/// A proxy between two loopback connections whose receiver does not read at
/// first: the sender is stopped and not writable until the receiver reads,
/// its close is not reported while judged and unjudged bytes still wait, and
/// every byte arrives.
fn smoke_sockmap_slow_redirect_over_loopback() -> TestResult {
    with_setup(|| {
        let (_l1, c1, s1) = tcp_pair(47_650)?;
        let (_l2, c2, s2) = tcp_pair(47_651)?;
        let map = sockmap(8, 4)?;
        let verdict = redirect("bpf_sk_redirect_map", &map, 1, 0);
        let _p = map_with(&map, &[(BPF_SK_SKB_STREAM_VERDICT, &verdict)], &[&s1, &s2])?;
        const LIMIT: usize = 4 * 1024 * 1024;
        let byte = |i: usize| (i ^ (i >> 8) ^ (i >> 16)) as u8;
        let mut sent = 0;
        while sent < LIMIT {
            let chunk: Vec<u8> = (sent..sent + 16 * 1024).map(byte).collect();
            match send(&c1, &chunk) {
                Some(n) if n > 0 => sent += n as usize,
                Some(EAGAIN) => break,
                _ => return Err("a send towards a slow redirect failed"),
            }
        }
        if sent >= LIMIT {
            return Err("a slow redirect target did not stop the sender");
        }
        if pollout(&c1) {
            return Err("a sender stopped by a slow redirect is still writable");
        }
        let mut buf = vec![0u8; 16 * 1024];
        let mut got = 0;
        // Read from the receiver until `done`. A work item on another CPU may
        // be the one that moves the rest, so a pause is not the end.
        let mut read_until = |done: &dyn Fn(usize) -> bool| -> Result<usize, &'static str> {
            let end = narf_time::monotonic_ns() + 5_000_000_000;
            while !done(got) {
                let r = call(
                    Syscall::SocketRecv.raw(),
                    a4(c2.0, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0),
                )
                .unwrap_or(EIO);
                if r <= 0 {
                    if narf_time::monotonic_ns() > end {
                        break;
                    }
                    core::hint::spin_loop();
                    continue;
                }
                let n = r as usize;
                if (got..got + n).zip(&buf[..n]).any(|(i, b)| byte(i) != *b) {
                    return Err("a slow redirect changed the stream");
                }
                got += n;
            }
            Ok(got)
        };
        let read = read_until(&|got| got == sent || pollout(&c1))?;
        if read == sent || !pollout(&c1) {
            return Err("a sender is not writable again once the receiver reads");
        }
        drop(c1);
        if recv_all(&s1) != Err(EAGAIN) {
            return Err("end of stream before the last byte was judged");
        }
        if read_until(&|got| got == sent)? != sent {
            return Err("a slow redirect lost bytes");
        }
        if recv_all(&s1) != Ok(Vec::new()) {
            return Err("no end of stream after the last byte");
        }
        Ok(())
    })
}
kernel_test_in!("net/sockmap", smoke_sockmap_slow_redirect_over_loopback);

/// The receive side between two loopback connections: a stream parser and
/// verdict on one socket redirect what its peer writes to the other
/// connection's egress, or into the other socket's own receive queue; an
/// `SK_SKB_VERDICT` attached by link passes or drops; the two receive
/// verdicts exclude each other.
fn smoke_sockmap_skb_parser_verdict_redirect() -> TestResult {
    with_setup(|| {
        // r0 = skb->len: each chunk is one message.
        let mut parser = Vec::new();
        ins(&mut parser, 0x61, 0, 1, 16, 0);
        exit(&mut parser);
        for (port, flags) in [(47_630u16, 0), (47_632, 1)] {
            let (_l1, c1, s1) = tcp_pair(port)?;
            let (_l2, c2, s2) = tcp_pair(port + 1)?;
            let map = sockmap(8, 4)?;
            let verdict = redirect("bpf_sk_redirect_map", &map, 1, flags);
            let _p = map_with(
                &map,
                &[
                    (BPF_SK_SKB_STREAM_PARSER, &parser),
                    (BPF_SK_SKB_STREAM_VERDICT, &verdict),
                ],
                &[&s1, &s2],
            )?;
            if send(&c1, b"ping") != Some(4) {
                return Err("a send into a parsed connection failed");
            }
            if recv_all(&s1) != Err(EAGAIN) {
                return Err("a redirected message reached the parsing socket");
            }
            let got = if flags == 0 {
                recv_all(&c2)
            } else {
                recv_all(&s2)
            };
            if got.as_deref() != Ok(&b"ping"[..]) {
                return Err("an SK_SKB redirect did not reach the other connection");
            }
        }

        // SK_SKB_VERDICT by link: pass, then drop.
        for (port, verdict) in [(47_634u16, 1), (47_635, 0)] {
            let (_l, c, s) = tcp_pair(port)?;
            let map = sockmap(8, 4)?;
            let prog = load(BPF_PROG_TYPE_SK_SKB, &ret(verdict))?;
            let mut a = [0u8; ATTR_LEN];
            put32(&mut a, 0, prog.0 as u32);
            put32(&mut a, 4, map.0 as u32);
            put32(&mut a, 8, BPF_SK_SKB_VERDICT);
            let link = fd_of(bpf(BPF_LINK_CREATE, &mut a), "sockmap link create failed")?;
            let mut info = [0u8; 40];
            let mut a = [0u8; ATTR_LEN];
            put32(&mut a, 0, link.0 as u32);
            put32(&mut a, 4, info.len() as u32);
            put64(&mut a, 8, info.as_mut_ptr() as u64);
            if bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a) != Some(0)
                || info[0..4] != BPF_LINK_TYPE_SOCKMAP.to_ne_bytes()
                || info[16..20] == [0; 4]
                || info[20..24] != BPF_SK_SKB_VERDICT.to_ne_bytes()
            {
                return Err("sockmap link info is wrong");
            }
            // The stream verdict slot is taken by the other kind (EBUSY).
            let other = load(BPF_PROG_TYPE_SK_SKB, &ret(1))?;
            if attach(&map, &other, BPF_SK_SKB_STREAM_VERDICT) != Some(EBUSY) {
                return Err("both receive verdicts could be attached");
            }
            if update(&map, 0, s.0, 0) != Some(0) || send(&c, b"data") != Some(4) {
                return Err("setup of the verdict connection failed");
            }
            let got = recv_all(&s);
            let ok = if verdict == 1 {
                got.as_deref() == Ok(&b"data"[..])
            } else {
                got == Err(EAGAIN)
            };
            if !ok {
                return Err("an SK_SKB_VERDICT did not pass or drop");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/sockmap", smoke_sockmap_skb_parser_verdict_redirect);

/// TLS and sockmap exclude each other (Linux v7.3): a socket with the TLS
/// ULP cannot join a map (`sk_psock_init`: `EINVAL`); a socket in a map
/// attaches the ULP but cannot configure `TLS_TX` / `TLS_RX`
/// (`do_tls_setsockopt_conf`), and a TLS receive through a psock is
/// `EINVAL` (`tls_sw_recvmsg`).
fn smoke_sockmap_and_tls_exclude_each_other() -> TestResult {
    with_setup(|| {
        let map = sockmap(8, 4)?;
        let info = tls_info();
        let (_l, c, s) = tcp_pair(47_640)?;
        if setopt(&s, IPPROTO_TCP, TCP_ULP, b"tls\0") != Some(0) {
            return Err("TCP_ULP tls failed");
        }
        if update(&map, 0, s.0, 0) != Some(EINVAL) {
            return Err("a TLS socket joined a sockmap");
        }
        if update(&map, 1, c.0, 0) != Some(0) {
            return Err("a plain socket could not join the sockmap");
        }
        if setopt(&c, IPPROTO_TCP, TCP_ULP, b"tls\0") != Some(0) {
            return Err("TCP_ULP tls on a sockmap socket failed (Linux attaches it)");
        }
        if setopt(&c, SOL_TLS, u64::from(k::TLS_TX), &info) != Some(EINVAL)
            || setopt(&c, SOL_TLS, u64::from(k::TLS_RX), &info) != Some(EINVAL)
        {
            return Err("TLS_TX / TLS_RX on a sockmap socket was not EINVAL");
        }
        // Out of the map, the psock is gone: TLS configures, and the socket,
        // now with a ULP, cannot rejoin.
        if delete(&map, 1) != Some(0)
            || setopt(&c, SOL_TLS, u64::from(k::TLS_TX), &info) != Some(0)
            || update(&map, 1, c.0, 0) != Some(EINVAL)
        {
            return Err("leaving the sockmap did not lift the TLS exclusion");
        }

        // A TLS receiver that gains a psock (unreachable through the
        // syscalls, which refuse both orders) fails its receives.
        let (_l2, _c2, s2) = tcp_pair(47_641)?;
        if setopt(&s2, IPPROTO_TCP, TCP_ULP, b"tls\0") != Some(0)
            || setopt(&s2, SOL_TLS, u64::from(k::TLS_RX), &info) != Some(0)
        {
            return Err("TLS_RX setup failed");
        }
        let sock = crate::handlers::current_socket_result(s2.0 as u32)
            .map_err(|_| "the TLS receiver is not a socket")?;
        let _psock = sock.psock_attach_for_test();
        if recv_all(&s2) != Err(EINVAL) {
            return Err("a TLS receive through a psock was not EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("net/sockmap", smoke_sockmap_and_tls_exclude_each_other);

/// ESP-in-TCP and sockmap exclude each other: a kernel-TCP socket with the
/// `espintcp` ULP cannot get a psock (`sk_psock_init`: `EINVAL`), and a
/// socket with a psock cannot take `espintcp` (`espintcp_init_sk`:
/// `EBUSY`).
fn smoke_sockmap_and_espintcp_exclude_each_other() -> TestResult {
    use narf_net::tcp::core::__install_test_tcb;
    use narf_net::tcp_stack::{release, remove_tcb, TcpState};

    let wired = |port: u16| {
        let id = __install_test_tcb(
            [10, 0, 2, 15],
            port,
            [10, 0, 2, 2],
            4500,
            TcpState::Established,
        );
        let sock = SocketFile::new(super::AF_INET, super::SOCK_STREAM);
        *sock.state.lock() = SocketState::InetWired {
            tcb_id: id,
            peer_addr: u32::from_be_bytes([10, 0, 2, 2]),
            peer_port: 4500,
        };
        (id, sock)
    };
    let espintcp = |sock: &narf_lib::tcb_arena::TcbArc<SocketFile>| {
        sock.ulp_setsockopt(super::IPPROTO_TCP, super::TCP_ULP, b"espintcp\0")
    };
    let (id1, esp) = wired(31_301);
    let (id2, held) = wired(31_302);
    let result = (|| {
        if !matches!(espintcp(&esp), Some(SocketOpResult::Ok(_))) {
            return Err("espintcp did not attach to a kernel-TCP socket");
        }
        if esp.psock_for_map(|| Ok(())).err() != Some(22) {
            return Err("an espintcp socket got a psock");
        }
        if held.psock_for_map(|| Ok(())).is_err() {
            return Err("a plain kernel-TCP socket did not get a psock");
        }
        match espintcp(&held) {
            Some(SocketOpResult::Err(e)) if e.errno() == 16 => Ok(()),
            _ => Err("espintcp on a socket with a psock was not EBUSY"),
        }
    })();
    drop(esp);
    drop(held);
    for id in [id1, id2] {
        crate::handlers::clear_tcb_owner(id);
        remove_tcb(id);
        release(id);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!("net/sockmap", smoke_sockmap_and_espintcp_exclude_each_other);
