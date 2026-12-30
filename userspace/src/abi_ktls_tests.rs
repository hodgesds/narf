// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - tools/testing/selftests/net/tls.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/tools/testing/selftests/net/tls.c
//   Original authors: Linux kernel TLS selftest contributors (the file carries no copyright line)
//   Ported test cases (named after the selftest each follows) and tls_crypto_info_init key material.
// Related Linux source (v7.3-rc4): net/tls/tls_main.c, net/tls/tls_sw.c.
// Modified for NARF: rewritten as non-blocking kernel tests. 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Kernel TLS over a loopback TCP pair (`net/ktls`): the cases of Linux's
//! `tools/testing/selftests/net/tls.c` that fit a non-blocking kernel test,
//! with the selftests' key material (`tls_crypto_info_init`: every byte
//! after the header is the key generation). Records the tests forge or
//! inspect on the wire come from `narf_net::ktls::RecordCipher`, whose
//! output the `net/ktls` known-answer tests pin to independently computed
//! records.

use crate::abi_test_support::*;
use alloc::vec;
use alloc::vec::Vec;
use narf_net::ktls::{self as k, RecordCipher};

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_NONBLOCK: u64 = 0o4000;
const IPPROTO_TCP: u64 = 6;
const TCP_ULP: u64 = 31;
const SOL_TLS: u64 = 282;
const SOL_SOCKET: u64 = 1;
const SO_RCVLOWAT: u64 = 18;
const MSG_PEEK: u64 = 2;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_EOR: u32 = 0x80;
const MSG_WAITALL: u64 = 0x100;
const MSG_MORE: u64 = 0x8000;
const POLLIN: u16 = 1;
const LO: [u8; 4] = [127, 0, 0, 1];
const V12: u16 = k::TLS_1_2_VERSION;
const V13: u16 = k::TLS_1_3_VERSION;
const CIPHERS: [u16; 4] = [
    k::TLS_CIPHER_AES_GCM_128,
    k::TLS_CIPHER_AES_GCM_256,
    k::TLS_CIPHER_CHACHA20_POLY1305,
    k::TLS_CIPHER_AES_CCM_128,
];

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

/// A listener and a connected, accepted pair (`ulp_sock_pair` without the
/// ULP): `(listener, client, server)`.
fn tcp_pair(port: u16) -> Result<(Fd, Fd, Fd), &'static str> {
    let listener = open_tcp()?;
    let a = sa(port);
    if call(
        Syscall::SocketBind.raw(),
        a2(listener.0, a.as_ptr() as u64, 16),
    ) != Some(0)
    {
        return Err("bind failed");
    }
    if call(Syscall::SocketListen.raw(), a1(listener.0, 4)) != Some(0) {
        return Err("listen failed");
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
    Ok((listener, client, server))
}

fn setopt(fd: &Fd, level: u64, name: u64, val: &[u8]) -> Option<i64> {
    call(
        Syscall::SocketSetSockOpt.raw(),
        a4(fd.0, level, name, val.as_ptr() as u64, val.len() as u64),
    )
}

/// `getsockopt` into `len` bytes: `(result, bytes, optlen)`.
fn getopt(fd: &Fd, level: u64, name: u64, len: usize) -> (Option<i64>, Vec<u8>, i32) {
    let mut out = vec![0xAAu8; len.max(1)];
    let mut olen = (len as i32).to_ne_bytes();
    let r = call(
        Syscall::SocketGetSockOpt.raw(),
        a4(
            fd.0,
            level,
            name,
            out.as_mut_ptr() as u64,
            olen.as_mut_ptr() as u64,
        ),
    );
    (r, out, i32::from_ne_bytes(olen))
}

fn ulp(fd: &Fd) -> Option<i64> {
    setopt(fd, IPPROTO_TCP, TCP_ULP, b"tls\0")
}

/// `tls_crypto_info_init(version, cipher, &info, generation)`.
fn info(version: u16, cipher: u16, generation: u8) -> Vec<u8> {
    let len = k::cipher_desc(cipher).map_or(40, |d| d.info_len);
    let mut b = vec![generation; len];
    b[..2].copy_from_slice(&version.to_ne_bytes());
    b[2..4].copy_from_slice(&cipher.to_ne_bytes());
    b
}

/// `ulp_sock_pair` + keys: client transmits, server receives.
fn tls_pair(port: u16, version: u16, cipher: u16) -> Result<(Fd, Fd, Fd), &'static str> {
    let (l, c, s) = tcp_pair(port)?;
    if ulp(&c) != Some(0) || ulp(&s) != Some(0) {
        return Err("TCP_ULP tls on an established pair failed");
    }
    let i = info(version, cipher, 0);
    if setopt(&c, SOL_TLS, k::TLS_TX as u64, &i) != Some(0) {
        return Err("TLS_TX failed");
    }
    if setopt(&s, SOL_TLS, k::TLS_RX as u64, &i) != Some(0) {
        return Err("TLS_RX failed");
    }
    Ok((l, c, s))
}

/// `ccm(aes)` may be absent from a build: those variants are skipped.
fn have_cipher(cipher: u16) -> bool {
    k::cipher_desc(cipher).is_some_and(|d| RecordCipher::new(d, &info(V12, cipher, 0)).is_ok())
}

fn send(fd: &Fd, buf: &[u8], flags: u64) -> Option<i64> {
    call(
        Syscall::SocketSend.raw(),
        a4(fd.0, buf.as_ptr() as u64, buf.len() as u64, flags, 0),
    )
}

fn recv(fd: &Fd, buf: &mut [u8], flags: u64) -> Option<i64> {
    call(
        Syscall::SocketRecv.raw(),
        a4(fd.0, buf.as_mut_ptr() as u64, buf.len() as u64, flags, 0),
    )
}

/// One `cmsghdr` + payload, `CMSG_SPACE`-padded.
fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((16 + data.len()) as u64).to_ne_bytes());
    v.extend_from_slice(&level.to_ne_bytes());
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(data);
    v.resize(v.len().next_multiple_of(8), 0);
    v
}

fn sendmsg(fd: &Fd, buf: &[u8], control: &[u8], flags: u64) -> Option<i64> {
    let mut iov = [0u8; 16];
    iov[..8].copy_from_slice(&(buf.as_ptr() as u64).to_ne_bytes());
    iov[8..].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
    let mut hdr = [0u8; 56];
    hdr[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_ne_bytes());
    if !control.is_empty() {
        hdr[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
        hdr[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
    }
    call(
        Syscall::SocketSendMsg.raw(),
        a2(fd.0, hdr.as_ptr() as u64, flags),
    )
}

/// `tls_send_cmsg`: one record of `record_type`.
fn send_typed(fd: &Fd, record_type: u8, buf: &[u8], flags: u64) -> Option<i64> {
    sendmsg(
        fd,
        buf,
        &cmsg(SOL_TLS as i32, k::TLS_SET_RECORD_TYPE, &[record_type]),
        flags,
    )
}

/// What one `recvmsg` returned: `(ret, msg_flags, TLS record type)`.
fn recvmsg(fd: &Fd, buf: &mut [u8], flags: u64) -> (i64, u32, Option<u8>) {
    let mut control = [0u8; 64];
    let mut iov = [0u8; 16];
    iov[..8].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
    iov[8..].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
    let mut hdr = [0u8; 56];
    hdr[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_ne_bytes());
    hdr[32..40].copy_from_slice(&(control.as_mut_ptr() as u64).to_ne_bytes());
    hdr[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
    let ret = call(
        Syscall::SocketRecvMsg.raw(),
        a2(fd.0, hdr.as_mut_ptr() as u64, flags),
    )
    .unwrap_or(i64::MIN);
    let controllen = u64::from_ne_bytes(hdr[40..48].try_into().unwrap_or([0; 8])) as usize;
    let mut record_type = None;
    if controllen >= 17 {
        let level = i32::from_ne_bytes(control[8..12].try_into().unwrap_or([0; 4]));
        let kind = i32::from_ne_bytes(control[12..16].try_into().unwrap_or([0; 4]));
        if (level, kind) == (SOL_TLS as i32, k::TLS_GET_RECORD_TYPE) {
            record_type = Some(control[16]);
        }
    }
    let flags = u32::from_ne_bytes(hdr[48..52].try_into().unwrap_or([0; 4]));
    (ret, flags, record_type)
}

fn poll_in(fd: &Fd) -> Option<i64> {
    let mut pfd = [0u8; 8];
    pfd[..4].copy_from_slice(&(fd.0 as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&POLLIN.to_ne_bytes());
    call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0))
}

/// A record sealed with the selftests' generation-0 keys, as a peer
/// without kTLS would put it on the wire.
fn forge(
    version: u16,
    cipher: u16,
    content_type: u8,
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let i = info(version, cipher, 0);
    let d = k::cipher_desc(cipher).ok_or("no cipher layout")?;
    let mut c = RecordCipher::new(d, &i).map_err(|_| "RecordCipher::new failed")?;
    Ok(c.seal(content_type, data).map_err(|_| "seal failed")?.wire)
}

/// `TCP_ULP` attach rules (`non_established`): unconnected and listening
/// sockets are `ENOTCONN`, a second attach `EEXIST`, an unknown ULP
/// `ENOENT`; `getsockopt(TCP_ULP)` names it; `SOL_TLS` needs the ULP.
fn smoke_ktls_ulp_attach_rules() -> TestResult {
    with_setup(|| {
        let fresh = open_tcp()?;
        if ulp(&fresh) != Some(ENOTCONN) {
            return Err("TCP_ULP on an unconnected socket is not -ENOTCONN");
        }
        let (l, c, s) = tcp_pair(47401)?;
        if ulp(&l) != Some(ENOTCONN) {
            return Err("TCP_ULP on a listener is not -ENOTCONN");
        }
        if setopt(&s, IPPROTO_TCP, TCP_ULP, b"nope") != Some(ENOENT) {
            return Err("an unknown ULP is not -ENOENT");
        }
        if setopt(&c, SOL_TLS, k::TLS_TX as u64, &info(V12, 51, 0)) != Some(ENOPROTOOPT) {
            return Err("SOL_TLS without the ULP is not -ENOPROTOOPT");
        }
        let (r, name, len) = getopt(&c, IPPROTO_TCP, TCP_ULP, 16);
        if r != Some(0) || len != 0 {
            let _ = name;
            return Err("getsockopt(TCP_ULP) without a ULP is not empty");
        }
        if ulp(&c) != Some(0) {
            return Err("TCP_ULP on an established socket failed");
        }
        if ulp(&c) != Some(EEXIST) {
            return Err("a second TCP_ULP is not -EEXIST");
        }
        let (r, name, len) = getopt(&c, IPPROTO_TCP, TCP_ULP, 32);
        if r != Some(0) || len != 16 || &name[..4] != b"tls\0" {
            return Err("getsockopt(TCP_ULP) does not read back \"tls\"");
        }
        if getopt(&c, SOL_TLS, k::TLS_TX as u64, 40).0 != Some(EBUSY) {
            return Err("getsockopt(TLS_TX) before TLS_TX is not -EBUSY");
        }
        // Without keys the socket is still plain TCP.
        if send(&c, b"plain", 0) != Some(5) {
            return Err("send on a keyless TLS socket failed");
        }
        let mut buf = [0u8; 8];
        if recv(&s, &mut buf, 0) != Some(5) || &buf[..5] != b"plain" {
            return Err("plain TCP did not pass through an unkeyed ULP");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_ulp_attach_rules);

/// `bad_cipher`, `getsockopt`, `keysizes` and the reconfiguration rules.
fn smoke_ktls_crypto_info_rules() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tcp_pair(47402)?;
        if ulp(&c) != Some(0) || ulp(&s) != Some(0) {
            return Err("TCP_ULP failed");
        }
        let tx = k::TLS_TX as u64;
        let rx = k::TLS_RX as u64;
        for bad in [
            info(200, 51, 0),
            info(V12, 50, 0),
            info(V12, 59, 0),
            info(V12, 10, 0),
        ] {
            if setopt(&c, SOL_TLS, tx, &bad) != Some(EINVAL) {
                return Err("a bad version / cipher is not -EINVAL");
            }
        }
        let mut short = info(V12, 52, 0);
        short.pop();
        if setopt(&c, SOL_TLS, tx, &short) != Some(EINVAL)
            || setopt(&c, SOL_TLS, tx, &[3, 3]) != Some(EINVAL)
        {
            return Err("a short crypto info is not -EINVAL");
        }
        if setopt(&c, SOL_TLS, tx, &info(V13, k::TLS_CIPHER_ARIA_GCM_128, 0)) != Some(EINVAL) {
            return Err("ARIA on TLS 1.3 is not -EINVAL");
        }
        let gcm256 = info(V12, 52, 7);
        if setopt(&c, SOL_TLS, tx, &gcm256) != Some(0) {
            return Err("TLS_TX AES-GCM-256 failed");
        }
        if setopt(&c, SOL_TLS, tx, &gcm256) != Some(EBUSY) {
            return Err("reconfiguring TLS 1.2 TX is not -EBUSY");
        }
        if setopt(&c, SOL_TLS, rx, &info(V12, 51, 0)) != Some(EINVAL) {
            return Err("RX with another cipher than TX is not -EINVAL");
        }
        let (r, hdr, len) = getopt(&c, SOL_TLS, tx, 4);
        if r != Some(0) || len != 4 || hdr[..4] != gcm256[..4] {
            return Err("getsockopt(TLS_TX) header-only read failed");
        }
        let (r, full, len) = getopt(&c, SOL_TLS, tx, gcm256.len());
        if r != Some(0) || len as usize != gcm256.len() || full != gcm256 {
            return Err("getsockopt(TLS_TX) did not return the crypto info");
        }
        if getopt(&c, SOL_TLS, tx, 3).0 != Some(EINVAL)
            || getopt(&c, SOL_TLS, tx, gcm256.len() - 1).0 != Some(EINVAL)
        {
            return Err("a short getsockopt(TLS_TX) is not -EINVAL");
        }
        if setopt(&s, SOL_TLS, rx, &gcm256) != Some(0) {
            return Err("TLS_RX AES-GCM-256 failed");
        }
        if setopt(&c, SOL_TLS, 99, &[0; 4]) != Some(ENOPROTOOPT)
            || getopt(&c, SOL_TLS, 99, 4).0 != Some(ENOPROTOOPT)
        {
            return Err("an unknown SOL_TLS option is not -ENOPROTOOPT");
        }
        // A record goes out and the read-back sequence moves on.
        if send(&c, b"0123456789", 0) != Some(10) {
            return Err("send failed");
        }
        let (_, after, _) = getopt(&c, SOL_TLS, tx, gcm256.len());
        let seq = u64::from_be_bytes(after[after.len() - 8..].try_into().unwrap_or([0; 8]));
        if seq != 0x0707_0707_0707_0708 {
            return Err("the TX sequence did not advance by one record");
        }
        let mut buf = [0u8; 16];
        if recv(&s, &mut buf, 0) != Some(10) || &buf[..10] != b"0123456789" {
            return Err("the record did not decrypt");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_crypto_info_rules);

/// `base_base` / `bidir` / `recv_nonblock` for every cipher and both
/// versions, and the records really are TLS on the wire.
fn smoke_ktls_variants_round_trip() -> TestResult {
    with_setup(|| {
        let mut port = 47410;
        for version in [V12, V13] {
            for cipher in CIPHERS {
                if !have_cipher(cipher) {
                    continue;
                }
                port += 1;
                let (_l, c, s) = tls_pair(port, version, cipher)?;
                let mut buf = [0u8; 64];
                if recv(&s, &mut buf, MSG_DONTWAIT) != Some(EAGAIN) {
                    return Err("an empty TLS receive is not -EAGAIN");
                }
                if send(&c, b"test_read\0", 0) != Some(10) {
                    return Err("send failed");
                }
                if recv(&s, &mut buf, 0) != Some(10) || &buf[..10] != b"test_read\0" {
                    return Err("record did not round-trip");
                }
                // The reverse direction (`bidir`).
                let i = info(version, cipher, 0);
                if setopt(&s, SOL_TLS, k::TLS_TX as u64, &i) != Some(0)
                    || setopt(&c, SOL_TLS, k::TLS_RX as u64, &i) != Some(0)
                {
                    return Err("bidir keys failed");
                }
                if send(&s, b"back", 0) != Some(4)
                    || recv(&c, &mut buf, 0) != Some(4)
                    || &buf[..4] != b"back"
                {
                    return Err("reverse record did not round-trip");
                }
            }
        }
        // Wire check: a TLS 1.3 record the peer has no keys for.
        let (_l, c, s) = tcp_pair(47430)?;
        if ulp(&c) != Some(0) || setopt(&c, SOL_TLS, k::TLS_TX as u64, &info(V13, 51, 0)) != Some(0)
        {
            return Err("TX setup failed");
        }
        if send(&c, b"hello", 0) != Some(5) {
            return Err("send failed");
        }
        let mut raw = [0u8; 64];
        let n = recv(&s, &mut raw, 0).unwrap_or(0) as usize;
        let expect = forge(V13, 51, k::TLS_RECORD_TYPE_DATA, b"hello")?;
        if raw[..n] != expect[..] {
            return Err("the TLS 1.3 record on the wire is not the expected one");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_variants_round_trip);

/// `msg_more`, `msg_more_unsent`, `msg_eor`, `tls_12_tx_max_payload_len`
/// (records parsed off the wire) and `TLS_TX_MAX_PAYLOAD_LEN` rules.
fn smoke_ktls_record_boundaries() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tls_pair(47440, V12, 51)?;
        let mut buf = [0u8; 64];
        if send(&c, b"0123456789", MSG_MORE) != Some(10) {
            return Err("MSG_MORE send failed");
        }
        if recv(&s, &mut buf, MSG_DONTWAIT) != Some(EAGAIN) {
            return Err("a MSG_MORE record was sent before it closed");
        }
        if setopt(
            &c,
            SOL_TLS,
            k::TLS_TX_MAX_PAYLOAD_LEN as u64,
            &128u16.to_ne_bytes(),
        ) != Some(EBUSY)
        {
            return Err("TLS_TX_MAX_PAYLOAD_LEN with an open record is not -EBUSY");
        }
        if send(&c, b"x", MSG_MORE | MSG_EOR as u64) != Some(EINVAL) {
            return Err("MSG_MORE | MSG_EOR is not -EINVAL");
        }
        if send(&c, b"abcdefghij", 0) != Some(10) {
            return Err("closing send failed");
        }
        if recv(&s, &mut buf, MSG_WAITALL) != Some(20) || &buf[..20] != b"0123456789abcdefghij" {
            return Err("the MSG_MORE data was not one record");
        }
        let (_l2, c2, s2) = tcp_pair(47441)?;
        if ulp(&c2) != Some(0)
            || setopt(&c2, SOL_TLS, k::TLS_TX as u64, &info(V12, 51, 0)) != Some(0)
        {
            return Err("TX setup failed");
        }
        for (v, want) in [(63u16, EINVAL), (16385, EINVAL), (128, 0)] {
            if setopt(
                &c2,
                SOL_TLS,
                k::TLS_TX_MAX_PAYLOAD_LEN as u64,
                &v.to_ne_bytes(),
            ) != Some(want)
            {
                return Err("TLS_TX_MAX_PAYLOAD_LEN bounds differ from Linux");
            }
        }
        let (r, v, len) = getopt(&c2, SOL_TLS, k::TLS_TX_MAX_PAYLOAD_LEN as u64, 4);
        if r != Some(0) || len != 2 || v[..2] != 128u16.to_ne_bytes() {
            return Err("getsockopt(TLS_TX_MAX_PAYLOAD_LEN) did not read back");
        }
        let tx = [0u8; 1024];
        if send(&c2, &tx, 0) != Some(1024) {
            return Err("1024-byte send failed");
        }
        let mut raw = vec![0u8; 4096];
        let n = recv(&s2, &mut raw, 0).unwrap_or(0) as usize;
        let (mut at, mut total) = (0, 0);
        while at + 5 <= n {
            let len = usize::from(u16::from_be_bytes([raw[at + 3], raw[at + 4]]));
            let plain = len - 24;
            if raw[at] != 23 || plain > 128 {
                return Err("a record exceeds TLS_TX_MAX_PAYLOAD_LEN");
            }
            total += plain;
            at += 5 + len;
        }
        if total != 1024 || at != n {
            return Err("the records do not carry the 1024 bytes");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_record_boundaries);

/// `control_msg`, `control_msg_nomerge`, `data_control_data`,
/// `cmsg_msg_more`, `msg_more_then_cmsg` and a non-`SOL_TLS` control buffer.
fn smoke_ktls_control_records() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tls_pair(47450, V13, 51)?;
        let mut buf = [0u8; 16];
        if send_typed(&c, 100, b"test_read\0", 0) != Some(10) {
            return Err("TLS_SET_RECORD_TYPE send failed");
        }
        if recv(&s, &mut buf, 0) != Some(EIO) {
            return Err("a control record read without a cmsg buffer is not -EIO");
        }
        let (r, _, t) = recvmsg(&s, &mut buf, MSG_PEEK | MSG_WAITALL);
        if r != 10 || t != Some(100) || &buf[..10] != b"test_read\0" {
            return Err("peeking the control record failed");
        }
        let (r, f, t) = recvmsg(&s, &mut buf, 0);
        if r != 10 || t != Some(100) || f & MSG_EOR == 0 {
            return Err("the control record did not read with its type and MSG_EOR");
        }
        // Two control records never merge.
        let _ = send_typed(&c, 100, b"1111\0", 0);
        let _ = send_typed(&c, 100, b"2222\0", 0);
        let (r1, _, _) = recvmsg(&s, &mut buf, MSG_PEEK);
        let (r2, _, _) = recvmsg(&s, &mut buf, 0);
        let (r3, _, t3) = recvmsg(&s, &mut buf, 0);
        if (r1, r2, r3, t3) != (5, 5, 5, Some(100)) || &buf[..5] != b"2222\0" {
            return Err("control records merged");
        }
        // data, control, data: a read stops at the type change.
        let _ = send(&c, b"1111\0", 0);
        let _ = send_typed(&c, 100, b"2222\0", 0);
        let _ = send(&c, b"3333\0", 0);
        if recv(&s, &mut buf, MSG_PEEK) != Some(5) || recv(&s, &mut buf, 0) != Some(5) {
            return Err("a data read crossed into a control record");
        }
        let (r, _, t) = recvmsg(&s, &mut buf, 0);
        if (r, t) != (5, Some(100)) || recv(&s, &mut buf, 0) != Some(5) || &buf[..5] != b"3333\0" {
            return Err("data / control / data order broke");
        }
        if send_typed(&c, 100, b"x", MSG_MORE) != Some(EINVAL) {
            return Err("TLS_SET_RECORD_TYPE with MSG_MORE is not -EINVAL");
        }
        let prio = cmsg(SOL_SOCKET as i32, 12, &0u32.to_ne_bytes());
        if sendmsg(&c, b"x", &prio, 0) != Some(EINVAL) {
            return Err("a control buffer with no SOL_TLS record is not -EINVAL");
        }
        // An open MSG_MORE record goes out as data before the typed one.
        let _ = send(&c, b"abc", MSG_MORE);
        let _ = send_typed(&c, 100, b"ctl", 0);
        let (r, _, t) = recvmsg(&s, &mut buf, 0);
        let (r2, _, t2) = recvmsg(&s, &mut buf, 0);
        if (r, t, r2, t2) != (3, Some(23), 3, Some(100)) {
            return Err("the open record was not closed before the typed one");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_control_records);

/// `recv_partial`, `recv_peek*`, `recv_lowat`, `multiple_send_single_recv`,
/// `single_send_multiple_recv_non_align`, `pollin`, `poll_wait_split`.
fn smoke_ktls_read_semantics() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tls_pair(47460, V12, 54)?;
        let mut buf = [0u8; 64];
        let _ = send(&c, b"test_read_partial\0", 0);
        if recv(&s, &mut buf, MSG_WAITALL) != Some(18) || &buf[..18] != b"test_read_partial\0" {
            return Err("recv_partial: whole record read failed");
        }
        let _ = send(&c, b"test_read_peek", 0);
        let _ = send(&c, b"_mult_recs\0", 0);
        if recv(&s, &mut buf[..25], MSG_PEEK | MSG_WAITALL) != Some(25)
            || &buf[..25] != b"test_read_peek_mult_recs\0"
        {
            return Err("a peek did not span two records");
        }
        for _ in 0..3 {
            if recv(&s, &mut buf[..14], MSG_PEEK) != Some(14) {
                return Err("repeated peeks moved the data");
            }
        }
        if recv(&s, &mut buf[..25], MSG_WAITALL) != Some(25)
            || &buf[..25] != b"test_read_peek_mult_recs\0"
        {
            return Err("reading two records after a peek failed");
        }
        // recv_lowat.
        let lowat = 8i32.to_ne_bytes();
        if setopt(&s, SOL_SOCKET, SO_RCVLOWAT, &lowat) != Some(0) {
            return Err("SO_RCVLOWAT failed");
        }
        let _ = send(&c, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 0);
        let _ = send(&c, &[0, 1, 2, 3, 4], 0);
        if recv(&s, &mut buf[..1], MSG_WAITALL) != Some(1)
            || recv(&s, &mut buf[1..7], MSG_WAITALL) != Some(6)
            || recv(&s, &mut buf[7..17], 0) != Some(8)
            || buf[..15] != [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4]
        {
            return Err("SO_RCVLOWAT did not gather across records");
        }
        let _ = setopt(&s, SOL_SOCKET, SO_RCVLOWAT, &1i32.to_ne_bytes());
        // A partly read record leaves the socket readable.
        if poll_in(&s) != Some(0) {
            return Err("an empty TLS socket polls readable");
        }
        let _ = send(&c, &[7u8; 20], 0);
        if poll_in(&s) != Some(1) || recv(&s, &mut buf[..15], 0) != Some(15) {
            return Err("pollin / first part failed");
        }
        if poll_in(&s) != Some(1) || recv(&s, &mut buf[..15], 0) != Some(5) {
            return Err("the rest of a split record is not readable");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_read_semantics);

/// A receive takes every record that is there, however small and however
/// little `SO_RCVBUF` allows the kernel to hold decrypted: `recv` with
/// `MSG_WAITALL`, `read`, `readv` and `recvmsg` over several buffers. `read`
/// reports a corrupt record as `recv` does.
fn smoke_ktls_receive_gathers_tiny_records() -> TestResult {
    const RECORDS: usize = 1000;
    const SO_RCVBUF: u64 = 8;
    with_setup(|| {
        let (_l, c, s) = tcp_pair(47465)?;
        if ulp(&s) != Some(0) || setopt(&s, SOL_TLS, k::TLS_RX as u64, &info(V12, 51, 0)) != Some(0)
        {
            return Err("RX setup failed");
        }
        if setopt(&s, SOL_SOCKET, SO_RCVBUF, &1i32.to_ne_bytes()) != Some(0) {
            return Err("SO_RCVBUF failed");
        }
        let d = k::cipher_desc(51).ok_or("layout")?;
        let mut forger = RecordCipher::new(d, &info(V12, 51, 0)).map_err(|_| "cipher")?;
        let data: Vec<u8> = (0..RECORDS).map(|n| (n % 251) as u8).collect();
        for how in 0..4 {
            for byte in &data {
                let rec = forger
                    .seal(k::TLS_RECORD_TYPE_DATA, &[*byte])
                    .map_err(|_| "seal")?;
                if send(&c, &rec.wire, 0) != Some(rec.wire.len() as i64) {
                    return Err("sending a record failed");
                }
            }
            let mut buf = vec![0u8; RECORDS];
            let at = buf.as_mut_ptr() as u64;
            let mut iov = [0u8; 32];
            for (field, value) in [at, 300, at + 300, RECORDS as u64 - 300]
                .into_iter()
                .enumerate()
            {
                iov[8 * field..8 * field + 8].copy_from_slice(&value.to_ne_bytes());
            }
            let got = match how {
                0 => recv(&s, &mut buf, MSG_WAITALL | MSG_DONTWAIT),
                1 => call(Syscall::Read.raw(), a2(s.0, at, RECORDS as u64)),
                2 => call(Syscall::Readv.raw(), a2(s.0, iov.as_ptr() as u64, 2)),
                _ => {
                    let mut hdr = [0u8; 56];
                    hdr[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
                    hdr[24..32].copy_from_slice(&2u64.to_ne_bytes());
                    let got = call(
                        Syscall::SocketRecvMsg.raw(),
                        a2(s.0, hdr.as_mut_ptr() as u64, 0),
                    );
                    // `msg_flags`; MSG_CTRUNC too, as there is no control buffer.
                    if u32::from(hdr[48]) & MSG_EOR == 0 {
                        return Err("recvmsg over whole records does not report MSG_EOR");
                    }
                    got
                }
            };
            if got != Some(RECORDS as i64) || buf != data {
                return Err("a receive left records that were there");
            }
        }
        let mut bad = forger.seal(23, &[1; 8]).map_err(|_| "seal")?.wire;
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let _ = send(&c, &bad, 0);
        let mut buf = [0u8; 8];
        let read = a2(s.0, buf.as_mut_ptr() as u64, 8);
        if call(Syscall::Read.raw(), read) != Some(EBADMSG) {
            return Err("read of a corrupt record is not -EBADMSG");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_receive_gathers_tiny_records);

/// A blocking receive short of its target hands over what it got before it
/// waits, and goes on with the next record: data goes on, a record of another
/// type or the end of the stream completes it.
fn smoke_ktls_blocking_receive_runs_in_passes() -> TestResult {
    use crate::socket::{SockError, TlsPass, TlsRecv};
    with_setup(|| {
        let (_l, c, s) = tls_pair(47466, V13, 51)?;
        let sock =
            crate::handlers::current_socket_result(s.0 as u32).map_err(|_| "no socket behind s")?;
        let mut buf = [0u8; 10];
        let mut pass = |done: usize| {
            let call = TlsRecv {
                len: 10,
                done,
                flags: MSG_WAITALL as u32,
                nonblock: false,
            };
            sock.ktls_recv_pass(&mut buf[done..], call)
        };
        if !matches!(pass(0), TlsPass::More { n: 0, wait: true }) {
            return Err("a receive with nothing there does not wait");
        }
        let _ = send(&c, b"abcd", 0);
        if !matches!(pass(0), TlsPass::More { n: 4, wait: true }) {
            return Err("the first record was not handed over before the wait");
        }
        if poll_in(&s) != Some(0) {
            return Err("the receive waits on a readable socket");
        }
        let _ = send(&c, b"efg", 0);
        if !matches!(pass(4), TlsPass::More { n: 3, wait: true }) {
            return Err("the second record was not handed over before the wait");
        }
        let _ = send_typed(&c, k::TLS_RECORD_TYPE_ALERT, &[1, 0], 0);
        if !matches!(pass(7), TlsPass::Done(0)) {
            return Err("a control record did not complete the receive");
        }
        if &buf[..7] != b"abcdefg" {
            return Err("the bytes of the passes differ");
        }
        let (n, _, record_type) = recvmsg(&s, &mut buf, 0);
        if (n, record_type) != (2, Some(k::TLS_RECORD_TYPE_ALERT)) {
            return Err("the control record was lost");
        }
        let _ = send(&c, b"last", 0);
        let _ = call(Syscall::SocketShutdown.raw(), a1(c.0, 1));
        let call = TlsRecv {
            len: 10,
            done: 0,
            flags: MSG_WAITALL as u32,
            nonblock: false,
        };
        if !matches!(sock.ktls_recv_pass(&mut buf, call), TlsPass::Done(4)) || &buf[..4] != b"last"
        {
            return Err("the end of the stream did not complete the receive");
        }
        // Nothing there and no wait.
        let call = TlsRecv {
            nonblock: true,
            ..call
        };
        if !matches!(sock.ktls_recv_pass(&mut buf, call), TlsPass::Done(0)) {
            return Err("a receive at the end of the stream is not 0");
        }
        let (_l2, _c2, s2) = tls_pair(47467, V13, 51)?;
        let sock = crate::handlers::current_socket_result(s2.0 as u32)
            .map_err(|_| "no socket behind s2")?;
        if !matches!(
            sock.ktls_recv_pass(&mut buf, call),
            TlsPass::Failed(SockError::WouldBlock)
        ) {
            return Err("a non-blocking receive with nothing there does not fail");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_blocking_receive_runs_in_passes);

/// `tls_recv` where the user cannot be given what a pass got, or nothing more
/// comes: the call returns what the user has, and the rest stays readable.
fn smoke_ktls_receive_loses_nothing() -> TestResult {
    use crate::handlers::__test_tls_recv;
    use crate::socket::SockError;
    const RECORDS: usize = 200;
    const SO_RCVBUF: u64 = 8;
    with_setup(|| {
        let (_l, c, s) = tls_pair(47468, V13, 51)?;
        // Too little for all the records in one pass.
        if setopt(&s, SOL_SOCKET, SO_RCVBUF, &1i32.to_ne_bytes()) != Some(0) {
            return Err("SO_RCVBUF failed");
        }
        let sock =
            crate::handlers::current_socket_result(s.0 as u32).map_err(|_| "no socket behind s")?;
        let mut ctx = AbiCtx {
            args: SyscallArgs::default(),
            ret: None,
        };
        let data: Vec<u8> = (0..RECORDS).map(|n| n as u8).collect();
        for byte in &data {
            if send(&c, &[*byte], 0) != Some(1) {
                return Err("sending a record failed");
            }
        }
        let refused = __test_tls_recv(&mut ctx, &sock, RECORDS, 0, true, (0, 0), |_, _| false);
        if !matches!(refused, Some(Err(SockError::Stack(e))) if e == -EFAULT as i32) {
            return Err("a receive that gives the user nothing is not -EFAULT");
        }
        let mut got = Vec::new();
        let mut passes = 0;
        let part = __test_tls_recv(&mut ctx, &sock, RECORDS, 0, true, (0, 0), |_, bytes| {
            passes += 1;
            if passes == 1 {
                got.extend_from_slice(bytes);
            }
            passes == 1
        });
        if passes != 2 || got.is_empty() || !matches!(part, Some(Ok(n)) if n == got.len()) {
            return Err("a receive did not return what the user got before the fault");
        }
        let mut rest = vec![0u8; RECORDS];
        let left = RECORDS - got.len();
        if recv(&s, &mut rest, 0) != Some(left as i64) {
            return Err("the bytes of a failed pass are not all there");
        }
        got.extend_from_slice(&rest[..left]);
        if got != data {
            return Err("the bytes of a failed pass changed");
        }

        // A control record keeps its type.
        let _ = send_typed(&c, 100, b"ctl", 0);
        let refused = __test_tls_recv(&mut ctx, &sock, 16, 0, true, (1, 64), |_, _| false);
        let (n, _, record_type) = recvmsg(&s, &mut rest, 0);
        if refused.is_none_or(|r| r.is_ok()) || (n, record_type) != (3, Some(100)) {
            return Err("a control record the user did not get was lost");
        }

        // A wait that ends: what came before it is the result.
        let mut wait = |len| {
            let flags = MSG_WAITALL as u32;
            __test_tls_recv(&mut ctx, &sock, len, flags, false, (0, 0), |_, _| true)
        };
        if !matches!(wait(8), Some(Err(SockError::WouldBlock))) {
            return Err("a receive that got nothing is not -EAGAIN");
        }
        let _ = send(&c, b"abcd", 0);
        if !matches!(wait(8), Some(Ok(4))) {
            return Err("a receive whose wait ended does not return its bytes");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_receive_loses_nothing);

/// `poll_partial_rec`: half a record is not `POLLIN`; the whole one is.
fn smoke_ktls_partial_record_poll() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tcp_pair(47470)?;
        if ulp(&s) != Some(0) || setopt(&s, SOL_TLS, k::TLS_RX as u64, &info(V13, 52, 0)) != Some(0)
        {
            return Err("RX setup failed");
        }
        let rec = forge(V13, 52, k::TLS_RECORD_TYPE_DATA, &[0x42; 100])?;
        let half = rec.len() / 2;
        let _ = send(&c, &rec[..half], 0);
        let mut buf = [0u8; 128];
        if poll_in(&s) != Some(0) || recv(&s, &mut buf, MSG_DONTWAIT) != Some(EAGAIN) {
            return Err("half a record reads as ready");
        }
        let _ = send(&c, &rec[half..], 0);
        if poll_in(&s) != Some(1) || recv(&s, &mut buf, 0) != Some(100) || buf[..100] != [0x42; 100]
        {
            return Err("the completed record is not ready");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_partial_record_poll);

/// `tls_err`: `bad_rec` (EMSGSIZE once, then EAGAIN), `bad_auth`
/// (EBADMSG, sticky), `bad_in_large_read` (good records first).
fn smoke_ktls_error_records() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 256];
        let (_l, c, s) = tcp_pair(47480)?;
        if ulp(&s) != Some(0) || setopt(&s, SOL_TLS, k::TLS_RX as u64, &info(V12, 51, 0)) != Some(0)
        {
            return Err("RX setup failed");
        }
        let _ = send(&c, &[0x55; 64], 0);
        if recv(&s, &mut buf, 0) != Some(EMSGSIZE)
            || recv(&s, &mut buf, MSG_DONTWAIT) != Some(EAGAIN)
        {
            return Err("bad_rec: not EMSGSIZE then EAGAIN");
        }
        let (_l2, c2, s2) = tcp_pair(47481)?;
        if ulp(&s2) != Some(0)
            || setopt(&s2, SOL_TLS, k::TLS_RX as u64, &info(V12, 51, 0)) != Some(0)
        {
            return Err("RX setup failed");
        }
        // Two good records, then one with a flipped byte.
        let i = info(V12, 51, 0);
        let d = k::cipher_desc(51).ok_or("layout")?;
        let mut forger = RecordCipher::new(d, &i).map_err(|_| "cipher")?;
        let mut wire = Vec::new();
        for (n, fill) in [(10usize, 1u8), (20, 2), (30, 3)] {
            let rec = forger.seal(23, &vec![fill; n]).map_err(|_| "seal")?;
            wire.extend_from_slice(&rec.wire);
        }
        let last = wire.len() - 1;
        wire[last] ^= 0xff;
        let _ = send(&c2, &wire, 0);
        if recv(&s2, &mut buf, 0) != Some(30) {
            return Err("bad_in_large_read: the good records did not come first");
        }
        if recv(&s2, &mut buf, 0) != Some(EBADMSG) || recv(&s2, &mut buf, 0) != Some(EBADMSG) {
            return Err("bad_auth: a corrupt record is not -EBADMSG every time");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_error_records);

/// TLS 1.3 `rekey`: a KeyUpdate stops reads with `EKEYEXPIRED` until
/// `TLS_RX` is set again; TLS 1.2 cannot rekey; a rekey keeps the cipher.
fn smoke_ktls_rekey() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tls_pair(47490, V13, 51)?;
        let mut buf = [0u8; 64];
        let _ = send(&c, b"before\0", 0);
        if recv(&s, &mut buf, 0) != Some(7) {
            return Err("pre-rekey record failed");
        }
        let key_update = [0x18, 0, 0, 1, 0];
        if send_typed(&c, k::TLS_RECORD_TYPE_HANDSHAKE, &key_update, 0) != Some(5) {
            return Err("KeyUpdate send failed");
        }
        let next = info(V13, 51, 1);
        if setopt(&c, SOL_TLS, k::TLS_TX as u64, &next) != Some(0) {
            return Err("TX rekey failed");
        }
        if setopt(&c, SOL_TLS, k::TLS_TX as u64, &info(V13, 52, 1)) != Some(EINVAL) {
            return Err("a rekey that changes the cipher is not -EINVAL");
        }
        let _ = send(&c, b"after\0", 0);
        if recv(&s, &mut buf, 0) != Some(EIO) {
            return Err("the KeyUpdate read without a cmsg buffer is not -EIO");
        }
        let (r, _, t) = recvmsg(&s, &mut buf, 0);
        if r != 5 || t != Some(22) || buf[..5] != key_update {
            return Err("the KeyUpdate did not read as a handshake record");
        }
        if recv(&s, &mut buf, 0) != Some(EKEYEXPIRED)
            || recv(&s, &mut buf, MSG_DONTWAIT) != Some(EKEYEXPIRED)
        {
            return Err("reads after a KeyUpdate are not -EKEYEXPIRED");
        }
        if setopt(&s, SOL_TLS, k::TLS_RX as u64, &next) != Some(0) {
            return Err("RX rekey failed");
        }
        if recv(&s, &mut buf, 0) != Some(6) || &buf[..6] != b"after\0" {
            return Err("the post-rekey record did not decrypt");
        }
        let (_l2, c2, _s2) = tls_pair(47491, V12, 51)?;
        if setopt(&c2, SOL_TLS, k::TLS_TX as u64, &info(V12, 51, 1)) != Some(EBUSY) {
            return Err("a TLS 1.2 rekey is not -EBUSY");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_rekey);

/// `recseq_wrap`, `TLS_RX_EXPECT_NO_PAD`, `TLS_TX_ZEROCOPY_RO`, and
/// `disconnect` (`connect(AF_UNSPEC)` is `EOPNOTSUPP`).
fn smoke_ktls_options_and_wrap() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tcp_pair(47500)?;
        if ulp(&c) != Some(0) || ulp(&s) != Some(0) {
            return Err("TCP_ULP failed");
        }
        let mut wrap = info(V12, 51, 0);
        let at = wrap.len() - 8;
        wrap[at..].fill(0xff);
        if setopt(&c, SOL_TLS, k::TLS_TX as u64, &wrap) != Some(0) {
            return Err("TX setup failed");
        }
        if send(&c, b"0123456789", 0) != Some(EBADMSG) {
            return Err("recseq_wrap: the send is not -EBADMSG");
        }
        let one = 1u32.to_ne_bytes();
        if setopt(&s, SOL_TLS, k::TLS_RX_EXPECT_NO_PAD as u64, &one) != Some(EINVAL) {
            return Err("TLS_RX_EXPECT_NO_PAD before a TLS 1.3 RX is not -EINVAL");
        }
        let (_l2, c2, s2) = tls_pair(47501, V13, 52)?;
        if setopt(&s2, SOL_TLS, k::TLS_RX_EXPECT_NO_PAD as u64, &one) != Some(0) {
            return Err("TLS_RX_EXPECT_NO_PAD failed");
        }
        if setopt(
            &s2,
            SOL_TLS,
            k::TLS_RX_EXPECT_NO_PAD as u64,
            &2u32.to_ne_bytes(),
        ) != Some(EINVAL)
        {
            return Err("TLS_RX_EXPECT_NO_PAD 2 is not -EINVAL");
        }
        let (r, v, len) = getopt(&s2, SOL_TLS, k::TLS_RX_EXPECT_NO_PAD as u64, 4);
        if r != Some(0) || len != 4 || v[..4] != one {
            return Err("TLS_RX_EXPECT_NO_PAD did not read back");
        }
        if getopt(&c2, SOL_TLS, k::TLS_RX_EXPECT_NO_PAD as u64, 4).0 != Some(EINVAL) {
            return Err("TLS_RX_EXPECT_NO_PAD without RX is not -EINVAL");
        }
        if setopt(&c2, SOL_TLS, k::TLS_TX_ZEROCOPY_RO as u64, &one) != Some(0)
            || setopt(&c2, SOL_TLS, k::TLS_TX_ZEROCOPY_RO as u64, &[1, 0]) != Some(EINVAL)
        {
            return Err("TLS_TX_ZEROCOPY_RO rules differ");
        }
        let (r, v, _) = getopt(&c2, SOL_TLS, k::TLS_TX_ZEROCOPY_RO as u64, 4);
        if r != Some(0)
            || v[..4] != one
            || getopt(&c2, SOL_TLS, k::TLS_TX_ZEROCOPY_RO as u64, 8).0 != Some(EINVAL)
        {
            return Err("TLS_TX_ZEROCOPY_RO did not read back");
        }
        // A record with padding still reads under EXPECT_NO_PAD.
        let _ = send(&c2, b"test_message\0", 0);
        let mut unspec = [0u8; 16];
        unspec[..2].copy_from_slice(&0u16.to_ne_bytes());
        if call(
            Syscall::SocketConnect.raw(),
            a2(s2.0, unspec.as_ptr() as u64, 16),
        ) != Some(EOPNOTSUPP)
        {
            return Err("connect(AF_UNSPEC) on a TLS socket is not -EOPNOTSUPP");
        }
        let mut buf = [0u8; 32];
        if recv(&s2, &mut buf, 0) != Some(13) {
            return Err("data after a refused disconnect did not read");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_options_and_wrap);

/// `splice_from_pipe`, `splice_to_pipe`, `splice_cmsg_to_pipe` and the
/// `/proc/net/tls_stat` counters they move.
fn smoke_ktls_splice() -> TestResult {
    with_setup(|| {
        let (_l, c, s) = tls_pair(47510, V12, 51)?;
        let mut p = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(p.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let (pr, pw) = (Fd(p[0] as u64), Fd(p[1] as u64));
        let mem = [0x5au8; 1000];
        if call(Syscall::Write.raw(), a2(pw.0, mem.as_ptr() as u64, 1000)) != Some(1000) {
            return Err("pipe write failed");
        }
        let splice_with = |fd_in: u64, fd_out: u64, len: u64, flags: u64| {
            call(
                Syscall::Splice.raw(),
                SyscallArgs {
                    arg0: fd_in,
                    arg2: fd_out,
                    arg4: len,
                    arg5: flags,
                    ..Default::default()
                },
            )
        };
        let splice = |fd_in: u64, fd_out: u64, len: u64| splice_with(fd_in, fd_out, len, 0);
        if splice(pr.0, c.0, 1000) != Some(1000) {
            return Err("splice(pipe -> TLS) failed");
        }
        if splice(s.0, pw.0, 4096) != Some(1000) {
            return Err("splice(TLS -> pipe) did not move the record");
        }
        let mut back = [0u8; 1000];
        if call(
            Syscall::Read.raw(),
            a2(pr.0, back.as_mut_ptr() as u64, 1000),
        ) != Some(1000)
            || back != mem
        {
            return Err("the spliced data differs");
        }
        // With SPLICE_F_MORE the record stays open for the next call.
        const SPLICE_F_MORE: u64 = 4;
        if call(Syscall::Write.raw(), a2(pw.0, mem.as_ptr() as u64, 1000)) != Some(1000)
            || splice_with(pr.0, c.0, 400, SPLICE_F_MORE) != Some(400)
            || recv(&s, &mut back, MSG_DONTWAIT) != Some(EAGAIN)
            || splice(pr.0, c.0, 600) != Some(600)
            || recv(&s, &mut back, MSG_DONTWAIT) != Some(1000)
        {
            return Err("SPLICE_F_MORE did not keep the record open");
        }
        // A control record cannot be spliced; it stays for recvmsg.
        let _ = send_typed(&c, 100, b"test_read\0", 0);
        if splice(s.0, pw.0, 4096) != Some(EINVAL) {
            return Err("splicing a control record is not -EINVAL");
        }
        let mut buf = [0u8; 16];
        if recv(&s, &mut buf, 0) != Some(EIO) {
            return Err("a control record read by recv is not -EIO");
        }
        let (r, _, t) = recvmsg(&s, &mut buf, 0);
        if (r, t) != (10, Some(100)) {
            return Err("the control record did not survive the splice attempt");
        }
        let text = narf_net::ktls::stats::render(0);
        if !text.windows(9).any(|w| w == b"TlsCurrTx") {
            return Err("tls_stat lacks TlsCurrTxSw");
        }
        Ok(())
    })
}
kernel_test_in!("net/ktls", smoke_ktls_splice);

/// An offload "engine" in front of `gcm-aes-generic` whose requests
/// complete on their second poll: asynchronous, but with no interrupt to
/// wait for.
struct SecondPollGcm;

struct SecondPoll {
    polled: bool,
    inner: narf_crypto::api::CryptoFuture,
}

impl core::future::Future for SecondPoll {
    type Output = Result<Vec<u8>, narf_crypto::api::CryptoError>;

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        if !self.polled {
            self.polled = true;
            cx.waker().wake_by_ref();
            return core::task::Poll::Pending;
        }
        self.inner.as_mut().poll(cx)
    }
}

impl narf_crypto::api::AeadImpl for SecondPollGcm {
    fn tag_ok(&self, tag_len: usize) -> bool {
        matches!(tag_len, 4 | 8 | 12..=16)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: narf_crypto::api::Dir,
    ) -> narf_crypto::api::CryptoFuture {
        use narf_crypto::api;
        let tfm = api::alloc_aead_driver("gcm-aes-generic").and_then(|mut t| {
            t.setkey(key)?;
            t.set_tag_len(tag_len)?;
            Ok(t)
        });
        let inner = match (tfm, dir) {
            (Ok(t), api::Dir::Encrypt) => t.seal(nonce, aad, data),
            (Ok(t), api::Dir::Decrypt) => t.open(nonce, aad, data),
            (Err(e), _) => api::ready(Err(e)),
        };
        alloc::boxed::Box::pin(SecondPoll {
            polled: false,
            inner,
        })
    }
}

const ASYNC_ENGINE: &str = "gcm-aes-ktls-socket-async-test";

/// `tls_sw` on an asynchronous AEAD (`async_capable`): with an offload
/// engine outranking the software `gcm(aes)`, TLS 1.2 records still go out
/// in order as the records the software path would build, the receiver
/// batch-decrypts them, and close waits for the encryptions in flight
/// before the last flush.
fn smoke_ktls_async_engine_sockets() -> TestResult {
    use narf_crypto::api;
    let Ok(generic) = api::alloc_aead_driver("gcm-aes-generic") else {
        return TestResult::Fail("gcm-aes-generic");
    };
    let mut ai = generic.info().clone();
    ai.driver = alloc::string::String::from(ASYNC_ENGINE);
    ai.priority = 10_000;
    ai.offload = true;
    if api::register(ai, api::Imp::Aead(alloc::sync::Arc::new(SecondPollGcm))).is_err() {
        api::unregister(ASYNC_ENGINE);
        return TestResult::Fail("the async engine failed registration");
    }
    let r = with_setup(|| {
        let d = k::cipher_desc(k::TLS_CIPHER_AES_GCM_128).ok_or("desc")?;
        let c =
            RecordCipher::new(d, &info(V12, k::TLS_CIPHER_AES_GCM_128, 0)).map_err(|_| "cipher")?;
        if !c.async_capable() || c.driver() != ASYNC_ENGINE {
            return Err("RecordCipher did not take the best (async) gcm(aes)");
        }
        let (_l, c, s) = tls_pair(47440, V12, k::TLS_CIPHER_AES_GCM_128)?;
        let msgs: [&[u8]; 3] = [b"first", &[0x5a; 3000], b"third"];
        for m in msgs {
            if send(&c, m, 0) != Some(m.len() as i64) {
                return Err("send on the async engine failed");
            }
        }
        let mut buf = vec![0u8; 4096];
        // One recv takes every data record at hand, as in
        // `multiple_send_single_recv`.
        let sent = msgs.concat();
        if recv(&s, &mut buf[..sent.len()], MSG_WAITALL) != Some(sent.len() as i64)
            || buf[..sent.len()] != sent[..]
        {
            return Err("async records did not arrive in order");
        }
        // The wire: what the software record layer builds.
        let (_l2, c2, s2) = tcp_pair(47441)?;
        let i = info(V12, k::TLS_CIPHER_AES_GCM_128, 0);
        if ulp(&c2) != Some(0) || setopt(&c2, SOL_TLS, k::TLS_TX as u64, &i) != Some(0) {
            return Err("TX setup failed");
        }
        if send(&c2, b"hello", 0) != Some(5) {
            return Err("send failed");
        }
        // Close with the record possibly still in the engine.
        drop(c2);
        let mut raw = [0u8; 64];
        let n = recv(&s2, &mut raw, 0).unwrap_or(0).max(0) as usize;
        let expect = forge(
            V12,
            k::TLS_CIPHER_AES_GCM_128,
            k::TLS_RECORD_TYPE_DATA,
            b"hello",
        )?;
        if raw[..n] != expect[..] {
            return Err("the async record on the wire is not the software one");
        }
        Ok(())
    });
    api::unregister(ASYNC_ENGINE);
    r
}
kernel_test_in!("net/ktls/async", smoke_ktls_async_engine_sockets);
