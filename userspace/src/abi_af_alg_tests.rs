// SPDX-License-Identifier: GPL-2.0-or-later AND (GPL-2.0-or-later WITH Linux-syscall-note)
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2010 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2002 Jean-Francois Dive <jef@linuxbe.org>
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu <herbert@gondor.apana.org.au>
// Linux sources for portions of this file:
// - include/uapi/linux/if_alg.h (GPL-2.0+ WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/if_alg.h
//   Original authors: Herbert Xu
//   (the struct sockaddr_alg / struct af_alg_iv layouts and the ALG_SET_* /
//   ALG_OP_* values)
// - crypto/testmgr.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/testmgr.h
//   Original authors: James Morris, Jean-Francois Dive, Nokia Siemens
//   Networks, Herbert Xu
//   (one aes_lrw_tv_template vector, the IEEE P1619 LRW-32-AES wrap case)
// Interface constants also from include/linux/socket.h (AF_ALG, SOL_ALG,
// MSG_MORE; GPL-2.0) and include/uapi/linux/netlink.h (NETLINK_CRYPTO,
// NLMSG_ERROR, NLMSG_DONE; GPL-2.0 WITH Linux-syscall-note).
// Test vectors are cited next to their data (FIPS 180-2, NIST CAVP,
// RFC 4231, NIST SP 800-38A, the GCM specification, RFC 8439, FIPS 81,
// NIST SP 800-38B; the IEEE P1619 LRW-AES vector as Linux
// crypto/testmgr.h carries it).
// Related Linux source (v7.3-rc4): crypto/af_alg.c, crypto/algif_hash.c,
// crypto/algif_skcipher.c, crypto/algif_aead.c, crypto/algif_rng.c,
// crypto/crypto_user.c, include/uapi/linux/if_alg.h,
// include/uapi/linux/cryptouser.h, Documentation/crypto/userspace-if.rst.
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `AF_ALG` and `NETLINK_CRYPTO` through the syscall surface: socket,
//! bind, setsockopt, accept, sendmsg with `SOL_ALG` control messages,
//! recvmsg, poll, and the registry changes `NETLINK_CRYPTO` makes as seen
//! from `/proc/crypto` and from algorithm selection.
//!
//! Known-answer vectors: FIPS 180-2 (SHA-256), RFC 4231 test case 2
//! (HMAC-SHA-256), NIST SP 800-38A F.2.1 / F.5.1 (AES-128 CBC and CTR),
//! the GCM specification's test case 2 (AES-128-GCM). XTS and
//! ChaCha20-Poly1305 are checked against the in-kernel API and by round
//! trip.

use alloc::vec::Vec;

use crate::abi_test_support::*;
use narf_crypto::api as capi;

const AF_ALG: u64 = 38;
const AF_NETLINK: u64 = 16;
const SOCK_STREAM: u64 = 1;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const SOL_SOCKET: u64 = 1;
const SO_SNDBUF: u64 = 7;
const SOL_ALG: u64 = 279;
const ALG_SET_KEY: u64 = 1;
const ALG_SET_IV: u32 = 2;
const ALG_SET_OP: u32 = 3;
const ALG_SET_AEAD_ASSOCLEN: u32 = 4;
const ALG_SET_AEAD_AUTHSIZE: u64 = 5;
const ALG_SET_DRBG_ENTROPY: u64 = 6;
const ALG_SET_KEY_BY_KEY_SERIAL: u64 = 7;
const ALG_OP_DECRYPT: u32 = 0;
const ALG_OP_ENCRYPT: u32 = 1;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_MORE: u64 = 0x8000;
const MSG_TRUNC: u32 = 0x20;
const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;

// SHA-256 of the empty message: NIST CAVP SHAVS, SHA256ShortMsg.rsp, Len = 0.
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
// SHA-256("abc"): FIPS 180-2, Appendix B.1.
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
// HMAC-SHA-256, key "Jefe": RFC 4231, section 4.3 (test case 2).
const HMAC_JEFE: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
const JEFE_DATA: &[u8] = b"what do ya want for nothing?";

// AES-128 CBC and CTR: NIST SP 800-38A, Appendix F.2.1 (CBC-AES128.Encrypt)
// and F.5.1 (CTR-AES128.Encrypt).
const AES_KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const CBC_IV: &str = "000102030405060708090a0b0c0d0e0f";
const CTR_IV: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const SP800_PT: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
                        30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const CBC_CT: &str = "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2\
                      73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7";
const CTR_CT: &str = "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff\
                      5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee";
// AES-128-GCM, K = 0, IV = 0, P = 0^128: McGrew and Viega, "The Galois/Counter
// Mode of Operation (GCM)", Appendix B, Test Case 2 (ciphertext then tag).
const GCM_TC2_CT_TAG: &str = "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf";

fn hex(s: &str) -> Vec<u8> {
    let nib = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    };
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks_exact(2)
        .map(|p| (nib(p[0]) << 4) | nib(p[1]))
        .collect()
}

/// `crypto.af_alg_restrict = 0` for the life of the guard, so the tests
/// reach algorithms beyond the default allowlist (`gcm(aes)`, any rng).
struct Unrestricted(u32);

impl Unrestricted {
    fn new() -> Self {
        Unrestricted(narf_filesystem::procfs::sys_crypto::set_af_alg_restrict(0).unwrap_or(1))
    }
}

impl Drop for Unrestricted {
    fn drop(&mut self) {
        let _ = narf_filesystem::procfs::sys_crypto::set_af_alg_restrict(self.0);
    }
}

/// Run `body` with full capabilities restored afterwards.
fn with_caps(
    effective: u64,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    crate::handlers::__test_set_caps(FAKE_TASK, effective, crate::handlers::CAP_FULL_SET);
    let r = body();
    crate::handlers::__test_caps_reset();
    r
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn socket_raw(family: u64, kind: u64, protocol: u64) -> i64 {
    call(Syscall::SocketOpen.raw(), a2(family, kind, protocol)).unwrap_or(i64::MIN)
}

fn alg_socket() -> Result<u64, &'static str> {
    match socket_raw(AF_ALG, SOCK_SEQPACKET, 0) {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_ALG, SOCK_SEQPACKET, 0) failed"),
    }
}

/// `struct sockaddr_alg`: family, type[14], feat, mask, name[64].
fn sockaddr_alg(ty: &str, name: &str) -> [u8; 88] {
    let mut sa = [0u8; 88];
    sa[0..2].copy_from_slice(&(AF_ALG as u16).to_ne_bytes());
    sa[2..2 + ty.len()].copy_from_slice(ty.as_bytes());
    sa[24..24 + name.len()].copy_from_slice(name.as_bytes());
    sa
}

fn bind_raw(fd: u64, sa: &[u8]) -> i64 {
    call(
        Syscall::SocketBind.raw(),
        a2(fd, sa.as_ptr() as u64, sa.len() as u64),
    )
    .unwrap_or(i64::MIN)
}

fn bound(ty: &str, name: &str) -> Result<u64, &'static str> {
    let fd = alg_socket()?;
    if bind_raw(fd, &sockaddr_alg(ty, name)) != 0 {
        close(fd);
        return Err("bind(AF_ALG) failed");
    }
    Ok(fd)
}

fn setopt_raw(fd: u64, level: u64, name: u64, ptr: u64, len: u64) -> i64 {
    call(
        Syscall::SocketSetSockOpt.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: level,
            arg2: name,
            arg3: ptr,
            arg4: len,
            ..SyscallArgs::default()
        },
    )
    .unwrap_or(i64::MIN)
}

fn setopt(fd: u64, name: u64, val: &[u8]) -> i64 {
    let ptr = if val.is_empty() {
        0
    } else {
        val.as_ptr() as u64
    };
    setopt_raw(fd, SOL_ALG, name, ptr, val.len() as u64)
}

fn getopt_raw(fd: u64, level: u64, name: u64, out: &mut [u8]) -> i64 {
    let mut len = out.len() as u32;
    call(
        Syscall::SocketGetSockOpt.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: level,
            arg2: name,
            arg3: out.as_mut_ptr() as u64,
            arg4: (&mut len as *mut u32) as u64,
            ..SyscallArgs::default()
        },
    )
    .unwrap_or(i64::MIN)
}

fn accept_raw(fd: u64) -> i64 {
    call(Syscall::SocketAccept.raw(), a2(fd, 0, 0)).unwrap_or(i64::MIN)
}

fn accept(fd: u64) -> Result<u64, &'static str> {
    match accept_raw(fd) {
        op if op >= 0 => Ok(op as u64),
        _ => Err("accept(AF_ALG) failed"),
    }
}

fn send(fd: u64, data: &[u8], flags: u64) -> i64 {
    let mut args = a3(fd, data.as_ptr() as u64, data.len() as u64, flags);
    args.arg4 = 0;
    args.arg5 = 0;
    call(Syscall::SocketSend.raw(), args).unwrap_or(i64::MIN)
}

fn recv(fd: u64, buf: &mut [u8], flags: u64) -> i64 {
    call(
        Syscall::SocketRecv.raw(),
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, flags),
    )
    .unwrap_or(i64::MIN)
}

/// Receive into a fresh buffer of `len` bytes, non-blocking.
fn recv_vec(fd: u64, len: usize) -> Result<Vec<u8>, i64> {
    let mut buf = alloc::vec![0u8; len];
    match recv(fd, &mut buf, MSG_DONTWAIT) {
        n if n >= 0 => {
            buf.truncate(n as usize);
            Ok(buf)
        }
        e => Err(e),
    }
}

/// `SOL_ALG` control messages for one `sendmsg`.
#[derive(Default)]
struct Cmsg<'a> {
    op: Option<u32>,
    iv: Option<&'a [u8]>,
    assoclen: Option<u32>,
}

impl Cmsg<'_> {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut push = |kind: u32, data: &[u8]| {
            let len = 16 + data.len();
            out.extend_from_slice(&(len as u64).to_ne_bytes());
            out.extend_from_slice(&(SOL_ALG as u32).to_ne_bytes());
            out.extend_from_slice(&kind.to_ne_bytes());
            out.extend_from_slice(data);
            out.resize((out.len() + 7) & !7, 0);
        };
        if let Some(op) = self.op {
            push(ALG_SET_OP, &op.to_ne_bytes());
        }
        if let Some(iv) = self.iv {
            let mut data = (iv.len() as u32).to_ne_bytes().to_vec();
            data.extend_from_slice(iv);
            push(ALG_SET_IV, &data);
        }
        if let Some(assoclen) = self.assoclen {
            push(ALG_SET_AEAD_ASSOCLEN, &assoclen.to_ne_bytes());
        }
        out
    }
}

/// `sendmsg(fd, {iov: data, control}, flags)`.
fn sendmsg(fd: u64, data: &[u8], control: &[u8], flags: u64) -> i64 {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&(data.as_ptr() as u64).to_ne_bytes());
    iov[8..16].copy_from_slice(&(data.len() as u64).to_ne_bytes());
    let mut msg = [0u8; 56];
    if !data.is_empty() {
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    }
    if !control.is_empty() {
        msg[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
    }
    call(
        Syscall::SocketSendMsg.raw(),
        a2(fd, msg.as_ptr() as u64, flags),
    )
    .unwrap_or(i64::MIN)
}

/// `recvmsg` into `buf`: the return value and `msg_flags`.
fn recvmsg(fd: u64, buf: &mut [u8], flags: u64) -> (i64, u32) {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
    iov[8..16].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
    let mut msg = [0u8; 56];
    msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    let n = call(
        Syscall::SocketRecvMsg.raw(),
        a2(fd, msg.as_mut_ptr() as u64, flags),
    )
    .unwrap_or(i64::MIN);
    (n, u32::from_ne_bytes([msg[48], msg[49], msg[50], msg[51]]))
}

fn revents(fd: u64) -> u16 {
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_ne_bytes());
    let _ = call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0));
    u16::from_ne_bytes([pfd[6], pfd[7]])
}

/// One-shot digest through an operation socket.
fn digest_once(op: u64, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if send(op, data, 0) != data.len() as i64 {
        return Err("hash send failed");
    }
    recv_vec(op, 64).map_err(|_| "hash recv failed")
}

// ── socket(), bind(), setsockopt() and the unsupported operations ──

fn smoke_af_alg_socket_create_errors() -> TestResult {
    with_setup(|| {
        if socket_raw(AF_ALG, SOCK_STREAM, 0) != ESOCKTNOSUPPORT {
            return Err("SOCK_STREAM AF_ALG socket was not ESOCKTNOSUPPORT");
        }
        if socket_raw(AF_ALG, SOCK_SEQPACKET, 1) != EPROTONOSUPPORT {
            return Err("protocol 1 AF_ALG socket was not EPROTONOSUPPORT");
        }
        let prev = narf_filesystem::procfs::sys_crypto::set_af_alg_restrict(2).unwrap_or(1);
        let disabled = socket_raw(AF_ALG, SOCK_SEQPACKET, 0);
        let _ = narf_filesystem::procfs::sys_crypto::set_af_alg_restrict(prev);
        if disabled != EAFNOSUPPORT {
            return Err("af_alg_restrict=2 did not make socket() EAFNOSUPPORT");
        }
        let fd = alg_socket()?;
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_socket_create_errors);

fn smoke_af_alg_bind_errors() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = alg_socket()?;
        let sa = sockaddr_alg("hash", "sha256");
        // `sizeof(struct sockaddr_alg_new) + 1` is the minimum.
        if bind_raw(fd, &sa[..24]) != EINVAL {
            return Err("a 24-byte sockaddr_alg was not EINVAL");
        }
        let mut feat = sa;
        feat[16..20].copy_from_slice(&1u32.to_ne_bytes());
        if bind_raw(fd, &feat) != EINVAL {
            return Err("salg_feat outside CRYPTO_ALG_KERN_DRIVER_ONLY was not EINVAL");
        }
        if bind_raw(fd, &sockaddr_alg("cipher", "aes")) != ENOENT {
            return Err("an unknown salg_type was not ENOENT");
        }
        if bind_raw(fd, &sockaddr_alg("hash", "no-such-hash")) != ENOENT {
            return Err("an unknown algorithm was not ENOENT");
        }
        if bind_raw(fd, &sockaddr_alg("skcipher", "sha256")) != ENOENT {
            return Err("a hash bound as skcipher was not ENOENT");
        }
        let mut masked = sa;
        masked[20..24].copy_from_slice(&0x1000u32.to_ne_bytes());
        if bind_raw(fd, &masked) != 0 {
            return Err("salg_mask CRYPTO_ALG_KERN_DRIVER_ONLY was refused");
        }
        // A driver name binds too.
        if bind_raw(fd, &sockaddr_alg("hash", "sha256-generic")) != 0 {
            return Err("binding by driver name failed");
        }
        let op = accept(fd)?;
        if bind_raw(fd, &sa) != EBUSY {
            return Err("rebinding with an operation socket open was not EBUSY");
        }
        if bind_raw(op, &sa) != EOPNOTSUPP {
            return Err("bind on an operation socket was not EOPNOTSUPP");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_bind_errors);

/// `crypto.af_alg_restrict = 1`: the allowlist, with its unprivileged
/// entries, decides; anything else is `ENOENT`.
fn smoke_af_alg_bind_restricted() -> TestResult {
    with_setup(|| {
        let prev = narf_filesystem::procfs::sys_crypto::set_af_alg_restrict(1).unwrap_or(1);
        let outcome = (|| {
            let full = crate::handlers::CAP_FULL_SET;
            with_caps(full & !(CAP_NET_ADMIN_BIT | CAP_SYS_ADMIN_BIT), || {
                let fd = alg_socket()?;
                if bind_raw(fd, &sockaddr_alg("hash", "sha1")) != 0 {
                    return Err("unprivileged sha1 (allowlisted for anyone) was refused");
                }
                close(fd);
                let fd = alg_socket()?;
                let r = bind_raw(fd, &sockaddr_alg("hash", "sha256"));
                close(fd);
                if r != ENOENT {
                    return Err("unprivileged sha256 was not ENOENT under restriction");
                }
                Ok(())
            })?;
            let fd = alg_socket()?;
            if bind_raw(fd, &sockaddr_alg("hash", "sha256")) != 0 {
                return Err("privileged sha256 was refused under restriction");
            }
            close(fd);
            let fd = alg_socket()?;
            let r = bind_raw(fd, &sockaddr_alg("aead", "gcm(aes)"));
            close(fd);
            if r != ENOENT {
                return Err("gcm(aes), off the aead allowlist, was not ENOENT");
            }
            Ok(())
        })();
        let _ = narf_filesystem::procfs::sys_crypto::set_af_alg_restrict(prev);
        outcome
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_bind_restricted);

fn smoke_af_alg_sockopt_and_unsupported_ops() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = alg_socket()?;
        if setopt(fd, ALG_SET_KEY, b"k") != ENOPROTOOPT {
            return Err("setsockopt on an unbound socket was not ENOPROTOOPT");
        }
        if accept_raw(fd) != EINVAL {
            return Err("accept on an unbound socket was not EINVAL");
        }
        if bind_raw(fd, &sockaddr_alg("hash", "sha256")) != 0 {
            return Err("bind sha256 failed");
        }
        if setopt(fd, ALG_SET_KEY, b"key") != ENOSYS {
            return Err("ALG_SET_KEY on an unkeyed hash was not ENOSYS");
        }
        if setopt_raw(fd, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, 0, 16) != ENOPROTOOPT {
            return Err("ALG_SET_AEAD_AUTHSIZE on a hash was not ENOPROTOOPT");
        }
        if setopt(fd, ALG_SET_DRBG_ENTROPY, &[0u8; 16]) != ENOPROTOOPT {
            return Err("ALG_SET_DRBG_ENTROPY on a hash was not ENOPROTOOPT");
        }
        if setopt(fd, 99, &[0u8; 4]) != ENOPROTOOPT {
            return Err("an unknown SOL_ALG option was not ENOPROTOOPT");
        }
        if setopt_raw(fd, 0, 1, [0u8; 4].as_ptr() as u64, 4) != ENOPROTOOPT {
            return Err("a non-SOL_ALG level was not ENOPROTOOPT");
        }
        let mut out = [0u8; 16];
        if getopt_raw(fd, SOL_ALG, ALG_SET_KEY, &mut out) != EOPNOTSUPP {
            return Err("getsockopt(SOL_ALG) was not EOPNOTSUPP");
        }
        if call(Syscall::SocketListen.raw(), a1(fd, 1)) != Some(EOPNOTSUPP) {
            return Err("listen on AF_ALG was not EOPNOTSUPP");
        }
        let sa = sockaddr_alg("hash", "sha256");
        if call(
            Syscall::SocketConnect.raw(),
            a2(fd, sa.as_ptr() as u64, sa.len() as u64),
        ) != Some(EOPNOTSUPP)
        {
            return Err("connect on AF_ALG was not EOPNOTSUPP");
        }
        let mut name = [0u8; 128];
        let mut name_len = name.len() as u32;
        if call(
            Syscall::SocketGetSockName.raw(),
            a2(
                fd,
                name.as_mut_ptr() as u64,
                (&mut name_len as *mut u32) as u64,
            ),
        ) != Some(EOPNOTSUPP)
        {
            return Err("getsockname on AF_ALG was not EOPNOTSUPP");
        }
        if send(fd, b"abc", 0) != EOPNOTSUPP {
            return Err("send on a bound (not accepted) socket was not EOPNOTSUPP");
        }
        let mut buf = [0u8; 32];
        if recv(fd, &mut buf, MSG_DONTWAIT) != EOPNOTSUPP {
            return Err("recv on a bound socket was not EOPNOTSUPP");
        }
        // accept with an address buffer: no getname, ECONNABORTED.
        let mut addr = [0u8; 128];
        let mut addr_len = addr.len() as u32;
        if call(
            Syscall::SocketAccept.raw(),
            a2(
                fd,
                addr.as_mut_ptr() as u64,
                (&mut addr_len as *mut u32) as u64,
            ),
        ) != Some(ECONNABORTED)
        {
            return Err("accept with an address buffer was not ECONNABORTED");
        }
        let op = accept(fd)?;
        if setopt(op, ALG_SET_KEY, b"k") != EOPNOTSUPP {
            return Err("SOL_ALG setsockopt on an operation socket was not EOPNOTSUPP");
        }
        close(op);
        close(fd);

        // Keys: wrong size, too large for optmem_max, by key serial.
        let fd = bound("skcipher", "cbc(aes)")?;
        if setopt(fd, ALG_SET_KEY, &[0u8; 15]) != EINVAL {
            return Err("a 15-byte AES key was not EINVAL");
        }
        let optmem = narf_filesystem::procfs::sys_net::optmem_max(0);
        let huge = alloc::vec![0u8; optmem];
        if setopt(fd, ALG_SET_KEY, &huge) != ENOMEM {
            return Err("a key of optmem_max bytes was not ENOMEM");
        }
        drop(huge);
        if setopt(fd, ALG_SET_KEY_BY_KEY_SERIAL, &[0u8; 3]) != EINVAL {
            return Err("ALG_SET_KEY_BY_KEY_SERIAL with optlen 3 was not EINVAL");
        }
        if setopt(fd, ALG_SET_KEY_BY_KEY_SERIAL, &0x7fff_fff0i32.to_ne_bytes()) != ENOKEY {
            return Err("ALG_SET_KEY_BY_KEY_SERIAL of no key was not ENOKEY");
        }
        // A failed key leaves the transform keyless: accept hands out a
        // nokey socket.
        let op = accept(fd)?;
        if send(op, &[0u8; 16], 0) != ENOKEY {
            return Err("send on a keyless skcipher operation socket was not ENOKEY");
        }
        if setopt(fd, ALG_SET_KEY, &hex(AES_KEY)) != 0 {
            return Err("ALG_SET_KEY with a nokey child open failed");
        }
        // The child picks the key up, after which options are frozen.
        let ctl = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&hex(CBC_IV)),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &[0u8; 16], &ctl, 0) != 16 {
            return Err("send after the parent was keyed failed");
        }
        if setopt(fd, ALG_SET_KEY, &hex(AES_KEY)) != EBUSY {
            return Err("ALG_SET_KEY with a keyed child open was not EBUSY");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_sockopt_and_unsupported_ops);

// ── hash ──

fn smoke_af_alg_hash_sha256() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = bound("hash", "sha256")?;
        let op = accept(fd)?;
        if digest_once(op, b"abc")? != hex(SHA256_ABC) {
            return Err("sha256(abc) mismatch");
        }
        // Nothing sent: the digest of the empty message.
        if recv_vec(op, 32).map_err(|_| "empty recv failed")? != hex(SHA256_EMPTY) {
            return Err("recv with nothing sent was not sha256('')");
        }
        // MSG_MORE splits.
        for (part, flags) in [(&b"a"[..], MSG_MORE), (b"", MSG_MORE), (b"b", MSG_MORE)] {
            if send(op, part, flags) != part.len() as i64 {
                return Err("MSG_MORE send failed");
            }
        }
        if send(op, b"c", 0) != 1 {
            return Err("final send failed");
        }
        if recv_vec(op, 32).map_err(|_| "recv failed")? != hex(SHA256_ABC) {
            return Err("sha256 over MSG_MORE pieces mismatch");
        }
        // recv while the digest is still open finishes it.
        if send(op, b"abc", MSG_MORE) != 3 {
            return Err("open-digest send failed");
        }
        if recv_vec(op, 32).map_err(|_| "recv failed")? != hex(SHA256_ABC) {
            return Err("recv did not finish an open digest");
        }
        // A short buffer truncates with MSG_TRUNC and returns its length.
        if send(op, b"abc", 0) != 3 {
            return Err("send failed");
        }
        let mut short = [0u8; 16];
        let (n, flags) = recvmsg(op, &mut short, MSG_DONTWAIT);
        if n != 16 || flags & MSG_TRUNC == 0 || short[..] != hex(SHA256_ABC)[..16] {
            return Err("a 16-byte recv was not a MSG_TRUNC prefix of the digest");
        }
        // The result was consumed by that recv.
        if recv_vec(op, 32).map_err(|_| "recv failed")? != hex(SHA256_EMPTY) {
            return Err("a truncated recv left its result behind");
        }
        // A larger buffer gets the digest size.
        if send(op, b"abc", 0) != 3 || recv_vec(op, 100).map(|d| d.len()) != Ok(32) {
            return Err("a 100-byte recv did not return 32 bytes");
        }
        // Hash operation sockets have no poll.
        if revents(op) != 0 {
            return Err("a hash operation socket reported poll events");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_hash_sha256);

fn smoke_af_alg_hash_accept_clones_state() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = bound("hash", "sha256")?;
        let op = accept(fd)?;
        if send(op, b"ab", MSG_MORE) != 2 {
            return Err("partial send failed");
        }
        let clone = accept(op)?;
        if digest_once(clone, b"c")? != hex(SHA256_ABC) {
            return Err("the clone did not continue the partial digest");
        }
        let reference = capi::alloc_hash("sha256")
            .and_then(|t| t.digest_sync(b"abx"))
            .map_err(|_| "reference digest failed")?;
        if digest_once(op, b"x")? != reference {
            return Err("the original's partial digest changed after the clone");
        }
        // A clone of an idle socket starts empty.
        let idle = accept(op)?;
        if recv_vec(idle, 32).map_err(|_| "recv failed")? != hex(SHA256_EMPTY) {
            return Err("a clone of an idle socket was not empty");
        }
        close(idle);
        close(clone);
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_hash_accept_clones_state);

/// `splice_direct_to_actor`, `splice_to_socket`: a file and the buffers of a pipe are one
/// message each, also where they go in several pieces.
fn smoke_af_alg_hash_of_a_file() -> TestResult {
    // sendfile reads 64 KiB at a time.
    let data = alloc::vec![0x5au8; 64 * 1024 + 1000];
    with_memfs("/hashed", "hashed", &[("f", &data[..])], || {
        let _unrestricted = Unrestricted::new();
        let digest = |message: &[u8]| {
            capi::alloc_hash("sha256")
                .and_then(|t| t.digest_sync(message))
                .map_err(|_| "reference digest failed")
        };
        let fd = bound("hash", "sha256")?;
        let op = accept(fd)?;
        let file = call_open(b"/hashed/f\0".as_ptr() as u64, crate::fd::O_RDWR.into())
            .filter(|&file| file >= 0)
            .ok_or("open failed")? as u64;
        let len = data.len() as u64;
        if call(Syscall::Sendfile.raw(), a3(op, file, 0, len)) != Some(len as i64) {
            return Err("sendfile to a hash failed");
        }
        if recv_vec(op, 32).map_err(|_| "recv failed")? != digest(&data)? {
            return Err("the pieces of a file were not one message");
        }
        let mut ends = [0i32; 2];
        if call(Syscall::Pipe.raw(), a0(ends.as_mut_ptr() as u64)) != Some(0) {
            return Err("pipe failed");
        }
        let [reader, writer] = ends.map(|end| end as u64);
        for _ in 0..3 {
            let mut offset = 0u64;
            let args = a5(file, &raw mut offset as u64, writer, 0, 20, 0);
            if call(Syscall::Splice.raw(), args) != Some(20) {
                return Err("splice from the file failed");
            }
        }
        if call(Syscall::Splice.raw(), a5(reader, 0, op, 0, 60, 0)) != Some(60) {
            return Err("splice to a hash failed");
        }
        if recv_vec(op, 32).map_err(|_| "recv failed")? != digest(&data[..60])? {
            return Err("the buffers of a pipe were not one message");
        }
        for fd in [reader, writer, file, op, fd] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_hash_of_a_file);

/// A message may be longer than the send buffer, whatever the hash: an open
/// digest holds none of its input.
fn smoke_af_alg_hash_open_digest_memory() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let piece = alloc::vec![0x5au8; 64 * 1024];
        for name in ["sha256", "sha3-256", "blake2b-512", "crc32c"] {
            let digest = |message: &[u8]| {
                capi::alloc_hash(name)
                    .and_then(|t| t.digest_sync(message))
                    .map_err(|_| "reference digest failed")
            };
            let fd = bound("hash", name)?;
            let op = accept(fd)?;
            // More than the default send buffer in all.
            for _ in 0..6 {
                if send(op, &piece, MSG_MORE) != piece.len() as i64 {
                    return Err("a piece of a long message was refused");
                }
            }
            let long = digest(&alloc::vec![0x5au8; 6 * 64 * 1024])?;
            if recv_vec(op, 64).map_err(|_| "recv failed")? != long {
                return Err("the digest of a long message mismatch");
            }
            if send(op, b"ab", MSG_MORE) != 2 {
                return Err("partial send failed");
            }
            let clone = accept(op)?;
            if digest_once(clone, b"c")? != digest(b"abc")? {
                return Err("a digest over MSG_MORE pieces mismatch");
            }
            if recv_vec(op, 64).map_err(|_| "recv failed")? != digest(b"ab")? {
                return Err("a clone changed the digest it came from");
            }
            close(clone);
            close(op);
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_hash_open_digest_memory);

/// Of two calls on one operation socket the second waits for the lock of the
/// first. A system call here has no stack to sleep on, and gets EBUSY.
fn smoke_af_alg_calls_take_turns() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = bound("hash", "sha256")?;
        let op = accept(fd)?;
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(op as u32).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("the operation socket is not in the fd table")?;
        let socket = ops
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::socket::SocketFile>())
            .ok_or("the operation socket is no socket")?;
        if socket.__test_while_busy(|| send(op, b"x", MSG_MORE)) != Some(EBUSY) {
            return Err("two calls had the operation socket at once");
        }
        if digest_once(op, b"abc")? != hex(SHA256_ABC) {
            return Err("the operation socket was not free after the first call");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_calls_take_turns);

fn smoke_af_alg_hmac_keys() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = bound("hash", "hmac(sha256)")?;
        // Accepted before a key: every call is ENOKEY until the parent has
        // one.
        let op = accept(fd)?;
        if send(op, JEFE_DATA, 0) != ENOKEY {
            return Err("send on a keyless hmac socket was not ENOKEY");
        }
        let mut buf = [0u8; 32];
        if recv(op, &mut buf, MSG_DONTWAIT) != ENOKEY {
            return Err("recv on a keyless hmac socket was not ENOKEY");
        }
        if accept_raw(op) != ENOKEY {
            return Err("accept on a keyless hmac socket was not ENOKEY");
        }
        if setopt(fd, ALG_SET_KEY, b"Jefe") != 0 {
            return Err("hmac ALG_SET_KEY failed");
        }
        if digest_once(op, JEFE_DATA)? != hex(HMAC_JEFE) {
            return Err("HMAC-SHA-256 (RFC 4231 case 2) mismatch");
        }
        // Split across sends.
        if send(op, &JEFE_DATA[..10], MSG_MORE) != 10 {
            return Err("hmac partial send failed");
        }
        if digest_once(op, &JEFE_DATA[10..])? != hex(HMAC_JEFE) {
            return Err("HMAC over MSG_MORE pieces mismatch");
        }
        close(op);
        close(fd);

        // The same key through the keyring.
        crate::keyring::__test_keyring_reset();
        let ktype = b"user\0";
        let desc = b"af_alg:jefe\0";
        let payload = b"Jefe";
        let serial = call(
            Syscall::AddKey.raw(),
            a4(
                ktype.as_ptr() as u64,
                desc.as_ptr() as u64,
                payload.as_ptr() as u64,
                payload.len() as u64,
                // KEY_SPEC_SESSION_KEYRING.
                -3i64 as u64,
            ),
        )
        .ok_or("add_key status")?;
        if serial < 0 {
            return Err("add_key failed");
        }
        let fd = bound("hash", "hmac(sha256)")?;
        if setopt(
            fd,
            ALG_SET_KEY_BY_KEY_SERIAL,
            &(serial as i32).to_ne_bytes(),
        ) != 0
        {
            return Err("ALG_SET_KEY_BY_KEY_SERIAL of a user key failed");
        }
        let op = accept(fd)?;
        if digest_once(op, JEFE_DATA)? != hex(HMAC_JEFE) {
            return Err("HMAC keyed by key serial mismatch");
        }
        close(op);
        close(fd);
        crate::keyring::__test_keyring_reset();
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_hmac_keys);

// ── skcipher ──

/// A keyed skcipher binding and one operation socket on it.
fn skcipher_op(name: &str, key: &[u8]) -> Result<(u64, u64), &'static str> {
    let fd = bound("skcipher", name)?;
    if setopt(fd, ALG_SET_KEY, key) != 0 {
        close(fd);
        return Err("skcipher ALG_SET_KEY failed");
    }
    let op = accept(fd)?;
    Ok((fd, op))
}

fn smoke_af_alg_skcipher_cbc() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let (pt, ct, iv) = (hex(SP800_PT), hex(CBC_CT), hex(CBC_IV));
        let (fd, op) = skcipher_op("cbc(aes)", &hex(AES_KEY))?;
        let enc = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        let dec = Cmsg {
            op: Some(ALG_OP_DECRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        // One shot.
        if sendmsg(op, &pt, &enc, 0) != 64 || recv_vec(op, 64).as_deref() != Ok(&ct[..]) {
            return Err("CBC-AES-128 (SP 800-38A F.2.1) mismatch");
        }
        // One request in two pieces, read as it goes: the IV chains.
        if sendmsg(op, &pt[..32], &enc, MSG_MORE) != 32 {
            return Err("first piece send failed");
        }
        if recv_vec(op, 32).as_deref() != Ok(&ct[..32]) {
            return Err("first piece of a MSG_MORE request mismatch");
        }
        if send(op, &pt[32..], 0) != 32 || recv_vec(op, 32).as_deref() != Ok(&ct[32..]) {
            return Err("second piece did not chain from the first");
        }
        // Two requests, the second without an IV: it continues from the
        // first one's last ciphertext block.
        if sendmsg(op, &pt[..32], &enc, 0) != 32 || recv_vec(op, 32).as_deref() != Ok(&ct[..32]) {
            return Err("first request mismatch");
        }
        if send(op, &pt[32..], 0) != 32 || recv_vec(op, 32).as_deref() != Ok(&ct[32..]) {
            return Err("a request without ALG_SET_IV did not continue the IV");
        }
        // Decrypt.
        if sendmsg(op, &ct, &dec, 0) != 64 || recv_vec(op, 64).as_deref() != Ok(&pt[..]) {
            return Err("CBC decrypt mismatch");
        }
        // A short receive while more input follows processes whole blocks.
        if sendmsg(op, &ct[..40], &dec, MSG_MORE) != 40 {
            return Err("decrypt send failed");
        }
        if recv_vec(op, 64).as_deref() != Ok(&pt[..32]) {
            return Err("an open request did not process whole blocks only");
        }
        if send(op, &ct[40..], 0) != 24 || recv_vec(op, 64).as_deref() != Ok(&pt[32..]) {
            return Err("the rest of a split decrypt mismatch");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_skcipher_cbc);

fn smoke_af_alg_skcipher_errors() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let iv = hex(CBC_IV);
        let (fd, op) = skcipher_op("cbc(aes)", &hex(AES_KEY))?;
        // Nothing sent yet: no request to read.
        let mut buf = [0u8; 64];
        if recv(op, &mut buf, MSG_DONTWAIT) != EAGAIN {
            return Err("recv before any send was not EAGAIN");
        }
        let bad_iv = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&iv[..8]),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &[0u8; 16], &bad_iv, 0) != EINVAL {
            return Err("an 8-byte IV for cbc(aes) was not EINVAL");
        }
        let bad_op = Cmsg {
            op: Some(2),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &[0u8; 16], &bad_op, 0) != EINVAL {
            return Err("ALG_SET_OP 2 was not EINVAL");
        }
        // A cmsg header longer than the control buffer.
        let mut truncated = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: None,
            assoclen: None,
        }
        .encode();
        truncated[0..8].copy_from_slice(&64u64.to_ne_bytes());
        if sendmsg(op, &[0u8; 16], &truncated, 0) != EINVAL {
            return Err("a cmsg overrunning msg_controllen was not EINVAL");
        }
        let enc = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        // A finished request not yet read refuses more input.
        if sendmsg(op, &[0u8; 16], &enc, 0) != 16 {
            return Err("send failed");
        }
        if send(op, &[0u8; 16], 0) != EINVAL {
            return Err("sending after a finished, unread request was not EINVAL");
        }
        if recv(op, &mut buf, MSG_DONTWAIT) != 16 {
            return Err("draining recv failed");
        }
        // Not a whole number of blocks.
        if sendmsg(op, &[0u8; 15], &enc, 0) != 15 {
            return Err("send failed");
        }
        if recv(op, &mut buf, MSG_DONTWAIT) != EINVAL {
            return Err("a 15-byte CBC request was not EINVAL");
        }
        // An open request with a receive buffer under one block.
        if sendmsg(op, &[0u8; 32], &enc, MSG_MORE) != 32 {
            return Err("send failed");
        }
        if recv(op, &mut buf[..8], MSG_DONTWAIT) != EINVAL {
            return Err("an 8-byte recv of an open request was not EINVAL");
        }
        // Less than a block while more input follows: wait for it.
        if recv(op, &mut buf[..32], MSG_DONTWAIT) != 32 {
            return Err("recv of an open request failed");
        }
        if send(op, &[0u8; 8], MSG_MORE) != 8 || recv(op, &mut buf, MSG_DONTWAIT) != EAGAIN {
            return Err("an open request under one block did not wait");
        }
        // Closing the request with an empty sendmsg lets it through (and
        // fail: 8 bytes is not a CBC request).
        if sendmsg(op, &[], &[], 0) != 0 || recv(op, &mut buf, MSG_DONTWAIT) != EINVAL {
            return Err("an empty sendmsg did not end the request");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_skcipher_errors);

fn smoke_af_alg_skcipher_ctr() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let (pt, ct, iv) = (hex(SP800_PT), hex(CTR_CT), hex(CTR_IV));
        let (fd, op) = skcipher_op("ctr(aes)", &hex(AES_KEY))?;
        let enc = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &pt, &enc, 0) != 64 || recv_vec(op, 64).as_deref() != Ok(&ct[..]) {
            return Err("CTR-AES-128 (SP 800-38A F.5.1) mismatch");
        }
        // 20 bytes with more to come: one 16-byte chunk now, the tail
        // once the request ends, with the counter advanced.
        if sendmsg(op, &pt[..20], &enc, MSG_MORE) != 20 {
            return Err("send failed");
        }
        if recv_vec(op, 64).as_deref() != Ok(&ct[..16]) {
            return Err("an open CTR request did not process one whole chunk");
        }
        if sendmsg(op, &[], &[], 0) != 0 || recv_vec(op, 64).as_deref() != Ok(&ct[16..20]) {
            return Err("the CTR tail did not continue the counter");
        }
        // The counter keeps going across requests: the next request,
        // without an IV, starts at block 2.
        if send(op, &pt[32..], 0) != 32 || recv_vec(op, 64).as_deref() != Ok(&ct[32..]) {
            return Err("a CTR request without an IV did not continue the counter");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_skcipher_ctr);

fn smoke_af_alg_skcipher_xts() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        // NARF-chosen inputs; the expected output is the crypto API's.
        let key: Vec<u8> = (0u8..32).collect();
        let iv = hex("33333333330000000000000000000000");
        let pt: Vec<u8> = (0u8..64).map(|b| b.wrapping_mul(7)).collect();
        let reference = capi::alloc_skcipher("xts(aes)")
            .and_then(|mut t| {
                t.setkey(&key)?;
                t.encrypt_sync(&iv, &pt)
            })
            .map_err(|_| "reference xts(aes) failed")?;
        let (fd, op) = skcipher_op("xts(aes)", &key)?;
        let enc = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &pt, &enc, 0) != 64 || recv_vec(op, 64).as_deref() != Ok(&reference[..]) {
            return Err("xts(aes) through AF_ALG differs from the crypto API");
        }
        let dec = Cmsg {
            op: Some(ALG_OP_DECRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &reference, &dec, 0) != 64 || recv_vec(op, 64).as_deref() != Ok(&pt[..]) {
            return Err("xts(aes) round trip mismatch");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_skcipher_xts);

/// Template names through `AF_ALG` (A18): modes no driver implements
/// (`cbc(des)`, `ctr(des3_ede)`, `lrw(aes)`, `cmac(des3_ede)`,
/// `ecb(cipher_null)`) are instantiated on `bind`, a driver name too
/// (`cbc(aes-generic)`), and a split request continues the 8-byte CTR
/// counter and the LRW block index. Vectors: FIPS 81 (DES-CBC), NARF's
/// TDEA-CTR vector of the crypto self-tests, IEEE P1619 LRW-32-AES 1 as
/// Linux `testmgr.h` carries it, SP 800-38B D.4 (TDEA CMAC), SP 800-38A
/// F.2.1 (AES-CBC).
fn smoke_af_alg_skcipher_templates() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let enc_with = |iv: &[u8]| {
            Cmsg {
                op: Some(ALG_OP_ENCRYPT),
                iv: Some(iv),
                assoclen: None,
            }
            .encode()
        };

        // cbc(des), FIPS 81 Appendix C.
        let msg = hex("4e6f77206973207468652074696d6520666f7220616c6c20");
        let (fd, op) = skcipher_op("cbc(des)", &hex("0123456789abcdef"))?;
        let enc = enc_with(&hex("1234567890abcdef"));
        if sendmsg(op, &msg, &enc, 0) != 24
            || recv_vec(op, 64).as_deref()
                != Ok(&hex("e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6")[..])
        {
            return Err("cbc(des) (FIPS 81) mismatch");
        }
        close(op);
        close(fd);

        // ctr(des3_ede): 8-byte counter blocks, carried past 64 bits.
        let pt = hex("4e6f77206973207468652074696d6520666f7220616c6c202121");
        let ct = hex("5f29d4dd7c6acecc95c0c1df4949d70928d501bcf8e7a7407f9f");
        let (fd, op) = skcipher_op(
            "ctr(des3_ede)",
            &hex("0123456789abcdef23456789abcdef01456789abcdef0123"),
        )?;
        let enc = enc_with(&hex("fffffffffffffffe"));
        if sendmsg(op, &pt, &enc, 0) != 26 || recv_vec(op, 64).as_deref() != Ok(&ct[..]) {
            return Err("ctr(des3_ede) mismatch");
        }
        // 12 bytes with more to come: one 8-byte chunk now, the tail at
        // the end; the next request continues from block 2.
        if sendmsg(op, &pt[..12], &enc, MSG_MORE) != 12
            || recv_vec(op, 64).as_deref() != Ok(&ct[..8])
        {
            return Err("an open ctr(des3_ede) request did not process one 8-byte chunk");
        }
        if sendmsg(op, &[], &[], 0) != 0 || recv_vec(op, 64).as_deref() != Ok(&ct[8..12]) {
            return Err("the ctr(des3_ede) tail did not continue the counter");
        }
        if send(op, &pt[16..], 0) != 10 || recv_vec(op, 64).as_deref() != Ok(&ct[16..]) {
            return Err("a ctr(des3_ede) request without an IV did not continue the counter");
        }
        close(op);
        close(fd);

        // lrw(aes): the three-block vector whose index wraps; a second
        // request without an IV continues from the next block index.
        let pt = hex(
            "303132333435363738394142434445463031323334353637383941424344454630313233343536373839414243444546",
        );
        let ct = hex(
            "479050f6f48d5c7f84c783952da202c0da7fa3c0882a0a50fbc1780339fe1de5f1b273cd65a3df5fe95d489254634eb8",
        );
        let (fd, op) = skcipher_op(
            "lrw(aes)",
            &hex("4562ac25f828176d4c268414b5680185258e2a05e73e9d03ee5a830ccc094c87"),
        )?;
        let enc = enc_with(&hex("ffffffffffffffffffffffffffffffff"));
        if sendmsg(op, &pt, &enc, 0) != 48 || recv_vec(op, 64).as_deref() != Ok(&ct[..]) {
            return Err("lrw(aes) (IEEE P1619) mismatch");
        }
        if sendmsg(op, &pt[..16], &enc, 0) != 16 || recv_vec(op, 64).as_deref() != Ok(&ct[..16]) {
            return Err("lrw(aes) first request mismatch");
        }
        if send(op, &pt[16..], 0) != 32 || recv_vec(op, 64).as_deref() != Ok(&ct[16..]) {
            return Err("lrw(aes) did not continue the block index");
        }
        close(op);
        close(fd);

        // ecb(cipher_null): no key needed (Linux sets NEED_KEY only for a
        // nonzero maximum key size).
        let fd = bound("skcipher", "ecb(cipher_null)")?;
        let op = accept(fd)?;
        let enc = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: None,
            assoclen: None,
        }
        .encode();
        if sendmsg(op, b"null", &enc, 0) != 4 || recv_vec(op, 64).as_deref() != Ok(&b"null"[..]) {
            return Err("ecb(cipher_null) is not the identity");
        }
        close(op);
        close(fd);

        // A driver name instantiates over that driver.
        let (fd, op) = skcipher_op("cbc(aes-generic)", &hex(AES_KEY))?;
        let enc = enc_with(&hex(CBC_IV));
        let ok = sendmsg(op, &hex(SP800_PT), &enc, 0) == 64
            && recv_vec(op, 64).as_deref() == Ok(&hex(CBC_CT)[..]);
        close(op);
        close(fd);
        capi::unregister("cbc(aes-generic)");
        if !ok {
            return Err("cbc(aes-generic) mismatch");
        }

        // cmac(des3_ede), SP 800-38B D.4.
        let fd = bound("hash", "cmac(des3_ede)")?;
        if setopt(
            fd,
            ALG_SET_KEY,
            &hex("8aa83bf8cbda10620bc1bf19fbb6cd58bc313d4a371ca8b5"),
        ) != 0
        {
            return Err("cmac(des3_ede) ALG_SET_KEY failed");
        }
        let op = accept(fd)?;
        if digest_once(op, &hex("6bc1bee22e409f96"))? != hex("8e8f293136283797") {
            return Err("cmac(des3_ede) (SP 800-38B D.4) mismatch");
        }
        close(op);
        close(fd);

        // Templates whose inner does not fit are not found.
        let fd = alg_socket()?;
        let e = bind_raw(fd, &sockaddr_alg("skcipher", "xts(des)"));
        close(fd);
        if e != ENOENT {
            return Err("xts(des) did not fail with ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_skcipher_templates);

/// The queue budget (`max(sk_sndbuf & PAGE_MASK, PAGE_SIZE)`) and poll.
fn smoke_af_alg_skcipher_poll_and_memory_limit() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let iv = hex(CBC_IV);
        let (fd, op) = skcipher_op("cbc(aes)", &hex(AES_KEY))?;
        // Idle: readable (no request open) and writable, as af_alg_poll.
        if revents(op) != POLLIN | POLLOUT {
            return Err("an idle skcipher socket was not POLLIN|POLLOUT");
        }
        let enc = Cmsg {
            op: Some(ALG_OP_ENCRYPT),
            iv: Some(&iv),
            assoclen: None,
        }
        .encode();
        if sendmsg(op, &[], &enc, MSG_MORE) != 0 || revents(op) != POLLOUT {
            return Err("an open, empty request was not POLLOUT only");
        }
        let one = 1u32.to_ne_bytes();
        if setopt_raw(op, SOL_SOCKET, SO_SNDBUF, one.as_ptr() as u64, 4) != 0 {
            return Err("SO_SNDBUF failed");
        }
        let mut val = [0u8; 4];
        if getopt_raw(op, SOL_SOCKET, SO_SNDBUF, &mut val) != 0 {
            return Err("getsockopt SO_SNDBUF failed");
        }
        let sndbuf = u32::from_ne_bytes(val) as usize;
        let limit = (sndbuf & !4095).max(4096);
        let big = alloc::vec![0x5au8; limit + 512];
        if send(op, &big, MSG_DONTWAIT) != limit as i64 {
            return Err("a send past the budget did not stop at it");
        }
        if send(op, &[0u8; 16], MSG_DONTWAIT) != EAGAIN {
            return Err("a send into a full queue was not EAGAIN");
        }
        if revents(op) & POLLOUT != 0 || revents(op) & POLLIN == 0 {
            return Err("a full queue was not POLLIN without POLLOUT");
        }
        let out = recv_vec(op, limit).map_err(|_| "draining recv failed")?;
        if out.len() != limit {
            return Err("draining recv returned a short count");
        }
        if revents(op) & POLLOUT == 0 {
            return Err("a drained queue was not POLLOUT");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "userspace/af_alg",
    smoke_af_alg_skcipher_poll_and_memory_limit
);

// ── aead ──

fn aead_op(name: &str, key: &[u8]) -> Result<(u64, u64), &'static str> {
    let fd = bound("aead", name)?;
    if setopt(fd, ALG_SET_KEY, key) != 0 {
        close(fd);
        return Err("aead ALG_SET_KEY failed");
    }
    let op = accept(fd)?;
    Ok((fd, op))
}

/// Run one AEAD request: `input` is `AAD ‖ text`.
fn aead_request(
    op: u64,
    enc: bool,
    iv: &[u8],
    assoclen: usize,
    input: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, i64> {
    let ctl = Cmsg {
        op: Some(if enc { ALG_OP_ENCRYPT } else { ALG_OP_DECRYPT }),
        iv: Some(iv),
        assoclen: Some(assoclen as u32),
    }
    .encode();
    let sent = sendmsg(op, input, &ctl, 0);
    if sent != input.len() as i64 {
        return Err(if sent < 0 { sent } else { EIO });
    }
    recv_vec(op, out_len)
}

fn smoke_af_alg_aead_gcm() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let zero_iv = [0u8; 12];
        let (fd, op) = aead_op("gcm(aes)", &[0u8; 16])?;
        // GCM test case 2: K = 0, IV = 0, P = 0^128.
        let sealed = aead_request(op, true, &zero_iv, 0, &[0u8; 16], 32)
            .map_err(|_| "gcm encrypt failed")?;
        if sealed != hex(GCM_TC2_CT_TAG) {
            return Err("AES-128-GCM test case 2 mismatch");
        }
        // With AAD: the output repeats it ahead of ciphertext ‖ tag.
        let key: Vec<u8> = (1u8..=16).collect();
        let iv: Vec<u8> = (0x20u8..0x2c).collect();
        let aad = b"header-bytes";
        let pt = b"the quick brown fox jumps over the lazy dog";
        close(op);
        close(fd);
        let (fd, op) = aead_op("gcm(aes)", &key)?;
        let mut input = aad.to_vec();
        input.extend_from_slice(pt);
        let out = aead_request(op, true, &iv, aad.len(), &input, aad.len() + pt.len() + 16)
            .map_err(|_| "gcm encrypt with AAD failed")?;
        let reference = capi::alloc_aead("gcm(aes)")
            .and_then(|mut t| {
                t.setkey(&key)?;
                t.seal_sync(&iv, aad, pt)
            })
            .map_err(|_| "reference gcm failed")?;
        if out[..aad.len()] != aad[..] || out[aad.len()..] != reference[..] {
            return Err("gcm(aes) output was not AAD ‖ ciphertext ‖ tag");
        }
        // Decrypt: AAD ‖ ciphertext ‖ tag in, AAD ‖ plaintext out.
        let opened = aead_request(op, false, &iv, aad.len(), &out, aad.len() + pt.len())
            .map_err(|_| "gcm decrypt failed")?;
        if opened[aad.len()..] != pt[..] || opened[..aad.len()] != aad[..] {
            return Err("gcm(aes) decrypt mismatch");
        }
        // A tag that does not verify: EBADMSG, and the input is consumed.
        let mut forged = out.clone();
        *forged.last_mut().unwrap() ^= 1;
        if aead_request(op, false, &iv, aad.len(), &forged, aad.len() + pt.len()) != Err(EBADMSG) {
            return Err("a forged gcm tag was not EBADMSG");
        }
        let mut buf = [0u8; 128];
        if recv(op, &mut buf, MSG_DONTWAIT) != EAGAIN {
            return Err("a failed decrypt left input queued");
        }
        // Decrypt input shorter than assoclen + tag.
        if aead_request(op, false, &iv, aad.len(), &out[..aad.len() + 8], 64) != Err(EINVAL) {
            return Err("decrypt input under AAD + tag was not EINVAL");
        }
        close(op);
        close(fd);

        // ALG_SET_AEAD_AUTHSIZE: the value is optlen.
        let fd = bound("aead", "gcm(aes)")?;
        if setopt_raw(fd, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, 0, 17) != EINVAL {
            return Err("authsize 17 for gcm was not EINVAL");
        }
        if setopt_raw(fd, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, 0, 12) != 0 {
            return Err("authsize 12 for gcm failed");
        }
        if setopt(fd, ALG_SET_KEY, &key) != 0 {
            return Err("gcm key failed");
        }
        let op = accept(fd)?;
        let out = aead_request(op, true, &iv, aad.len(), &input, aad.len() + pt.len() + 12)
            .map_err(|_| "gcm encrypt with a 12-byte tag failed")?;
        if out.len() != aad.len() + pt.len() + 12 || out[aad.len()..] != reference[..pt.len() + 12]
        {
            return Err("a 12-byte gcm tag was not the truncated 16-byte tag");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_aead_gcm);

fn smoke_af_alg_aead_rfc7539() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let name = "rfc7539(chacha20,poly1305)";
        // Inputs from RFC 8439, section 2.8.2 (plaintext truncated); the
        // expected output is the crypto API's.
        let key: Vec<u8> = (0x80u8..0xa0).collect();
        let iv = hex("070000004041424344454647");
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip";
        let reference = capi::alloc_aead(name)
            .and_then(|mut t| {
                t.setkey(&key)?;
                t.seal_sync(&iv, &aad, pt)
            })
            .map_err(|_| "reference rfc7539 failed")?;
        let (fd, op) = aead_op(name, &key)?;
        let mut input = aad.clone();
        input.extend_from_slice(pt);
        let out = aead_request(op, true, &iv, aad.len(), &input, aad.len() + pt.len() + 16)
            .map_err(|_| "rfc7539 encrypt failed")?;
        if out[..aad.len()] != aad[..] || out[aad.len()..] != reference[..] {
            return Err("rfc7539 through AF_ALG differs from the crypto API");
        }
        let opened = aead_request(op, false, &iv, aad.len(), &out, aad.len() + pt.len())
            .map_err(|_| "rfc7539 decrypt failed")?;
        if opened[aad.len()..] != pt[..] {
            return Err("rfc7539 round trip mismatch");
        }
        let mut forged = out.clone();
        forged[aad.len()] ^= 0x80;
        if aead_request(op, false, &iv, aad.len(), &forged, aad.len() + pt.len()) != Err(EBADMSG) {
            return Err("a modified rfc7539 ciphertext was not EBADMSG");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_aead_rfc7539);

// ── rng ──

fn smoke_af_alg_rng() -> TestResult {
    let Some(rng) = capi::list()
        .into_iter()
        .find(|r| r.info.kind == capi::Kind::Rng && r.state == capi::TestState::Passed)
    else {
        return TestResult::Skip("no rng registered");
    };
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        let fd = bound("rng", &rng.info.name)?;
        let op = accept(fd)?;
        let first = recv_vec(op, 200).map_err(|_| "rng recv failed")?;
        if first.len() != 128 {
            return Err("an rng recv was not capped at 128 bytes");
        }
        let second = recv_vec(op, 64).map_err(|_| "rng recv failed")?;
        if second.len() != 64 || second[..] == first[..64] {
            return Err("two rng reads were equal");
        }
        if send(op, b"addtl", 0) != EOPNOTSUPP {
            return Err("send on a plain rng socket was not EOPNOTSUPP");
        }
        // An rng operation socket is always keyed (`rng_accept_parent`
        // never answers -ENOKEY), so while it is open the parent's
        // options are frozen (`alg_setsockopt`: refcnt != nokey_refcnt).
        if setopt(fd, ALG_SET_KEY, b"af_alg seed") != EBUSY {
            return Err("rng ALG_SET_KEY with an operation socket open was not EBUSY");
        }
        close(op);
        // ALG_SET_KEY reseeds (as personalization over fresh entropy).
        if setopt(fd, ALG_SET_KEY, b"af_alg seed") != 0 {
            return Err("rng ALG_SET_KEY failed");
        }
        let op = accept(fd)?;
        if recv_vec(op, 32).map(|v| v.len()) != Ok(32) {
            return Err("rng read after reseed failed");
        }
        close(op);
        close(fd);

        // ALG_SET_DRBG_ENTROPY: CAP_SYS_ADMIN, once, at most 128 bytes.
        let fd = bound("rng", &rng.info.name)?;
        with_caps(crate::handlers::CAP_FULL_SET & !CAP_SYS_ADMIN_BIT, || {
            if setopt(fd, ALG_SET_DRBG_ENTROPY, &[7u8; 32]) != EACCES {
                return Err("ALG_SET_DRBG_ENTROPY without CAP_SYS_ADMIN was not EACCES");
            }
            Ok(())
        })?;
        if setopt(fd, ALG_SET_DRBG_ENTROPY, &[7u8; 129]) != EMSGSIZE {
            return Err("129 bytes of DRBG entropy was not EMSGSIZE");
        }
        if setopt(fd, ALG_SET_DRBG_ENTROPY, &[7u8; 48]) != 0 {
            return Err("ALG_SET_DRBG_ENTROPY failed");
        }
        if setopt(fd, ALG_SET_DRBG_ENTROPY, &[7u8; 48]) != EINVAL {
            return Err("a second ALG_SET_DRBG_ENTROPY was not EINVAL");
        }
        // Test-entropy sockets take additional input by sendmsg.
        let op = accept(fd)?;
        if send(op, &[1u8; 129], 0) != EMSGSIZE {
            return Err("129 bytes of additional input was not EMSGSIZE");
        }
        if send(op, &[1u8; 16], 0) != 16 || recv_vec(op, 32).map(|v| v.len()) != Ok(32) {
            return Err("an rng test socket read failed");
        }
        close(op);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("userspace/af_alg", smoke_af_alg_rng);

// ── NETLINK_CRYPTO over a socket ──

mod nl {
    pub use narf_net::netlink_crypto::*;
}

const NETLINK_CRYPTO: u64 = 21;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

fn nl_socket() -> Result<u64, &'static str> {
    match socket_raw(AF_NETLINK, SOCK_RAW, NETLINK_CRYPTO) {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("socket(AF_NETLINK, SOCK_RAW, NETLINK_CRYPTO) failed"),
    }
}

/// Send one request and collect replies up to the first that ends it (an
/// error/ack, a non-multipart report, or `NLMSG_DONE`).
fn nl_exchange(fd: u64, request: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    if send(fd, request, 0) != request.len() as i64 {
        return Err("NETLINK_CRYPTO send failed");
    }
    let mut replies = Vec::new();
    loop {
        let Ok(datagram) = recv_vec(fd, 8192) else {
            return Ok(replies);
        };
        if datagram.len() < 16 {
            return Err("short NETLINK_CRYPTO reply");
        }
        for msg in narf_net::netlink_dump::messages(&datagram) {
            let kind = u16::from_ne_bytes([msg[4], msg[5]]);
            let multi = u16::from_ne_bytes([msg[6], msg[7]]) & 0x2 != 0;
            replies.push(msg.to_vec());
            if kind == NLMSG_ERROR || kind == NLMSG_DONE || !multi {
                return Ok(replies);
            }
        }
    }
}

/// The errno of a lone `NLMSG_ERROR` reply (0 for an ack).
fn nl_status(replies: &[Vec<u8>]) -> Option<i32> {
    match replies {
        [m] if u16::from_ne_bytes([m[4], m[5]]) == NLMSG_ERROR => {
            Some(-i32::from_ne_bytes([m[16], m[17], m[18], m[19]]))
        }
        _ => None,
    }
}

/// `/proc/crypto` through a private procfs mount.
fn proc_crypto() -> Result<alloc::string::String, &'static str> {
    const BASE: &str = "/proc_af_alg_test";
    narf_filesystem::procfs::aggregate::register_all();
    let auth = bootstrap_mount_authority();
    let handle = registry()
        .mount(&auth, BASE, narf_filesystem::procfs::ProcFs)
        .map_err(|_| "procfs mount failed")?;
    let path = alloc::format!("{BASE}/crypto\0");
    let result = (|| {
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open /proc/crypto failed"),
        };
        let mut text = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            match call(
                Syscall::Read.raw(),
                a2(fd, chunk.as_mut_ptr() as u64, chunk.len() as u64),
            ) {
                Some(0) => break,
                Some(n) if n > 0 => text.extend_from_slice(&chunk[..n as usize]),
                _ => {
                    close(fd);
                    return Err("read /proc/crypto failed");
                }
            }
        }
        close(fd);
        alloc::string::String::from_utf8(text).map_err(|_| "/proc/crypto not utf-8")
    })();
    let _ = registry().unmount(&handle, BASE);
    result
}

/// The `/proc/crypto` stanza of `driver`.
fn proc_stanza(text: &str, driver: &str) -> Option<alloc::string::String> {
    text.split("\n\n")
        .find(|s| {
            s.lines().any(|l| {
                l.starts_with("driver") && l.split(':').nth(1).map(str::trim) == Some(driver)
            })
        })
        .map(alloc::string::String::from)
}

const SPARE: &str = "sha256-af-alg-nl-test";

fn smoke_netlink_crypto_socket_report_and_dump() -> TestResult {
    with_setup(|| {
        let fd = nl_socket()?;
        let req = nl::request(nl::CRYPTO_MSG_GETALG, 0, 1, "", "cbc-aes-generic", None);
        let replies = nl_exchange(fd, &req)?;
        let rep = replies
            .first()
            .and_then(|m| nl::parse_report(m))
            .ok_or("GETALG reply did not parse")?;
        if rep.name != "cbc(aes)" || rep.module != "kernel" {
            return Err("GETALG reported the wrong algorithm");
        }
        if rep.flags & nl::CRYPTO_ALG_TYPE_MASK != nl::CRYPTO_ALG_TYPE_SKCIPHER {
            return Err("GETALG type bits are not skcipher");
        }
        if !matches!(rep.report, Some((nl::CRYPTOCFGA_REPORT_BLKCIPHER, _))) {
            return Err("GETALG carried no CRYPTOCFGA_REPORT_BLKCIPHER");
        }
        let missing = nl::request(nl::CRYPTO_MSG_GETALG, 0, 2, "no-such-alg", "", None);
        if nl_status(&nl_exchange(fd, &missing)?) != Some(2) {
            return Err("GETALG of an unknown algorithm was not ENOENT");
        }
        let dump = nl::request(nl::CRYPTO_MSG_GETALG, 0x300, 3, "", "", None);
        let replies = nl_exchange(fd, &dump)?;
        let Some((done, reports)) = replies.split_last() else {
            return Err("dump returned nothing");
        };
        if u16::from_ne_bytes([done[4], done[5]]) != NLMSG_DONE {
            return Err("dump did not end in NLMSG_DONE");
        }
        let expected = narf_crypto::api::user::registered().len();
        if reports.len() != expected || reports.iter().any(|m| nl::parse_report(m).is_none()) {
            return Err("dump did not report every registration");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "net/netlink_crypto",
    smoke_netlink_crypto_socket_report_and_dump
);

fn smoke_netlink_crypto_updatealg_priority() -> TestResult {
    with_setup(|| {
        let Some((mut info, imp)) = capi::generic::algorithms()
            .into_iter()
            .find(|(i, _)| i.name == "sha256")
        else {
            return Err("no generic sha256");
        };
        info.driver = alloc::string::String::from(SPARE);
        info.priority = 50;
        if capi::register(info, imp).is_err() {
            return Err("spare sha256 did not register");
        }
        let outcome = (|| {
            let fd = nl_socket()?;
            // Without CAP_NET_ADMIN the update is refused.
            with_caps(crate::handlers::CAP_FULL_SET & !CAP_NET_ADMIN_BIT, || {
                let req = nl::request(nl::CRYPTO_MSG_UPDATEALG, 0x4, 4, "", SPARE, Some(9000));
                if nl_status(&nl_exchange(fd, &req)?) != Some(1) {
                    return Err("UPDATEALG without CAP_NET_ADMIN was not EPERM");
                }
                Ok(())
            })?;
            let req = nl::request(nl::CRYPTO_MSG_UPDATEALG, 0x4, 5, "", SPARE, Some(9000));
            if nl_status(&nl_exchange(fd, &req)?) != Some(0) {
                return Err("UPDATEALG priority 9000 was not acknowledged");
            }
            // Selection follows the priority.
            let chosen = capi::alloc_hash("sha256").map(|t| t.info().driver.clone());
            if chosen.as_deref() != Ok(SPARE) {
                return Err("sha256 selection did not follow the raised priority");
            }
            // An AF_ALG bind by name gets it and still computes SHA-256.
            {
                let _unrestricted = Unrestricted::new();
                let alg = bound("hash", "sha256")?;
                let op = accept(alg)?;
                let digest = digest_once(op, b"abc")?;
                close(op);
                close(alg);
                if digest != hex(SHA256_ABC) {
                    return Err("sha256 via the re-prioritised driver mismatch");
                }
            }
            // /proc/crypto shows the new priority.
            let text = proc_crypto()?;
            let stanza =
                proc_stanza(&text, SPARE).ok_or("spare driver missing from /proc/crypto")?;
            if !stanza
                .lines()
                .any(|l| l.starts_with("priority") && l.ends_with(": 9000"))
            {
                return Err("/proc/crypto did not show priority 9000");
            }
            // And back down.
            let req = nl::request(nl::CRYPTO_MSG_UPDATEALG, 0x4, 6, "", SPARE, Some(50));
            if nl_status(&nl_exchange(fd, &req)?) != Some(0) {
                return Err("UPDATEALG back to 50 was not acknowledged");
            }
            if capi::alloc_hash("sha256")
                .map(|t| t.info().driver.clone())
                .as_deref()
                == Ok(SPARE)
            {
                return Err("sha256 selection did not follow the lowered priority");
            }
            close(fd);
            Ok(())
        })();
        capi::unregister(SPARE);
        outcome
    })
}
kernel_test_in!(
    "net/netlink_crypto",
    smoke_netlink_crypto_updatealg_priority
);

fn smoke_netlink_crypto_delalg_refused_while_in_use() -> TestResult {
    with_setup(|| {
        let _unrestricted = Unrestricted::new();
        // An AF_ALG socket holds the hmac instance.
        let alg = bound("hash", "hmac(sha3-256)")?;
        let driver = capi::alloc_hash("hmac(sha3-256)")
            .map(|t| t.info().driver.clone())
            .map_err(|_| "hmac(sha3-256) lookup failed")?;
        let fd = nl_socket()?;
        let del = nl::request(nl::CRYPTO_MSG_DELALG, 0x4, 7, "", &driver, None);
        if nl_status(&nl_exchange(fd, &del)?) != Some(16) {
            close(alg);
            return Err("DELALG of an instance held by an AF_ALG socket was not EBUSY");
        }
        // A core algorithm is never deletable.
        let core = nl::request(nl::CRYPTO_MSG_DELALG, 0x4, 8, "", "sha3-256-generic", None);
        if nl_status(&nl_exchange(fd, &core)?) != Some(22) {
            close(alg);
            return Err("DELALG of a core algorithm was not EINVAL");
        }
        close(alg);
        if nl_status(&nl_exchange(fd, &del)?) != Some(0) {
            return Err("DELALG after the AF_ALG socket closed was not acknowledged");
        }
        let get = nl::request(nl::CRYPTO_MSG_GETALG, 0, 9, "", &driver, None);
        if nl_status(&nl_exchange(fd, &get)?) != Some(2) {
            return Err("a deleted instance was still reported");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "net/netlink_crypto",
    smoke_netlink_crypto_delalg_refused_while_in_use
);
