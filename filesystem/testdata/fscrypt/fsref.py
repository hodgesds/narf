#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# SPDX-FileCopyrightText: NARF contributors
# Copyright (C) 2015, Google, Inc.
# Copyright (C) 2015, Motorola Mobility
# Linux sources for portions of this file:
# - fs/crypto/fscrypt_private.h (GPL-2.0-only)
#   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fscrypt_private.h
#   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
# - fs/crypto/fname.c (GPL-2.0-only)
#   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fname.c
#   Original authors: Uday Savagaonkar, Jaegeuk Kim; Google, Inc.; Motorola Mobility
# Related Linux source (v7.3-rc4): Documentation/filesystems/fscrypt.rst.
# Modified for NARF, 2026-12-15. The HKDF context bytes and the no-key name
# layout follow those files; the ciphers are written from RFC 5869,
# IEEE 1619, RFC 3962 (CBC-CS3), the HCTR2 paper and the SipHash paper, or
# taken from the `cryptography` package (AES-ECB/CBC/XTS).
# Linux kernel credits: see LICENSES.md.
#
# Independent fscrypt reference model the known-answer vectors in
# filesystem/src/fscrypt/tests.rs were computed with (see gen_vectors.py).
import hashlib, hmac, struct, base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def hkdf_sha512(master, context, info, length):
    prk = hmac.new(b"\0" * 64, master, hashlib.sha512).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + b"fscrypt\0" + bytes([context]) + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:length]

def ecb_enc(key, data):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(data) + e.finalize()

def ecb_dec(key, data):
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(data) + d.finalize()

def cbc_enc(key, iv, data):
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()

def xts_enc(key, iv, data):
    e = Cipher(algorithms.AES(key), modes.XTS(iv)).encryptor()
    return e.update(data) + e.finalize()

def cts_enc(key, iv, p):
    # CBC-CS3 (Linux cts(cbc(aes))): last two blocks always swapped when n > 16.
    n = len(p)
    assert n >= 16
    if n == 16:
        return cbc_enc(key, iv, p)
    d = n % 16 or 16
    head = n - d - 16
    c = cbc_enc(key, iv, p[:head + 16])
    last = c[head:head + 16]
    pn = p[head + 16:] + b"\0" * (16 - d)
    x = bytes(a ^ b for a, b in zip(pn, last))
    cn = ecb_enc(key, x)
    return c[:head] + cn + last[:d]

def essiv_cbc_enc(key, iv, data):
    salt = hashlib.sha256(key).digest()
    iv2 = ecb_enc(salt, iv)
    return cbc_enc(key, iv2, data)

# ---- POLYVAL / HCTR2 (Crowley et al. 2021) ----
P = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1
def gf_mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        b >>= 1
        a <<= 1
    # reduce
    for i in range(r.bit_length() - 1, 127, -1):
        if r >> i & 1:
            r ^= P << (i - 128)
    return r
XINV128 = None
def polyval_dot(a, b):
    # a*b*x^-128 mod P
    global XINV128
    if XINV128 is None:
        # x^-128 mod P: compute inverse of x^128 by exponentiation (field order 2^128-1)
        x128 = (1 << 128) ^ P  # x^128 mod P
        e = (1 << 128) - 2
        res, base = 1, x128
        while e:
            if e & 1: res = gf_mul(res, base)
            base = gf_mul(base, base)
            e >>= 1
        XINV128 = res
    return gf_mul(gf_mul(a, b), XINV128)
def polyval(h, blocks):
    hi = int.from_bytes(h, "little")
    s = 0
    for blk in blocks:
        s = polyval_dot(s ^ int.from_bytes(blk, "little"), hi)
    return s.to_bytes(16, "little")
def pad_blocks(x):
    out = []
    for i in range(0, len(x), 16):
        b = x[i:i + 16]
        out.append(b + b"\0" * (16 - len(b)))
    return out
def hctr2_hash(h, tweak, x, msglen):
    first = (len(tweak) * 8 * 2 + 2 + (1 if msglen % 16 else 0)).to_bytes(16, "little")
    blocks = [first] + pad_blocks(tweak)
    whole = len(x) // 16 * 16
    blocks += pad_blocks(x[:whole])
    if whole < len(x):
        last = x[whole:] + b"\x01"
        blocks.append(last + b"\0" * (16 - len(last)))
    return polyval(h, blocks)
def xctr(key, iv, data):
    out = bytearray()
    for i in range(0, len(data), 16):
        ctr = ((i // 16) + 1).to_bytes(16, "little")
        ks = ecb_enc(key, bytes(a ^ b for a, b in zip(iv, ctr)))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    return bytes(out)
def hctr2_enc(key, tweak, m):
    h = ecb_enc(key, b"\0" * 16)
    l = ecb_enc(key, (1).to_bytes(16, "little"))
    M, N = m[:16], m[16:]
    MM = bytes(a ^ b for a, b in zip(M, hctr2_hash(h, tweak, N, len(m))))
    UU = ecb_enc(key, MM)
    S = bytes(a ^ b ^ c for a, b, c in zip(MM, UU, l))
    V = xctr(key, S, N)
    U = bytes(a ^ b for a, b in zip(UU, hctr2_hash(h, tweak, V, len(m))))
    return U + V

# ---- SipHash-2-4 ----
def rotl(x, b): return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF
def siphash24(k, m):
    k0, k1 = struct.unpack("<QQ", k)
    v0 = k0 ^ 0x736f6d6570736575; v1 = k1 ^ 0x646f72616e646f6d
    v2 = k0 ^ 0x6c7967656e657261; v3 = k1 ^ 0x7465646279746573
    M = 0xFFFFFFFFFFFFFFFF
    def rnd():
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & M; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32)
        v2 = (v2 + v3) & M; v3 = rotl(v3, 16); v3 ^= v2
        v0 = (v0 + v3) & M; v3 = rotl(v3, 21); v3 ^= v0
        v2 = (v2 + v1) & M; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32)
    b = (len(m) & 0xff) << 56
    full = len(m) // 8 * 8
    for i in range(0, full, 8):
        w = struct.unpack("<Q", m[i:i + 8])[0]
        v3 ^= w; rnd(); rnd(); v0 ^= w
    tail = m[full:]
    for i, c in enumerate(tail): b |= c << (8 * i)
    v3 ^= b; rnd(); rnd(); v0 ^= b
    v2 ^= 0xff
    for _ in range(4): rnd()
    return v0 ^ v1 ^ v2 ^ v3

def pad_name(name, pad):
    l = max(len(name), 16)
    l = (l + pad - 1) // pad * pad
    l = min(l, 255)
    return name + b"\0" * (l - len(name))

def nokey_name(hash_, minor, ct):
    raw = struct.pack("<II", hash_, minor)
    if len(ct) <= 149:
        raw += ct
    else:
        raw += ct[:149] + hashlib.sha256(ct[149:]).digest()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def iv16(index, nonce=b""):
    return (struct.pack("<Q", index) + nonce).ljust(16, b"\0")[:16]
def iv32(index, nonce=b""):
    return (struct.pack("<Q", index) + nonce).ljust(32, b"\0")

def hexs(b): return b.hex()
