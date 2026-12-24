#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): none (Linux has no TLS client).
# Linux kernel credits: see LICENSES.md.
"""Capture the X25519MLKEM768 interop fixtures for net/src/tls_pq_tests.rs.

A minimal TLS 1.3 client that sends exactly the ClientHello NARF's
net/src/tls_client.rs builds (same extension order, same injected
randomness), runs the handshake against `openssl s_server` (OpenSSL >= 3.5,
which implements X25519MLKEM768), sends one application-data line to the
`-rev` echo server and records every byte each side sent. The kernel test
replays the server bytes into NARF's client and asserts NARF wrote the
same bytes this client did, so a drift in either side fails the test.

usage: pq_capture.py OUTDIR
Generates an Ed25519 CA + `narf.test` leaf in OUTDIR, then one
`pq_<scenario>_{server,client}.tls` pair per scenario: the raw TLS
records each side sent. Copy pq_ca_ed25519.der and the .tls files into
net/src/tls_fixtures/. Needs python3-cryptography with ML-KEM (>= 46).
"""
import hashlib
import hmac
import os
import socket
import struct
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

G_X25519 = 0x001D
G_HYBRID = 0x11EC

# Injected client randomness (mirrored in net/src/tls_hybrid_tests.rs).
CLIENT_RANDOM = bytes(range(0x40, 0x60))
X25519_PRIV = bytes(range(0x80, 0xA0))
HYBRID_SEED = bytes((0x11 * i + 7) & 0xFF for i in range(96))  # d || z || x25519 sk

SERVER_NAME = b"narf.test"
SUITES = [0x1301]  # tls_pq_tests.rs pins offered_suites and offered_sig_algs
SIG_ALGS = [0x0401, 0x0403, 0x0804, 0x0807]
APP_LINE = b"narf hybrid ping\n"

SCENARIOS = {
    # name: (offered groups, groups with a share in ClientHello1,
    #        s_server -groups)
    "hybrid": ([G_HYBRID, G_X25519], [G_HYBRID, G_X25519], "X25519MLKEM768:X25519"),
    "server_x25519": ([G_HYBRID, G_X25519], [G_HYBRID, G_X25519], "X25519"),
    "hrr_x25519": ([G_HYBRID, G_X25519], [G_HYBRID], "X25519"),
    "hrr_hybrid": ([G_HYBRID, G_X25519], [G_X25519], "X25519MLKEM768"),
}


def u16(v):
    return struct.pack(">H", v)


def u24(v):
    return struct.pack(">I", v)[1:]


def ext(t, data):
    return u16(t) + u16(len(data)) + data


class Shares:
    """Per-group key material; injected material is used once per group."""

    def __init__(self):
        self.used = set()
        self.priv = {}

    def make(self, group):
        first = group not in self.used
        self.used.add(group)
        assert first, "fixture never needs a second share per group"
        if group == G_X25519:
            sk = x25519.X25519PrivateKey.from_private_bytes(X25519_PRIV)
            self.priv[group] = sk
            return sk.public_key().public_bytes_raw()
        if group == G_HYBRID:
            mk = mlkem.MLKEM768PrivateKey.from_seed_bytes(HYBRID_SEED[:64])
            xk = x25519.X25519PrivateKey.from_private_bytes(HYBRID_SEED[64:])
            self.priv[group] = (mk, xk)
            return mk.public_key().public_bytes_raw() + xk.public_key().public_bytes_raw()
        raise ValueError(group)

    def shared(self, group, server_share):
        if group == G_X25519:
            assert len(server_share) == 32
            return self.priv[group].exchange(x25519.X25519PublicKey.from_public_bytes(server_share))
        mk, xk = self.priv[group]
        assert len(server_share) == 1088 + 32
        ss_m = mk.decapsulate(server_share[:1088])
        ss_x = xk.exchange(x25519.X25519PublicKey.from_public_bytes(server_share[1088:]))
        return ss_m + ss_x


def client_hello(groups, shares, cookie=None):
    body = u16(0x0303) + CLIENT_RANDOM + b"\x00"
    body += u16(2 * len(SUITES)) + b"".join(u16(s) for s in SUITES)
    body += b"\x01\x00"
    exts = b""
    if cookie is not None:
        exts += ext(44, u16(len(cookie)) + cookie)
    sni = b"\x00" + u16(len(SERVER_NAME)) + SERVER_NAME
    exts += ext(0, u16(len(sni)) + sni)
    exts += ext(10, u16(2 * len(groups)) + b"".join(u16(g) for g in groups))
    ks = b"".join(u16(g) + u16(len(k)) + k for g, k in shares)
    exts += ext(51, u16(len(ks)) + ks)
    exts += ext(43, b"\x02\x03\x04")
    exts += ext(13, u16(2 * len(SIG_ALGS)) + b"".join(u16(a) for a in SIG_ALGS))
    body += u16(len(exts)) + exts
    return b"\x01" + u24(len(body)) + body


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def expand_label(secret, label, ctx, n):
    full = b"tls13 " + label
    info = u16(n) + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx
    return hkdf_expand(secret, info, n)


def derive(secret, label, msgs):
    return expand_label(secret, label, hashlib.sha256(msgs).digest(), 32)


class Conn:
    def __init__(self, sock):
        self.sock = sock
        self.rx = b""  # every byte the server sent
        self.tx = b""  # every byte we sent
        self.buf = b""

    def send(self, data):
        self.tx += data
        self.sock.sendall(data)

    def read_n(self, n):
        while len(self.buf) < n:
            d = self.sock.recv(65536)
            if not d:
                raise EOFError("server closed")
            self.rx += d
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def record(self):
        hdr = self.read_n(5)
        n = struct.unpack(">H", hdr[3:5])[0]
        return hdr, self.read_n(n)


class Keys:
    def __init__(self, suite, secret):
        klen = 16 if suite == 0x1301 else 32
        self.key = expand_label(secret, b"key", b"", klen)
        self.iv = expand_label(secret, b"iv", b"", 12)
        self.aead = AESGCM(self.key) if suite == 0x1301 else ChaCha20Poly1305(self.key)
        self.seq = 0

    def nonce(self):
        n = bytearray(self.iv)
        for i, b in enumerate(struct.pack(">Q", self.seq)):
            n[4 + i] ^= b
        self.seq += 1
        return bytes(n)

    def seal(self, inner_type, frag):
        pt = frag + bytes([inner_type])
        hdr = b"\x17\x03\x03" + u16(len(pt) + 16)
        return hdr + self.aead.encrypt(self.nonce(), pt, hdr)

    def open(self, hdr, body):
        pt = self.aead.decrypt(self.nonce(), body, hdr)
        pt = pt.rstrip(b"\x00")
        return pt[-1], pt[:-1]


def parse_sh(body):
    suite = struct.unpack(">H", body[35 + body[34] : 37 + body[34]])[0]
    pos = 34 + 1 + body[34] + 3
    total = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    end = pos + total
    ks = None
    while pos < end:
        t, n = struct.unpack(">HH", body[pos : pos + 4])
        data = body[pos + 4 : pos + 4 + n]
        pos += 4 + n
        if t == 51:
            ks = data
    return suite, ks


def capture(port, scen, outdir):
    groups, share_groups, _ = SCENARIOS[scen]
    sock = socket.create_connection(("127.0.0.1", port))
    c = Conn(sock)
    sh = Shares()
    shares = [(g, sh.make(g)) for g in groups if g in share_groups]
    ch1 = client_hello(groups, shares)
    c.send(b"\x16\x03\x01" + u16(len(ch1)) + ch1)
    transcript = ch1

    hdr, frag = c.record()
    assert hdr[0] == 22 and frag[0] == 2, (hdr, frag[:8])
    body = frag[4:]
    HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
    hrr_group = None
    if body[2:34] == HRR:
        suite, ks = parse_sh(body)
        hrr_group = struct.unpack(">H", ks[:2])[0]
        print("HRR selects group", hex(hrr_group))
        transcript = b"\xfe\x00\x00\x20" + hashlib.sha256(ch1).digest() + frag
        ch2 = client_hello(groups, [(hrr_group, sh.make(hrr_group))])
        c.send(b"\x16\x03\x03" + u16(len(ch2)) + ch2)
        transcript += ch2
        hdr, frag = c.record()
        while hdr[0] == 20:  # change_cipher_spec
            hdr, frag = c.record()
        assert hdr[0] == 22 and frag[0] == 2
        body = frag[4:]
    suite, ks = parse_sh(body)
    group = struct.unpack(">H", ks[:2])[0]
    share = ks[4:]
    if hrr_group is not None:
        assert group == hrr_group
    print("suite", hex(suite), "group", hex(group), "server share", len(share))
    transcript += frag
    ss = sh.shared(group, share)

    early = hkdf_extract(b"\x00" * 32, b"\x00" * 32)
    hs = hkdf_extract(derive(early, b"derived", b""), ss)
    c_hs = derive(hs, b"c hs traffic", transcript)
    s_hs = derive(hs, b"s hs traffic", transcript)
    srv = Keys(suite, s_hs)
    cli = Keys(suite, c_hs)
    pending = b""
    done = False
    while not done:
        hdr, rec = c.record()
        if hdr[0] == 20:
            continue
        assert hdr[0] == 23, hdr
        t, pt = srv.open(hdr, rec)
        assert t == 22
        pending += pt
        while len(pending) >= 4:
            n = int.from_bytes(pending[1:4], "big")
            if len(pending) < 4 + n:
                break
            msg, pending = pending[: 4 + n], pending[4 + n :]
            if msg[0] == 20:
                fk = expand_label(s_hs, b"finished", b"", 32)
                exp = hmac.new(fk, hashlib.sha256(transcript).digest(), hashlib.sha256).digest()
                assert msg[4:] == exp, "server finished"
                transcript += msg
                done = True
            else:
                transcript += msg
    master = hkdf_extract(derive(hs, b"derived", b""), b"\x00" * 32)
    c_ap = derive(master, b"c ap traffic", transcript)
    s_ap = derive(master, b"s ap traffic", transcript)
    fk = expand_label(c_hs, b"finished", b"", 32)
    fin = hmac.new(fk, hashlib.sha256(transcript).digest(), hashlib.sha256).digest()
    c.send(cli.seal(22, b"\x14" + u24(32) + fin))
    srv = Keys(suite, s_ap)
    cli = Keys(suite, c_ap)
    c.send(cli.seal(23, APP_LINE))
    got = b""
    while b"\n" not in got:
        hdr, rec = c.record()
        t, pt = srv.open(hdr, rec)
        if t == 23:
            got += pt
        else:
            print("post-handshake type", t, "len", len(pt))
    print("reply", got)
    sock.close()
    with open(f"{outdir}/pq_{scen}_server.tls", "wb") as f:
        f.write(c.rx)
    with open(f"{outdir}/pq_{scen}_client.tls", "wb") as f:
        f.write(c.tx)
    print(scen, "server bytes", len(c.rx), "client bytes", len(c.tx))


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_certs(d):
    openssl("genpkey", "-algorithm", "ed25519", "-out", "ca.key", cwd=d)
    openssl("req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=NARF Hybrid Test CA",
            "-days", "3650", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.pem", cwd=d)
    openssl("genpkey", "-algorithm", "ed25519", "-out", "leaf.key", cwd=d)
    openssl("req", "-new", "-key", "leaf.key", "-subj", "/CN=narf.test", "-out", "leaf.csr", cwd=d)
    with open(os.path.join(d, "leaf.ext"), "w") as f:
        f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:narf.test\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "3600", "-extfile", "leaf.ext", "-out", "leaf.pem", cwd=d)
    openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "pq_ca_ed25519.der", cwd=d)


def main():
    outdir = os.path.abspath(sys.argv[1])
    os.makedirs(outdir, exist_ok=True)
    make_certs(outdir)
    port = 24480
    for scen, (_, _, server_groups) in SCENARIOS.items():
        port += 1
        server = subprocess.Popen(
            ["openssl", "s_server", "-accept", str(port), "-cert", "leaf.pem",
             "-key", "leaf.key", "-tls1_3", "-groups", server_groups, "-rev",
             "-naccept", "1", "-quiet"],
            cwd=outdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.7)
            capture(port, scen, outdir)
        finally:
            server.kill()
            server.wait()


if __name__ == "__main__":
    main()
