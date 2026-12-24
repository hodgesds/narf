#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): net/xfrm/xfrm_ipcomp.c, net/ipv4/ipcomp.c, crypto/deflate.c
# Linux kernel credits: see LICENSES.md.
#
# Prints the IPComp interop vector of ipcomp_tests.rs (run: python3 -I
# vectors_ipcomp.py). The payload is compressed with the standard
# library's zlib, independently of NARF's compressor, with the
# parameters Linux's crypto/deflate.c uses: raw deflate (RFC 1951),
# windowBits -11, the default level and memLevel 9. The packet is an
# RFC 3173 IPComp datagram in transport mode (next header UDP, CPI
# 0x1234).
import struct, zlib

def csum(b):
    if len(b) % 2: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def ip4(proto, src, dst, payload, ident=0x1234, ttl=64):
    h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(payload), ident, 0x4000, ttl, proto, 0, bytes(src), bytes(dst))
    c = csum(h)
    return h[:10] + struct.pack('!H', c) + h[12:] + payload

def udp4(src, dst, sport, dport, data):
    l = 8 + len(data)
    u = struct.pack('!HHHH', sport, dport, l, 0) + data
    ph = bytes(src) + bytes(dst) + struct.pack('!BBH', 0, 17, l)
    c = csum(ph + u) or 0xffff
    return u[:6] + struct.pack('!H', c) + u[8:]

def rust(name, b):
    print('const %s: &[u8] = &[' % name)
    for i in range(0, len(b), 16):
        print('    ' + ' '.join('0x%02x,' % x for x in b[i:i+16]))
    print('];')

A = [192, 0, 2, 1]; B = [192, 0, 2, 2]
data = b''.join(b'IPComp interop line %02d: the quick brown fox. ' % i for i in range(8))
udp = udp4(A, B, 1000, 2000, data)
c = zlib.compressobj(6, zlib.DEFLATED, -11, 9)
comp = c.compress(udp) + c.flush()
assert len(comp) + 4 < len(udp)
rust('IPCOMP_INNER', ip4(17, A, B, udp))
rust('IPCOMP_PKT', ip4(108, A, B, bytes([17, 0, 0x12, 0x34]) + comp))
