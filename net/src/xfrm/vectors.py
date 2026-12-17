#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): net/ipv4/esp4.c, net/ipv4/ah4.c
# Linux kernel credits: see LICENSES.md.
#
# Prints the interop vectors of tests.rs (run: python3 -I vectors.py).
# Generates NARF's own ESP / AH interop vectors with the Python
# `cryptography` package and the standard library's hmac, independently
# of the NARF implementation: RFC 4303 ESP framing, RFC 4106 AES-GCM,
# RFC 4302 AH with RFC 2404 HMAC-SHA1-96, RFC 4868 HMAC-SHA-256-128.
import hmac, hashlib, struct
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def csum(b):
    if len(b) % 2: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def ip4(proto, src, dst, payload, ident=0x1234, ttl=64, tos=0):
    h = struct.pack('!BBHHHBBH4s4s', 0x45, tos, 20+len(payload), ident, 0x4000, ttl, proto, 0, bytes(src), bytes(dst))
    c = csum(h)
    return h[:10] + struct.pack('!H', c) + h[12:] + payload

def udp4(src, dst, sport, dport, data):
    l = 8 + len(data)
    u = struct.pack('!HHHH', sport, dport, l, 0) + data
    ph = bytes(src) + bytes(dst) + struct.pack('!BBH', 0, 17, l)
    c = csum(ph + u) or 0xffff
    return u[:6] + struct.pack('!H', c) + u[8:]

def trailer(payload, nh, blk):
    n = len(payload) + 2
    clen = (n + blk - 1) // blk * blk
    pad = clen - n
    return payload + bytes(range(1, pad+1)) + bytes([pad, nh])

A = [192, 0, 2, 1]; B = [192, 0, 2, 2]
inner_udp = udp4(A, B, 1234, 5678, b'narf-ipsec')
inner_pkt = ip4(17, A, B, inner_udp)

def rs(name, b):
    print('const %s: &[u8] = &[%s];' % (name, ', '.join('0x%02x' % x for x in b)))

# 1. ESP rfc4106(gcm(aes)) transport: key 16 + salt 4, ICV 16.
key = bytes(range(0x10, 0x20)); salt = bytes([0xca, 0xfe, 0xba, 0xbe])
spi, seq, iv = 0x1001, 1, bytes([1,2,3,4,5,6,7,8])
plain = trailer(inner_udp, 17, 4)
ct = AESGCM(key).encrypt(salt + iv, plain, struct.pack('!II', spi, seq))
esp = struct.pack('!II', spi, seq) + iv + ct
rs('GCM_KEY', key + salt); rs('GCM_ESP_PKT', ip4(50, A, B, esp)); rs('INNER_PKT', inner_pkt)

# 2. ESP cbc(aes) + hmac(sha256) (128-bit ICV), tunnel mode.
ekey = bytes(range(0x40, 0x50)); akey = bytes(range(0x60, 0x80))
spi2, seq2, iv2 = 0x2002, 7, bytes(range(0xa0, 0xb0))
plain2 = trailer(inner_pkt, 4, 16)
enc = Cipher(algorithms.AES(ekey), modes.CBC(iv2)).encryptor()
ct2 = enc.update(plain2) + enc.finalize()
hdr2 = struct.pack('!II', spi2, seq2)
icv2 = hmac.new(akey, hdr2 + iv2 + ct2, hashlib.sha256).digest()[:16]
O1 = [198, 51, 100, 1]; O2 = [198, 51, 100, 2]
rs('CBC_EKEY', ekey); rs('CBC_AKEY', akey)
rs('CBC_ESP_PKT', ip4(50, O1, O2, hdr2 + iv2 + ct2 + icv2, ident=0x4242))

# 3. AH hmac(sha1)-96 transport.
akey3 = bytes(range(0x01, 0x15)); spi3, seq3 = 0x3003, 5
ahlen = 24
ah0 = struct.pack('!BBHII', 17, ahlen//4 - 2, 0, spi3, seq3) + bytes(12)
pkt3 = bytearray(ip4(51, A, B, ah0 + inner_udp, ident=0x5151, tos=0x10))
z = bytearray(pkt3); z[1] = 0; z[6] = 0; z[7] = 0; z[8] = 0; z[10] = 0; z[11] = 0
icv3 = hmac.new(akey3, bytes(z), hashlib.sha1).digest()[:12]
pkt3[32:44] = icv3
rs('AH_KEY', akey3); rs('AH_PKT', bytes(pkt3))

# 4. ESP rfc4309(ccm(aes)) transport: key 16 + salt 3, ICV 16; the CCM
# nonce is salt || IV (RFC 4309 section 4), the AAD SPI || seq.
key4 = bytes(range(0x30, 0x40)); salt4 = bytes([0x5a, 0x5b, 0x5c])
spi4, seq4, iv4 = 0x4004, 3, bytes([9, 8, 7, 6, 5, 4, 3, 2])
ct4 = AESCCM(key4, tag_length=16).encrypt(salt4 + iv4, trailer(inner_udp, 17, 4), struct.pack('!II', spi4, seq4))
rs('CCM_KEY', key4 + salt4)
rs('CCM_ESP_PKT', ip4(50, A, B, struct.pack('!II', spi4, seq4) + iv4 + ct4))
