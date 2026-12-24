#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): net/ipv6/ah6.c, net/ipv6/output_core.c
# Linux kernel credits: see LICENSES.md.
#
# Prints the AH-over-IPv6 vectors of ah6_tests.rs (run: python3 -I
# vectors_ah6.py). NARF's own vectors, computed with the standard
# library's hmac from the public rules, independently of the NARF code:
# RFC 4302 section 3.3.3.1.2 (IPv6 ICV input: traffic class, flow label
# and hop limit zeroed, options with the "may change" bit zeroed,
# routing header and destination address as the final destination sees
# them), RFC 2404 HMAC-SHA1-96, RFC 8200 section 4.4 routing headers,
# RFC 6275 sections 6.3 / 6.4 (Home Address option, type 2 routing
# header) and RFC 8754 section 2 (segment routing header). RFC 8754
# section 7.5 leaves AH over a segment routing header undefined; for one
# sent with Segments Left above zero the vectors apply the type 0
# rotation, which is what Linux's ipv6_rearrange_rthdr does for every
# routing type.
import hmac, hashlib, struct

KEY = bytes(range(0x21, 0x35))          # 20-byte HMAC-SHA1 key
A6 = bytes.fromhex('20010db8000000000000000000000001')   # source
B6 = bytes.fromhex('20010db8000000000000000000000002')   # final destination
R1 = bytes.fromhex('20010db8000100000000000000000001')   # first hop
R2 = bytes.fromhex('20010db8000200000000000000000001')   # second hop
C6 = bytes.fromhex('20010db8000300000000000000000002')   # care-of address

def rs(name, b):
    print('const %s: &[u8] = &[%s];' % (name, ', '.join('0x%02x' % x for x in b)))

def ip6(nh, src, dst, rest, tc=0x2e, flow=0x12345, hlim=64):
    w = (6 << 28) | (tc << 20) | flow
    return struct.pack('!IHBB', w, len(rest), nh, hlim) + src + dst + rest

def udp(sport, dport, data):
    # The checksum is not covered by anything here; leave a fixed value.
    return struct.pack('!HHHH', sport, dport, 8 + len(data), 0x1234) + data

UDP = udp(1000, 2000, b'narf-ah6-rthdr')

def rh(nh, rtype, left, addrs, extra=b'\0\0\0\0'):
    body = extra + b''.join(addrs)
    hdrlen = (4 + len(body)) // 8 - 1
    return struct.pack('!BBBB', nh, hdrlen, rtype, left) + body

def hbh(nh):
    # One mutable option (type 0x3e has the 0x20 bit), four data bytes.
    return bytes([nh, 0, 0x3e, 4, 0xaa, 0xbb, 0xcc, 0xdd])

def dst_hao(nh, home):
    # PadN (2 data bytes), then the Home Address option (type 0xc9, 16).
    return bytes([nh, 2, 1, 2, 0, 0, 0xc9, 16]) + home

def ah_hdr(nh, spi, seq, icv=bytes(12)):
    return struct.pack('!BBHII', nh, (12 + 12) // 4 - 2, 0, spi, seq) + icv

def icv_of(view):
    return hmac.new(KEY, view, hashlib.sha1).digest()[:12]

def zero_fixed(v):
    v = bytearray(v)
    v[0] &= 0xf0; v[1] = 0; v[2] = 0; v[3] = 0; v[7] = 0
    return v

def rotate(v, off):
    """ipv6_rearrange_rthdr on v (bytearray) for the header at off."""
    left = v[off + 3]
    if left == 0:
        return
    seg = v[off + 1] >> 1
    assert left <= seg
    v[off + 3] = 0
    a = lambda i: off + 8 + 16 * i
    last = bytes(v[a(seg - 1):a(seg)])
    first = seg - left
    moved = bytes(v[a(first):a(seg - 1)])
    v[a(first + 1):a(first + 1) + len(moved)] = moved
    v[a(first):a(first) + 16] = v[24:40]
    v[24:40] = last

# 5. Type 0 routing header, Segments Left 2, behind a hop-by-hop header
# with a mutable option. Sent to R1 via R2 to B6.
spi5 = 0x6006
hop = hbh(43)
r0 = rh(51, 0, 2, [R2, B6])
exts5 = hop + r0
out5 = bytearray(ip6(0, A6, R1, exts5 + ah_hdr(17, spi5, 1) + UDP))
plain5 = bytearray(ip6(0, A6, R1, hop + rh(17, 0, 2, [R2, B6]) + UDP))
ah5 = 40 + len(exts5)
v = zero_fixed(out5)
v[44:48] = b'\0\0\0\0'           # the mutable option's data
rotate(v, 48)
out5[ah5 + 12:ah5 + 24] = icv_of(bytes(v))
# At B6, after the two hops: destination B6, addresses R1 R2, left 0.
rcv5 = bytearray(out5)
rcv5[24:40] = B6
rcv5[48 + 3] = 0
rcv5[56:72] = R1
rcv5[72:88] = R2
rcv5[7] = 62
rs('RH0_KEY', KEY)
rs('RH0_PLAIN', bytes(plain5)); rs('RH0_OUT', bytes(out5)); rs('RH0_RCV', bytes(rcv5))

# 6. Type 2 routing header (RFC 6275 section 6.4): to the care-of
# address C6, home address B6 in the header.
spi6 = 0x7007
out6 = bytearray(ip6(43, A6, C6, rh(51, 2, 1, [B6]) + ah_hdr(17, spi6, 1) + UDP))
plain6 = bytearray(ip6(43, A6, C6, rh(17, 2, 1, [B6]) + UDP))
v = zero_fixed(out6)
rotate(v, 40)
out6[64 + 12:64 + 24] = icv_of(bytes(v))
rcv6 = bytearray(out6)       # after the mobile node's type 2 processing
rcv6[24:40] = B6; rcv6[43] = 0; rcv6[48:64] = C6
rs('RH2_PLAIN', bytes(plain6)); rs('RH2_OUT', bytes(out6)); rs('RH2_RCV', bytes(rcv6))

# 7. Segment routing header (RFC 8754) with Segments Left 0: covered as
# it is. Segment List [B6], Last Entry 0, flags 0, tag 0x0102.
spi7 = 0x8008
srh0 = rh(51, 4, 0, [B6], extra=bytes([0, 0, 0x01, 0x02]))
out7 = bytearray(ip6(43, A6, B6, srh0 + ah_hdr(17, spi7, 1) + UDP))
plain7 = bytearray(ip6(43, A6, B6, rh(17, 4, 0, [B6], extra=bytes([0, 0, 1, 2])) + UDP))
v = zero_fixed(out7)
out7[64 + 12:64 + 24] = icv_of(bytes(v))
rs('SRH0_PLAIN', bytes(plain7)); rs('SRH0_OUT', bytes(out7))

# 8. Segment routing header with Segments Left 1: Segment List [B6, R1]
# (R1 first), Last Entry 1, sent to R1. Linux's rotation: segments 2,
# left 1: the last listed address (R1) becomes the destination, the
# destination (R1) takes slot 1.
spi8 = 0x9009
srh1 = rh(51, 4, 1, [B6, R1], extra=bytes([1, 0, 0, 0]))
out8 = bytearray(ip6(43, A6, R1, srh1 + ah_hdr(17, spi8, 1) + UDP))
plain8 = bytearray(ip6(43, A6, R1, rh(17, 4, 1, [B6, R1], extra=bytes([1, 0, 0, 0])) + UDP))
v = zero_fixed(out8)
rotate(v, 40)
ah8 = 40 + len(srh1)
out8[ah8 + 12:ah8 + 24] = icv_of(bytes(v))
rs('SRH1_PLAIN', bytes(plain8)); rs('SRH1_OUT', bytes(out8))

# 9. Home Address option (RFC 6275 section 6.3): the mobile node B6 at
# care-of address C6 sends to A6. On output the option and the source
# address trade places for the ICV.
spi9 = 0xa00a
out9 = bytearray(ip6(60, C6, A6, dst_hao(51, B6) + ah_hdr(17, spi9, 1) + UDP))
plain9 = bytearray(ip6(60, C6, A6, dst_hao(17, B6) + UDP))
v = zero_fixed(out9)
v[8:24], v[48:64] = bytes(v[48:64]), bytes(v[8:24])
out9[64 + 12:64 + 24] = icv_of(bytes(v))
rcv9 = bytearray(out9)       # after the correspondent's HAO processing
rcv9[8:24] = B6; rcv9[48:64] = C6
rs('HAO_PLAIN', bytes(plain9)); rs('HAO_OUT', bytes(out9)); rs('HAO_RCV', bytes(rcv9))
