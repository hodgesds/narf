#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): Documentation/filesystems/fscrypt.rst.
# Linux kernel credits: see LICENSES.md.
#
# Print the known-answer vectors of filesystem/src/fscrypt/tests.rs from
# the reference model in fsref.py. Needs the `cryptography` package:
#   python3 -I filesystem/testdata/fscrypt/gen_vectors.py
import sys, struct, hashlib
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fsref import *

MK = bytes(range(64))
MK1 = bytes(0x80 + i for i in range(64))
NONCE = bytes(0xa0 + i for i in range(16))
UUID = bytes(0x10 + i for i in range(16))
INO = 12
LBLK = 5
PT = bytes((i * 7 + 3) & 0xff for i in range(4096))
def sha(b): return hashlib.sha256(b).hexdigest()

print("key_identifier", hexs(hkdf_sha512(MK, 1, b"", 16)))
print("per_file_xts", hexs(hkdf_sha512(MK, 2, NONCE, 64)))
print("direct_key_adiantum", hexs(hkdf_sha512(MK, 3, bytes([9]), 32)))
print("lblk64_key", hexs(hkdf_sha512(MK, 4, bytes([1]) + UUID, 64)))
print("dirhash_key", hexs(hkdf_sha512(MK, 5, NONCE, 16)))
dk = hkdf_sha512(MK, 5, NONCE, 16)
print("dirhash_hello", hex(siphash24(dk, b"hello")))
print("v1_xts_key", hexs(ecb_enc(NONCE, MK1[:64])))

# contents
k = hkdf_sha512(MK, 2, NONCE, 64)
ct = xts_enc(k, iv16(LBLK), PT)
print("v2_xts_perfile_sha", sha(ct), "head", hexs(ct[:16]))
k = hkdf_sha512(MK, 4, bytes([1]) + UUID, 64)
ct = xts_enc(k, iv16(LBLK | (INO << 32)), PT)
print("v2_xts_lblk64_sha", sha(ct))
k = hkdf_sha512(MK, 6, bytes([1]) + UUID, 64)
hk = hkdf_sha512(MK, 7, b"", 16)
h = siphash24(hk, struct.pack("<Q", INO)) & 0xffffffff
print("hashed_ino", hex(h))
ct = xts_enc(k, iv16((h + LBLK) & 0xffffffff), PT)
print("v2_xts_lblk32_sha", sha(ct))
k = hkdf_sha512(MK, 2, NONCE, 64)
ct = b"".join(xts_enc(k, iv16((LBLK << 3) + i), PT[i*512:(i+1)*512]) for i in range(8))
print("v2_xts_du512_sha", sha(ct))
k = ecb_enc(NONCE, MK1[:64])
ct = xts_enc(k, iv16(LBLK), PT)
print("v1_xts_sha", sha(ct))
k = ecb_enc(NONCE, MK1[:16])
ct = essiv_cbc_enc(k, iv16(LBLK), PT)
print("v1_cbc_essiv_sha", sha(ct))

# filenames
name = b"hello.txt"
k = hkdf_sha512(MK, 2, NONCE, 32)
print("v2_cts_name", hexs(cts_enc(k, iv16(0), pad_name(name, 4))))
long = b"a_longer_file_name_for_cts_test.dat"
print("long len", len(long), len(pad_name(long, 16)))
print("v2_cts_long_pad16", hexs(cts_enc(k, iv16(0), pad_name(long, 16))))
print("v2_hctr2_name", hexs(hctr2_enc(k, iv32(0), pad_name(name, 4))))
print("v2_hctr2_long_pad32", hexs(hctr2_enc(k, iv32(0), pad_name(long, 32))))
k1 = ecb_enc(NONCE, MK1[:16])
print("v1_cts128_name", hexs(cts_enc(k1, iv16(0), pad_name(name, 4))))
k1 = ecb_enc(NONCE, MK1[:32])
print("v1_cts256_name", hexs(cts_enc(k1, iv16(0), pad_name(name, 4))))

# symlink
tgt = b"target/file"
ct = cts_enc(k, iv16(0), pad_name(tgt, 4))
print("symlink_ct", hexs(ct))

# nokey names
ct16 = bytes(range(0x40, 0x50))
print("nokey16", nokey_name(0, 0, ct16))
print("nokey16_hash", nokey_name(0x12345678, 0x9abcdef0, ct16))
ct200 = bytes((i * 13) & 0xff for i in range(200))
n = nokey_name(0, 0, ct200)
print("nokey200", n, len(n))
print("sip_paper", hex(siphash24(bytes(range(16)), bytes(range(15)))))

# ── ext4 volume test (drivers/fs/ext2/src/tests/fscrypt.rs) ─────────────
# v2 policy AES-256-XTS / AES-256-CTS, flags PAD_16, 1 KiB blocks; the
# directory's nonce DNONCE, the file's FNONCE; the file holds one block of
# PT[:1024] at logical block 0.
DNONCE = bytes(0xb0 + i for i in range(16))
FNONCE = NONCE
name_ct = cts_enc(hkdf_sha512(MK, 2, DNONCE, 32), iv16(0), pad_name(b"hello.txt", 16))
print("ext4_name_ct", name_ct.hex())
print("ext4_nokey_name", nokey_name(0, 0, name_ct))
data_ct = xts_enc(hkdf_sha512(MK, 2, FNONCE, 64), iv16(0), PT[:1024])
print("ext4_data_ct_head", data_ct[:32].hex())
print("ext4_data_ct_sha256", sha(data_ct))
