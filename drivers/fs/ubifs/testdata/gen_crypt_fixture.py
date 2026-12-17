#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): fs/ubifs/crypto.c, fs/ubifs/dir.c,
# fs/ubifs/ubifs-media.h, Documentation/filesystems/fscrypt.rst.
# Linux kernel credits: see LICENSES.md.
"""Build `crypt.lebs`, an fscrypt-encrypted UBIFS image for the narf
UBIFS tests.

mkfs.ubifs, fscryptctl, ubinize and nandsim are not available to the
build, so, like `gen_fixture.py` (whose node writers this reuses), this
writes the on-flash format directly. The encryption comes from the
independent fscrypt reference model in
`filesystem/testdata/fscrypt/fsref.py` (HKDF-SHA512, AES-256-XTS,
AES-256-CBC-CTS, no-key names); it follows fscrypt.rst and UBIFS's use of
it (`fs/ubifs/crypto.c`, `dir.c`):

- the superblock has `UBIFS_FLG_DOUBLE_HASH | UBIFS_FLG_ENCRYPTION`,
  format 5;
- an encrypted inode has `UBIFS_CRYPT_FL` and its fscrypt context in an
  extended attribute named "c";
- names are stored encrypted, their directory-entry key hashing the
  ciphertext (R5), each entry with a cookie;
- a data node holds the compressed block, zero-padded to 16 bytes and
  encrypted as data unit `block` (`ubifs_encrypt`), with `compr_size`
  the compressed length;
- a symlink's inode data is `struct fscrypt_symlink_data`.

Same volume geometry as `fixture.lebs`; no journal (the index holds
everything). All keys, nonces and cookies are fixed, so the image and the
values printed for the Rust tests are reproducible.

Tree (inode numbers in brackets), v2 policy AES-256-XTS / AES-256-CTS,
PAD_16, master key 00 01 .. 3f:

  /plain.txt [75]            unencrypted "plain\\n"
  /enc [64]                  encrypted directory, nonce b0..bf
  /enc/hello.txt [65]        "Hello, encrypted UBIFS!\\n", xattr
                             user.color=blue [87]
  /enc/zlib.bin [66]         10000 bytes in three zlib blocks
  /enc/link [67]             symlink to "hello.txt"
  /enc/<200-byte name> [68]  "long\\n"; its ciphertext needs a long no-key
                             name (hash and cookie)
  /enc/sub [69]              encrypted directory, same policy
  /enc/bad [72]              encrypted directory under another policy
                             (PAD_32): looking it up is EPERM
  /enc/unencrypted.txt [88]  "not encrypted\\n", no CRYPT_FL or context:
                             opening it is EPERM
  /enc/other.txt [89]        "other policy\\n" under PAD_32, nonce 90..9f:
                             opening it is EPERM (ENOKEY without the key)

The last two break fscrypt's rule that an encrypted directory holds only
files of its own policy, as an offline edit could; Linux finds them
(`fscrypt_has_permitted_context`) and refuses to open them.

Context xattr inodes: 80..86 and 90.
"""

import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "filesystem",
                                "testdata", "fscrypt"))

import fsref  # noqa: E402
import gen_fixture as g  # noqa: E402

FLG_ENCRYPTION = 0x10
CRYPT_FL = 0x40
MK = bytes(range(64))
KEY_ID = fsref.hkdf_sha512(MK, 1, b"", 16)


def nonce(base):
    return bytes(base + i for i in range(16))


def context(n, flags=0x02):
    """`struct fscrypt_context_v2`: AES-256-XTS / AES-256-CTS."""
    return bytes([2, 1, 4, flags, 0, 0, 0, 0]) + KEY_ID + n


def name_key(n):
    return fsref.hkdf_sha512(MK, 2, n, 32)


def contents_key(n):
    return fsref.hkdf_sha512(MK, 2, n, 64)


def enc_name(dir_nonce, name):
    return fsref.cts_enc(name_key(dir_nonce), fsref.iv16(0),
                         fsref.pad_name(name, 16))


def dent(parent, name, inum, itype, cookie, xent=False):
    """A directory entry whose key hashes `name` as stored."""
    k = g.key(parent, g.KEY_XENT if xent else g.KEY_DENT, g.r5(name))
    body = g.key_bytes(k) + struct.pack("<QBBHI", inum, 0, itype, len(name),
                                        cookie)
    return g.node(g.XENT if xent else g.DENT, body + name + b"\0"), k


def enc_data_node(inum, block, plain, compr, file_nonce):
    """`ubifs_encrypt`: compress, pad to 16, encrypt as data unit
    `block`."""
    stored = g.compress(plain, compr)
    padded = stored.ljust((len(stored) + 15) // 16 * 16, b"\0")
    ct = fsref.xts_enc(contents_key(file_nonce), fsref.iv16(block), padded)
    body = g.key_bytes(g.key(inum, g.KEY_DATA, block))
    body += struct.pack("<IHH", len(plain), compr, len(stored))
    return g.node(g.DATA, body + ct)


HELLO = b"Hello, encrypted UBIFS!\n"
LONG_NAME = b"long-" + b"n" * 195


def build():
    leaves = {}
    main = g.Leb(g.LEAF_LNUM)
    printed = []

    def put(k, n):
        leaves.setdefault(k, []).append(main.add(n))

    def put_ino(inum, *a, **kw):
        put(g.key(inum, g.KEY_INO), g.ino_node(inum, *a, **kw))

    def put_dent(*a, **kw):
        n, k = dent(*a, **kw)
        put(k, n)

    reg = g.S_IFREG | 0o644
    dnonce = nonce(0xb0)

    # The root, unencrypted.
    put_ino(1, g.S_IFDIR | 0o755, size=2 * 64, nlink=3)
    put_dent(1, b"enc", 64, g.IT_DIR, 0)
    put_dent(1, b"plain.txt", 75, g.IT_REG, 0)
    put_ino(75, reg, 6)
    put(g.key(75, g.KEY_DATA, 0), g.data_node(75, 0, b"plain\n",
                                              g.COMPR_NONE))

    # Encrypted inodes: (inum, nonce, xattr inode, flags).
    def encrypted(inum, n, xinum, mode, size=0, nlink=1, data=b"",
                  policy_flags=0x02, extra_xattrs=()):
        names = [b"c"] + [x for x, _, _ in extra_xattrs]
        put_ino(inum, mode, size, nlink=nlink, data=data, flags=CRYPT_FL,
                xattr=(len(names), 200 * len(names),
                       sum(len(x) for x in names)))
        ctx = context(n, policy_flags)
        put_dent(inum, b"c", xinum, g.IT_REG, 0, xent=True)
        put_ino(xinum, g.S_IFREG | 0o777, len(ctx), flags=g.XATTR_FL,
                data=ctx)
        for xname, xnum, value in extra_xattrs:
            put_dent(inum, xname, xnum, g.IT_REG, 0, xent=True)
            put_ino(xnum, g.S_IFREG | 0o777, len(value), flags=g.XATTR_FL,
                    data=value)

    entries = [
        (b"hello.txt", 65, g.IT_REG, 0x11111111),
        (b"zlib.bin", 66, g.IT_REG, 0x22222222),
        (b"link", 67, g.IT_LNK, 0x33333333),
        (LONG_NAME, 68, g.IT_REG, 0x44444444),
        (b"sub", 69, g.IT_DIR, 0x55555555),
        (b"bad", 72, g.IT_DIR, 0x66666666),
        (b"unencrypted.txt", 88, g.IT_REG, 0x77777777),
        (b"other.txt", 89, g.IT_REG, 0x88888888),
    ]
    encrypted(64, dnonce, 80, g.S_IFDIR | 0o755, size=64 * len(entries),
              nlink=4)
    for name, inum, it, cookie in entries:
        ct = enc_name(dnonce, name)
        put_dent(64, ct, inum, it, cookie)
        printed.append(("nokey %s" % name[:16].decode(),
                        fsref.nokey_name(g.r5(ct), cookie, ct)))

    hnonce = nonce(0xa0)
    encrypted(65, hnonce, 81, reg, len(HELLO),
              extra_xattrs=[(b"user.color", 87, b"blue")])
    put(g.key(65, g.KEY_DATA, 0),
        enc_data_node(65, 0, HELLO, g.COMPR_NONE, hnonce))

    znonce = nonce(0x40)
    encrypted(66, znonce, 82, reg, len(g.ZLIB_PLAIN))
    for b in range(3):
        chunk = g.ZLIB_PLAIN[b * g.BLOCK:(b + 1) * g.BLOCK]
        put(g.key(66, g.KEY_DATA, b),
            enc_data_node(66, b, chunk, g.COMPR_ZLIB, znonce))

    lnonce = nonce(0x50)
    link_ct = fsref.cts_enc(name_key(lnonce), fsref.iv16(0),
                            fsref.pad_name(b"hello.txt", 16))
    link = struct.pack("<H", len(link_ct)) + link_ct
    encrypted(67, lnonce, 83, g.S_IFLNK | 0o777, len(link), data=link)
    printed.append(("nokey link target", fsref.nokey_name(0, 0, link_ct)))

    nnonce = nonce(0x60)
    encrypted(68, nnonce, 84, reg, 5)
    put(g.key(68, g.KEY_DATA, 0),
        enc_data_node(68, 0, b"long\n", g.COMPR_NONE, nnonce))

    encrypted(69, nonce(0x70), 85, g.S_IFDIR | 0o755, nlink=2)
    encrypted(72, nonce(0x80), 86, g.S_IFDIR | 0o755, nlink=2,
              policy_flags=0x03)

    unenc = b"not encrypted\n"
    put_ino(88, reg, len(unenc))
    put(g.key(88, g.KEY_DATA, 0), g.data_node(88, 0, unenc, g.COMPR_NONE))
    onnonce = nonce(0x90)
    other = b"other policy\n"
    encrypted(89, onnonce, 90, reg, len(other), policy_flags=0x03)
    put(g.key(89, g.KEY_DATA, 0),
        enc_data_node(89, 0, other, g.COMPR_NONE, onnonce))
    used_leaf = main.end()
    highest_inum = 90

    # The index, bottom up, as gen_fixture.py builds it.
    cmt_no = 1
    g.Seq.n = 1000
    cs = g.Leb(g.LOG_LNUM)
    cs.add(g.node(g.CS, struct.pack("<Q", cmt_no)))
    idx = g.Leb(g.IDX_LNUM)
    level = []
    for k in sorted(leaves):
        for where in leaves[k]:
            level.append((k, where))
    lvl = 0
    idx_size = 0
    while True:
        nxt = []
        for i in range(0, len(level), g.FANOUT):
            chunk = level[i:i + g.FANOUT]
            body = struct.pack("<HH", len(chunk), lvl)
            for k, (lnum, offs, ln) in chunk:
                body += struct.pack("<III", lnum, offs, ln)
                body += struct.pack("<II", k[0], k[1])
            where = idx.add(g.node(g.IDX, body))
            idx_size += (where[2] + 7) & ~7
            nxt.append((chunk[0][0], where))
        level = nxt
        lvl += 1
        if len(level) == 1:
            break
    root = level[0][1]
    ihead_offs = (idx.end() + g.MIN_IO - 1) & ~(g.MIN_IO - 1)

    # The master node, twice; the GC LEB and every other main LEB empty.
    dark_wm = (160 + 4096 + g.MIN_IO - 1) & ~(g.MIN_IO - 1)
    empty_lebs = g.MAIN_LEBS - 3
    total_free = ((empty_lebs + 1) * g.LEB + (g.LEB - used_leaf)
                  + (g.LEB - ihead_offs))
    total_used = used_leaf + ihead_offs
    total_dark = (empty_lebs + 2) * dark_wm
    mst = struct.pack("<QQIIIIIIII", highest_inum, cmt_no, 0, g.LOG_LNUM,
                      root[0], root[1], root[2], g.GC_LNUM, g.IDX_LNUM,
                      ihead_offs)
    mst += struct.pack("<QQQQQQ", idx_size, total_free, 0, total_used, 0,
                       total_dark)
    lpt_first = 3 + g.LOG_LEBS
    mst += struct.pack("<IIIIIIIIIIII", lpt_first, 0, lpt_first, 64,
                       lpt_first, 128, 0, 0, g.MAIN_FIRST, empty_lebs, 1,
                       g.LEB_CNT)
    mst = mst.ljust(512 - 24, b"\0")
    master = g.node(g.MST, mst, 1100)

    uuid = bytes(range(0x10, 0x20))
    sb = struct.pack("<2xBBIIIIIQIIIIIIIHH", 0, 0,
                     g.FLG_DOUBLE_HASH | FLG_ENCRYPTION, g.MIN_IO, g.LEB,
                     g.LEB_CNT, g.MAX_LEB_CNT, 4 * g.LEB, g.LOG_LEBS,
                     g.LPT_LEBS, g.ORPH_LEBS, g.JHEAD_CNT, g.FANOUT, 256, 5,
                     g.COMPR_LZO, 0)
    sb += struct.pack("<IIQI", 0, 0, 0, 1_000_000_000) + uuid
    sb += struct.pack("<I", 0)
    sb = sb.ljust(4096 - 24, b"\0")
    super_node = g.node(g.SB, sb, 1)

    lebs = {
        0: super_node, 1: master, 2: master, g.LOG_LNUM: bytes(cs.buf),
        g.LEAF_LNUM: bytes(main.buf), g.IDX_LNUM: bytes(idx.buf),
    }
    for b in lebs.values():
        assert len(b) <= g.LEB
    return lebs, printed


def main():
    lebs, printed = build()
    out = bytearray()
    for lnum in sorted(lebs):
        b = lebs[lnum].rstrip(b"\xff")
        out += struct.pack("<II", lnum, len(b)) + b
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE,
                                                              "crypt.lebs")
    with open(path, "wb") as f:
        f.write(out)
    print("key identifier", KEY_ID.hex())
    for label, value in printed:
        print(label, value)


if __name__ == "__main__":
    main()
