#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
"""Build `fixture.lebs`, a UBIFS image for the narf UBIFS tests.

mkfs.ubifs is not available to the build, so this writes the on-flash
format directly from `fs/ubifs/ubifs-media.h`, independently of the Rust
code it checks: Python's own CRC, zlib (raw deflate), and hand-made LZO
and zstd streams. The image is for a UBI volume of 24 LEBs of 16256 bytes
(mtdram with 16 KiB erase blocks) and a min. I/O unit of 8 bytes.

`fixture.lebs` lists the LEBs that hold data: for each, its number and
length (u32 LE each), then its bytes up to the last one that is not 0xff.
Every other LEB is erased.

Layout: LEB 0 superblock, 1-2 master, 3-4 log, 5-6 LPT (left erased:
the read-only port does not read it), 7 orphans, 8-23 main area. LEB 8
holds the committed leaves, 9 the index, 10 is the GC LEB, 11 and 12 are
the base and data journal heads' buds.

Committed (inode numbers in brackets):

  /hello.txt [64]   "Hello, UBIFS!\\n", uncompressed, uid 1000 gid 100;
                    xattrs user.color=blue [76], user.empty="" [77]
  /lzo.txt   [65]   4596 bytes in two LZO blocks (a literal run and a match)
  /zlib.bin  [66]   10000 bytes in three raw-deflate blocks
  /zstd.bin  [67]   4096 bytes: one zstd frame, a raw then an RLE block
  /sparse.bin[68]   8197 bytes; only block 2 ("tail!") is on flash
  /link      [69]   symlink to "hello.txt"
  /null      [70]   char device 1:3 (4-byte dev)
  /sda1      [71]   block device 8:1 (8-byte dev)
  /fifo      [72]   FIFO
  /sub       [73]   directory with inner.txt [74] "inner\\n"
  /cal [78], /cba [79]  names whose R5 hashes collide; "A\\n", "B\\n"
  [80]              an unlinked inode (nlink 0) listed in the orphan area
  /grow.bin  [81]   "0123456789"
  /old.txt   [82]   "old file\\n"
  /trunc.bin [83]   10000 bytes of "t"

Journal, replayed at mount:

  base head (LEB 11): create /new.txt [84]; unlink /old.txt; truncate
  trunc.bin to 5000; create /late.txt [85] (the last node group)
  data head (LEB 12): new.txt's data "fresh\\n"; grow.bin block 1 (100
  bytes) with no inode update, as a power cut would leave it

The expected `statfs` numbers, from the master node's totals, are printed.
"""

import struct
import sys
import zlib

LEB = 16256
LEB_CNT = 24
MAX_LEB_CNT = 32
MIN_IO = 8
LOG_LEBS = 2
LPT_LEBS = 2
ORPH_LEBS = 1
FANOUT = 8
JHEAD_CNT = 1
MAIN_FIRST = 1 + 2 + LOG_LEBS + LPT_LEBS + ORPH_LEBS
MAIN_LEBS = LEB_CNT - MAIN_FIRST
LOG_LNUM = 3
ORPH_LNUM = 3 + LOG_LEBS + LPT_LEBS
LEAF_LNUM, IDX_LNUM, GC_LNUM, BASE_LNUM, DATA_LNUM = 8, 9, 10, 11, 12

MAGIC = 0x06101831
INO, DATA, DENT, XENT, TRUN, PAD, SB, MST, REF, IDX, CS, ORPH = range(12)
NO_GRP, IN_GRP, LAST_GRP = 0, 1, 2
KEY_INO, KEY_DATA, KEY_DENT, KEY_XENT = 0, 1, 2, 3
COMPR_NONE, COMPR_LZO, COMPR_ZLIB, COMPR_ZSTD = 0, 1, 2, 3
IT_REG, IT_DIR, IT_LNK, IT_BLK, IT_CHR, IT_FIFO = 0, 1, 2, 3, 4, 5
COMPR_FL, XATTR_FL = 0x01, 0x20
FLG_DOUBLE_HASH = 0x08
BASEHD, DATAHD = 1, 2

S_IFDIR, S_IFREG, S_IFLNK = 0o040000, 0o100000, 0o120000
S_IFCHR, S_IFBLK, S_IFIFO = 0o020000, 0o060000, 0o010000

TIME = 1_700_000_000
NSEC = 123_456_789
BLOCK = 4096


def crc(data):
    """Linux `crc32(0xFFFFFFFF, ...)`: CRC-32 with no final inversion."""
    return zlib.crc32(data) ^ 0xFFFFFFFF


def r5(name):
    """`key_r5_hash` over signed chars, then `key_mask_hash`."""
    a = 0
    for b in name:
        c = b - 256 if b >= 128 else b
        a = (a + ((c << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
        a = (a + ((c >> 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
        a = (a * 11) & 0xFFFFFFFF
    a &= 0x1FFFFFFF
    return a + 3 if a <= 2 else a


def key(inum, ktype, low=0):
    return (inum, (ktype << 29) | low)


def key_bytes(k):
    return struct.pack("<II", k[0], k[1]).ljust(16, b"\0")


class Seq:
    n = 10

    @classmethod
    def next(cls):
        cls.n += 1
        return cls.n


def node(ntype, body, sqnum=None, grp=NO_GRP):
    """A node: the common header (`struct ubifs_ch`) and `body`."""
    if sqnum is None:
        sqnum = Seq.next()
    n = len(body) + 24
    tail = struct.pack("<QIBB2x", sqnum, n, ntype, grp) + body
    return struct.pack("<II", MAGIC, crc(tail)) + tail


def ino_node(inum, mode, size=0, nlink=1, data=b"", uid=0, gid=0, flags=0,
             xattr=(0, 0, 0), grp=NO_GRP, sqnum=None):
    xcnt, xsize, xnames = xattr
    body = key_bytes(key(inum, KEY_INO))
    body += struct.pack("<QQ", 1, size)
    body += struct.pack("<QQQ", TIME, TIME, TIME)
    body += struct.pack("<III", NSEC, NSEC, NSEC)
    body += struct.pack("<IIIIII", nlink, uid, gid, mode, flags, len(data))
    body += struct.pack("<II", xcnt, xsize) + b"\0" * 4
    body += struct.pack("<IH", xnames, 0) + b"\0" * 26
    assert len(body) == 160 - 24
    return node(INO, body + data, sqnum, grp)


def dent_node(parent, name, inum, itype, xent=False, grp=NO_GRP):
    k = key(parent, KEY_XENT if xent else KEY_DENT, r5(name))
    body = key_bytes(k) + struct.pack("<QBBHI", inum, 0, itype, len(name), 0)
    return node(XENT if xent else DENT, body + name + b"\0", None, grp), k


def data_node(inum, block, plain, compr, grp=NO_GRP):
    stored = compress(plain, compr)
    body = key_bytes(key(inum, KEY_DATA, block))
    body += struct.pack("<IHH", len(plain), compr, 0)
    return node(DATA, body + stored, None, grp)


LZO_LINE = b"UBIFS stores this file as LZO-compressed 4 KiB blocks.\n"


def lzo_repeat(data, period):
    """An LZO1X stream for `data` that repeats every `period` bytes: one
    literal run of the first period, one M3 match at that distance for
    the rest, and the end marker."""
    assert all(data[i] == data[i - period] for i in range(period, len(data)))
    assert 4 <= period <= 238 and len(data) - period >= 34
    out = bytes([period + 17]) + data[:period]
    rem = len(data) - period - 33
    zeros = 0
    while rem > 255:
        rem -= 255
        zeros += 1
    assert rem >= 1
    out += b"\x20" + b"\0" * zeros + bytes([rem])
    out += struct.pack("<H", (period - 1) << 2)
    return out + b"\x11\x00\x00"


def zstd_frame(blocks, size):
    """A zstd frame of raw (`("raw", bytes)`) and RLE (`("rle", byte, n)`)
    blocks, single segment, with a two-byte content size."""
    out = struct.pack("<IB", 0xFD2FB528, 0x60) + struct.pack("<H", size - 256)
    for i, b in enumerate(blocks):
        last = 1 if i == len(blocks) - 1 else 0
        if b[0] == "raw":
            hdr = last | (0 << 1) | (len(b[1]) << 3)
            out += struct.pack("<I", hdr)[:3] + b[1]
        else:
            hdr = last | (1 << 1) | (b[2] << 3)
            out += struct.pack("<I", hdr)[:3] + bytes([b[1]])
    return out


ZSTD_PLAIN = (b"zstd raw block. " * 63)[:1000] + b"Z" * 3096


def compress(plain, compr):
    if compr == COMPR_NONE:
        return plain
    if compr == COMPR_LZO:
        return lzo_repeat(plain, len(LZO_LINE))
    if compr == COMPR_ZLIB:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        return c.compress(plain) + c.flush()
    assert plain == ZSTD_PLAIN
    return zstd_frame([("raw", plain[:1000]), ("rle", ord("Z"), 3096)], 4096)


class Leb:
    """A LEB being filled: nodes at 8-byte boundaries, padding between."""

    def __init__(self, lnum):
        self.lnum = lnum
        self.buf = bytearray()

    def add(self, n):
        offs = len(self.buf)
        self.buf += n
        self.buf += b"\xce" * (-len(self.buf) % 8)
        return (self.lnum, offs, len(n))

    def end(self):
        return len(self.buf)


def lzo_text():
    return (LZO_LINE * 90)[:4596]


ZLIB_PLAIN = b"".join(b"zlib line %05d of the deflate test file\n" % i
                   for i in range(250))[:10000]
TRUNC_PLAIN = b"t" * 10000


def build():
    leaves = {}  # key -> list of (lnum, offs, len)
    main = Leb(LEAF_LNUM)

    def put(k, n):
        leaves.setdefault(k, []).append(main.add(n))

    def put_ino(inum, *a, **kw):
        put(key(inum, KEY_INO), ino_node(inum, *a, **kw))

    def put_dent(parent, name, inum, itype, xent=False):
        n, k = dent_node(parent, name, inum, itype, xent)
        put(k, n)

    def put_file(inum, plain, compr, skip=()):
        for b in range(0, (len(plain) + BLOCK - 1) // BLOCK):
            if b in skip:
                continue
            chunk = plain[b * BLOCK:(b + 1) * BLOCK]
            put(key(inum, KEY_DATA, b), data_node(inum, b, chunk, compr))

    reg = S_IFREG | 0o644
    root_entries = [
        (b"hello.txt", 64, IT_REG), (b"lzo.txt", 65, IT_REG),
        (b"zlib.bin", 66, IT_REG), (b"zstd.bin", 67, IT_REG),
        (b"sparse.bin", 68, IT_REG), (b"link", 69, IT_LNK),
        (b"null", 70, IT_CHR), (b"sda1", 71, IT_BLK), (b"fifo", 72, IT_FIFO),
        (b"sub", 73, IT_DIR), (b"cal", 78, IT_REG), (b"cba", 79, IT_REG),
        (b"grow.bin", 81, IT_REG), (b"old.txt", 82, IT_REG),
        (b"trunc.bin", 83, IT_REG),
    ]
    assert r5(b"cal") == r5(b"cba")
    put_ino(1, S_IFDIR | 0o755, size=len(root_entries) * 64, nlink=3)
    for name, inum, it in root_entries:
        put_dent(1, name, inum, it)

    hello = b"Hello, UBIFS!\n"
    put_ino(64, reg, len(hello), uid=1000, gid=100, flags=COMPR_FL,
            xattr=(2, 2 * 200, len(b"user.color") + len(b"user.empty")))
    put_file(64, hello, COMPR_NONE)
    put_dent(64, b"user.color", 76, IT_REG, xent=True)
    put_dent(64, b"user.empty", 77, IT_REG, xent=True)
    put_ino(76, S_IFREG | 0o777, 4, flags=XATTR_FL, data=b"blue")
    put_ino(77, S_IFREG | 0o777, 0, flags=XATTR_FL)

    lzo = lzo_text()
    put_ino(65, reg, len(lzo), flags=COMPR_FL)
    put_file(65, lzo, COMPR_LZO)
    put_ino(66, reg, len(ZLIB_PLAIN), flags=COMPR_FL)
    put_file(66, ZLIB_PLAIN, COMPR_ZLIB)
    put_ino(67, reg, len(ZSTD_PLAIN), flags=COMPR_FL)
    put_file(67, ZSTD_PLAIN, COMPR_ZSTD)
    sparse = b"\0" * 8192 + b"tail!"
    put_ino(68, reg, len(sparse))
    put_file(68, sparse, COMPR_NONE, skip=(0, 1))
    put_ino(69, S_IFLNK | 0o777, 9, data=b"hello.txt")
    put_ino(70, S_IFCHR | 0o666, data=struct.pack("<I", (1 << 8) | 3))
    put_ino(71, S_IFBLK | 0o660, data=struct.pack("<Q", (8 << 8) | 1))
    put_ino(72, S_IFIFO | 0o644)
    put_ino(73, S_IFDIR | 0o755, size=64, nlink=2)
    put_dent(73, b"inner.txt", 74, IT_REG)
    put_ino(74, reg, 6)
    put_file(74, b"inner\n", COMPR_NONE)
    put_ino(78, reg, 2)
    put_file(78, b"A\n", COMPR_NONE)
    put_ino(79, reg, 2)
    put_file(79, b"B\n", COMPR_NONE)
    put_ino(80, reg, 0, nlink=0)
    put_ino(81, reg, 10)
    put_file(81, b"0123456789", COMPR_NONE)
    put_ino(82, reg, 9)
    put_file(82, b"old file\n", COMPR_NONE)
    put_ino(83, reg, len(TRUNC_PLAIN))
    put_file(83, TRUNC_PLAIN, COMPR_ZLIB)
    used_leaf = main.end()

    # The orphan area: inode 80, the last orphan node of commit 1.
    cmt_no = 1
    orph = Leb(ORPH_LNUM)
    orph.add(node(ORPH, struct.pack("<QQ", cmt_no | (1 << 63), 80), 1050))

    # The index, bottom up (`struct ubifs_idx_node`).
    Seq.n = 1000
    cs = Leb(LOG_LNUM)
    cs.add(node(CS, struct.pack("<Q", cmt_no)))
    idx = Leb(IDX_LNUM)
    level = []
    for k in sorted(leaves):
        for where in leaves[k]:
            level.append((k, where))
    lvl = 0
    idx_size = 0
    while True:
        nxt = []
        for i in range(0, len(level), FANOUT):
            chunk = level[i:i + FANOUT]
            body = struct.pack("<HH", len(chunk), lvl)
            for k, (lnum, offs, ln) in chunk:
                body += struct.pack("<III", lnum, offs, ln)
                body += struct.pack("<II", k[0], k[1])
            where = idx.add(node(IDX, body))
            idx_size += (where[2] + 7) & ~7
            nxt.append((chunk[0][0], where))
        level = nxt
        lvl += 1
        if len(level) == 1:
            break
    root = level[0][1]
    ihead_offs = (idx.end() + MIN_IO - 1) & ~(MIN_IO - 1)
    highest_inum = 83

    # The journal: two buds and their references in the log.
    Seq.n = 1200
    cs.add(node(REF, struct.pack("<III", BASE_LNUM, 0, BASEHD) + b"\0" * 28))
    cs.add(node(REF, struct.pack("<III", DATA_LNUM, 0, DATAHD) + b"\0" * 28))
    Seq.n = 1300
    base = Leb(BASE_LNUM)
    data = Leb(DATA_LNUM)
    root_size = len(root_entries) * 64

    def create(name, inum):
        nonlocal root_size
        root_size += 64
        base.add(dent_node(1, name, inum, IT_REG, grp=IN_GRP)[0])
        base.add(ino_node(inum, reg, 0, grp=IN_GRP))
        base.add(ino_node(1, S_IFDIR | 0o755, root_size, nlink=3, grp=LAST_GRP))

    create(b"new.txt", 84)
    # The data comes after its inode: an inode of size 6 replaces it.
    data.add(data_node(84, 0, b"fresh\n", COMPR_NONE))
    base.add(ino_node(84, reg, 6))
    # unlink old.txt
    root_size -= 64
    base.add(dent_node(1, b"old.txt", 0, IT_REG, grp=IN_GRP)[0])
    base.add(ino_node(82, reg, 9, nlink=0, grp=IN_GRP))
    base.add(ino_node(1, S_IFDIR | 0o755, root_size, nlink=3, grp=LAST_GRP))
    # truncate trunc.bin 10000 -> 5000
    base.add(ino_node(83, reg, 5000, grp=IN_GRP))
    trun = struct.pack("<I", 83) + b"\0" * 12 + struct.pack("<QQ", 10000, 5000)
    base.add(node(TRUN, trun, None, IN_GRP))
    base.add(data_node(83, 1, TRUNC_PLAIN[4096:5000], COMPR_ZLIB, grp=LAST_GRP))
    # grow.bin's second block, written before a power cut
    data.add(data_node(81, 1, b"g" * 100, COMPR_NONE))
    create(b"late.txt", 85)
    max_sqnum_journal = Seq.n

    # The master node, twice.
    dark_wm = (160 + 4096 + MIN_IO - 1) & ~(MIN_IO - 1)
    # At the commit the GC LEB and the two bud LEBs were empty too, but
    # taken; every LEB but the index one counts its dark space.
    empty_lebs = MAIN_LEBS - 5
    total_free = (empty_lebs + 3) * LEB + (LEB - used_leaf) + (LEB - ihead_offs)
    total_used = used_leaf + ihead_offs
    assert LEB - used_leaf >= dark_wm + 8
    total_dark = (empty_lebs + 4) * dark_wm
    mst = struct.pack("<QQIIIIIIII", highest_inum, cmt_no, 0, LOG_LNUM,
                      root[0], root[1], root[2], GC_LNUM, IDX_LNUM, ihead_offs)
    mst += struct.pack("<QQQQQQ", idx_size, total_free, 0, total_used, 0,
                       total_dark)
    lpt_first = 3 + LOG_LEBS
    mst += struct.pack("<IIIIIIIIIIII", lpt_first, 0, lpt_first, 64,
                       lpt_first, 128, 0, 0, MAIN_FIRST, empty_lebs, 1,
                       LEB_CNT)
    mst = mst.ljust(512 - 24, b"\0")
    master = node(MST, mst, 1100)

    uuid = bytes(range(0x10, 0x20))
    sb = struct.pack("<2xBBIIIIIQIIIIIIIHH", 0, 0, FLG_DOUBLE_HASH, MIN_IO,
                     LEB, LEB_CNT, MAX_LEB_CNT, 4 * LEB, LOG_LEBS, LPT_LEBS,
                     ORPH_LEBS, JHEAD_CNT, FANOUT, 256, 5, COMPR_LZO, 0)
    sb += struct.pack("<IIQI", 0, 0, 0, 1_000_000_000) + uuid
    sb += struct.pack("<I", 0)
    sb = sb.ljust(4096 - 24, b"\0")
    super_node = node(SB, sb, 1)

    lebs = {
        0: super_node, 1: master, 2: master, LOG_LNUM: bytes(cs.buf),
        ORPH_LNUM: bytes(orph.buf), LEAF_LNUM: bytes(main.buf),
        IDX_LNUM: bytes(idx.buf), BASE_LNUM: bytes(base.buf),
        DATA_LNUM: bytes(data.buf),
    }
    for b in lebs.values():
        assert len(b) <= LEB
    stats = statfs(idx_size, empty_lebs, total_used, total_dark, 1)
    return lebs, stats, max_sqnum_journal


def statfs(old_idx_sz, empty_lebs, total_used, total_dark, idx_lebs):
    """`ubifs_statfs` on a clean read-only mount, from the master node's
    totals alone (no journal or LPT accounting)."""
    max_idx = (28 + 20 * FANOUT + 7) & ~7
    dark_wm = (160 + 4096 + MIN_IO - 1) & ~(MIN_IO - 1)
    overhead = LEB % (48 + 4096)
    jheads = JHEAD_CNT + 2
    f = FANOUT >> 1 if FANOUT > 3 else 2
    divisor = 48 + 4096 + (max_idx * 3) // (f - 1)

    def reported(free):
        return free * 4096 // divisor

    idx_leb = LEB - max_idx
    min_idx = max((old_idx_sz * 3 + idx_leb - 1) // idx_leb + 1, 2)
    avail = MAIN_LEBS * LEB - total_used
    avail -= (min_idx + 1 + jheads + 1) * LEB
    avail -= total_dark
    if idx_lebs > min_idx:
        avail -= (idx_lebs - min_idx) * dark_wm
    avail = max(avail, 0)
    rsvd = max(min_idx - idx_lebs, 0)
    avail += (empty_lebs - 1 - rsvd) * (dark_wm - overhead)
    free = reported(avail) if avail > 0 else 0
    blocks = reported((MAIN_LEBS - 2 - 2 - jheads) * (LEB - overhead)) >> 12
    return blocks, free >> 12, free >> 12


def main():
    lebs, stats, _ = build()
    out = bytearray()
    for lnum in sorted(lebs):
        b = lebs[lnum].rstrip(b"\xff")
        out += struct.pack("<II", lnum, len(b)) + b
    path = sys.argv[1] if len(sys.argv) > 1 else "fixture.lebs"
    with open(path, "wb") as f:
        f.write(out)
    print("statfs blocks=%d free=%d avail=%d" % stats)


if __name__ == "__main__":
    main()
