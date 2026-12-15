#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
"""Build `fixture.jffs2`, a 64 KiB JFFS2 image for the narf JFFS2 tests.

mkfs.jffs2 is not available to the build, so this writes the on-flash
format directly from `include/uapi/linux/jffs2.h`, independently of the
Rust code it checks: Python's own zlib, its own CRC and its own rtime
encoder. The image is 16 erase blocks of 4 KiB, each opened by a
cleanmarker, with nodes packed in order and erased (0xff) space after.

Contents (inode numbers in brackets):

  /hello.txt [2]   "Hello, JFFS2!\\n", uncompressed; a newer node that
                   says "WRONG" is on flash but marked obsolete
  /hardlink  [2]   second link to hello.txt (nlink 2)
  /big.bin   [3]   10000 bytes, zlib, one node per 4 KiB page
  /dir [4] /dir/sub [5] /dir/sub/file [6]  "nested\\n"
  /link      [7]   symlink to "hello.txt"
  /null      [8]   char device 1:3, 4-byte (new) dev_t
  /oldchr    [9]   char device 4:64, 2-byte (old) dev_t
  /rtime.txt [10]  rtime-compressed text
  /deleted   [11]  created, then removed by a deletion dirent
  /ver       [12]  "new\\n"; an older dirent of the same name pointed at
                   [13] "old\\n", which is left orphaned
"""

import struct
import sys
import zlib

SECTOR = 4096
NR_BLOCKS = 16

MAGIC = 0x1985
ACCURATE = 0x2000
INCOMPAT = 0xC000
NT_DIRENT = INCOMPAT | ACCURATE | 1
NT_INODE = INCOMPAT | ACCURATE | 2
NT_CLEANMARKER = ACCURATE | 3

COMPR_NONE = 0
COMPR_RTIME = 2
COMPR_ZLIB = 6

S_IFDIR = 0o040000
S_IFREG = 0o100000
S_IFLNK = 0o120000
S_IFCHR = 0o020000
DT_DIR, DT_REG, DT_LNK, DT_CHR = 4, 8, 10, 2

TIME = 1_700_000_000


def crc(data):
    """Linux `crc32(0, ...)`: the CRC-32 update with no pre/post inversion."""
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


assert crc(b"123456789") == 0x2DFD2D88


def header(nodetype, totlen):
    h = struct.pack("<HHI", MAGIC, nodetype, totlen)
    return h + struct.pack("<I", crc(h))


def pad4(n):
    return (n + 3) & ~3


def rtime(data):
    """`jffs2_rtime_compress` over the whole buffer."""
    positions = [0] * 256
    out = bytearray()
    pos = 0
    while pos < len(data):
        value = data[pos]
        out.append(value)
        pos += 1
        back = positions[value]
        positions[value] = pos
        run = 0
        while back < pos and pos < len(data) and data[pos] == data[back] and run < 255:
            pos += 1
            back += 1
            run += 1
        out.append(run)
    assert len(out) < len(data)
    return bytes(out)


def inode_node(ino, version, mode, isize, offset, dsize, compr, payload, uid=0, gid=0):
    totlen = 68 + len(payload)
    body = struct.pack(
        "<IIIHHIIIIIIIBBH",
        ino, version, mode, uid, gid, isize, TIME, TIME, TIME,
        offset, len(payload), dsize, compr, 0, 0,
    )
    head = header(NT_INODE, totlen) + body
    assert len(head) == 60
    # node_crc covers sizeof(struct jffs2_raw_inode) - 8: not data_crc.
    node_crc = crc(head)
    head += struct.pack("<I", crc(payload))
    head += struct.pack("<I", node_crc)
    return head + payload


def dirent_node(pino, version, ino, dtype, name):
    name = name.encode()
    totlen = 40 + len(name)
    head = header(NT_DIRENT, totlen) + struct.pack(
        "<IIIIBBxx", pino, version, ino, TIME, len(name), dtype
    )
    assert len(head) == 32
    head += struct.pack("<I", crc(head))
    head += struct.pack("<I", crc(name))
    return head + name


def obsolete(node):
    """Clear JFFS2_NODE_ACCURATE in place, as `jffs2_mark_node_obsolete`."""
    b = bytearray(node)
    nt = struct.unpack_from("<H", b, 2)[0] & ~ACCURATE
    struct.pack_into("<H", b, 2, nt)
    return bytes(b)


class Dirs:
    def __init__(self):
        self.ver = {}

    def next(self, pino):
        self.ver[pino] = self.ver.get(pino, 0) + 1
        return self.ver[pino]


def nodes():
    d = Dirs()
    out = []

    def dent(pino, ino, dtype, name):
        out.append(dirent_node(pino, d.next(pino), ino, dtype, name))

    hello = b"Hello, JFFS2!\n"
    out.append(inode_node(2, 1, S_IFREG | 0o644, len(hello), 0, len(hello), COMPR_NONE, hello, 1000, 1000))
    dent(1, 2, DT_REG, "hello.txt")
    wrong = b"WRONG WRONG!!\n"
    out.append(obsolete(inode_node(2, 2, S_IFREG | 0o644, len(wrong), 0, len(wrong), COMPR_NONE, wrong)))
    dent(1, 2, DT_REG, "hardlink")

    big = bytes((i * 7 + i // 97) & 0xFF for i in range(10000))
    for ofs in range(0, len(big), 4096):
        chunk = big[ofs:ofs + 4096]
        z = zlib.compress(chunk, 9)
        assert len(z) < len(chunk)
        out.append(inode_node(3, ofs // 4096 + 1, S_IFREG | 0o600, ofs + len(chunk), ofs, len(chunk), COMPR_ZLIB, z))
    dent(1, 3, DT_REG, "big.bin")

    out.append(inode_node(4, 1, S_IFDIR | 0o755, 0, 0, 0, COMPR_NONE, b""))
    dent(1, 4, DT_DIR, "dir")
    out.append(inode_node(5, 1, S_IFDIR | 0o750, 0, 0, 0, COMPR_NONE, b""))
    dent(4, 5, DT_DIR, "sub")
    nested = b"nested\n"
    out.append(inode_node(6, 1, S_IFREG | 0o644, len(nested), 0, len(nested), COMPR_NONE, nested))
    dent(5, 6, DT_REG, "file")

    target = b"hello.txt"
    out.append(inode_node(7, 1, S_IFLNK | 0o777, len(target), 0, len(target), COMPR_NONE, target))
    dent(1, 7, DT_LNK, "link")

    new_dev = struct.pack("<I", (3 & 0xFF) | (1 << 8))
    out.append(inode_node(8, 1, S_IFCHR | 0o666, len(new_dev), 0, len(new_dev), COMPR_NONE, new_dev))
    dent(1, 8, DT_CHR, "null")
    old_dev = struct.pack("<H", (4 << 8) | 64)
    out.append(inode_node(9, 1, S_IFCHR | 0o660, len(old_dev), 0, len(old_dev), COMPR_NONE, old_dev))
    dent(1, 9, DT_CHR, "oldchr")

    text = b"aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbabababababababab" * 8
    out.append(inode_node(10, 1, S_IFREG | 0o644, len(text), 0, len(text), COMPR_RTIME, rtime(text)))
    dent(1, 10, DT_REG, "rtime.txt")

    gone = b"gone\n"
    out.append(inode_node(11, 1, S_IFREG | 0o644, len(gone), 0, len(gone), COMPR_NONE, gone))
    dent(1, 11, DT_REG, "deleted")
    dent(1, 0, 0, "deleted")

    old = b"old\n"
    out.append(inode_node(13, 1, S_IFREG | 0o644, len(old), 0, len(old), COMPR_NONE, old))
    dent(1, 13, DT_REG, "ver")
    new = b"new\n"
    out.append(inode_node(12, 1, S_IFREG | 0o644, len(new), 0, len(new), COMPR_NONE, new))
    dent(1, 12, DT_REG, "ver")
    return out


def image():
    img = bytearray(b"\xff" * (SECTOR * NR_BLOCKS))
    for b in range(NR_BLOCKS):
        img[b * SECTOR:b * SECTOR + 12] = header(NT_CLEANMARKER, 12)
    block, ofs = 0, 12
    for n in nodes():
        if ofs + len(n) > SECTOR:
            block, ofs = block + 1, 12
            assert ofs + len(n) <= SECTOR
        at = block * SECTOR + ofs
        img[at:at + len(n)] = n
        ofs += pad4(len(n))
    return bytes(img)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "fixture.jffs2"
    with open(path, "wb") as f:
        f.write(image())
