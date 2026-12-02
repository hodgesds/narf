#!/usr/bin/env python3
# Regenerates the synthetic zstd fixtures in this directory. The bytes are
# NARF-made test data (no firmware); `fixture::synthetic` in ../fixture.rs is
# the same generator, so the host tests compare against it directly.
#
#   python3 gen.py 160000 1 p1.bin && zstd -19 --check p1.bin -o single.zst
#   python3 gen.py 24000 2 p2.bin && zstd -3 --zstd=wlog=10 --check p2.bin -o windowed.zst
#   python3 gen.py 2000 3 p3.bin && zstd -3 --no-content-size --check p3.bin -o nosize.zst
#
# single.zst:   single-segment, compressed blocks, two of them (160000 > 128 KiB).
# windowed.zst: 1 KiB window, so a Window_Descriptor and ~24 compressed blocks.
# nosize.zst:   no Frame_Content_Size, which the loader must refuse.
# Made with zstd v1.5.7.
import sys

WORDS = [b"narf", b"firmware", b"phoenix", b"psp", b"dmcub", b"gfx", b"0x", b"ring",
         b"\n", b" ", b"toc", b"mes", b"vcn", b"sdma", b"rlc", b"imu"]


def synthetic(n, seed):
    state = seed & 0xFFFFFFFF
    out = bytearray()
    while len(out) < n:
        state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
        r = state >> 16
        if r & 31 == 0:
            out.append(r & 0xFF)
        else:
            out += WORDS[r & 15]
    return bytes(out[:n])


n, seed, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
with open(path, "wb") as f:
    f.write(synthetic(n, seed))
