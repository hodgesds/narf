#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

# Regenerate the committed btrfs test fixtures.
#
# The driver's unit tests mount these under a `RamBlockDevice`. They are built
# from a staging directory with `mkfs.btrfs --rootdir` (no loop mount / no root
# required) and pinned options so the on-disk layout is deterministic. Because a
# btrfs image has a hard 16 MiB minimum but only ~90 KiB of it is non-zero, we
# store a compact *sparse* encoding (see the `NARFBTR1` format below) and rebuild
# the full zero-filled image at test time — keeping the committed blob and the
# kernel `.rodata` embed tiny.
#
# The fixtures produced from the staging tree include:
#   fixture.img.sparse       uncompressed (data reads exercise inline/regular)
#   fixture-zlib.img.sparse  --compress zlib (exercises the zlib read path)
#   fixture-zstd.img.sparse  --compress zstd (exercises the zstd read path)
#   fixture-lzo.img.sparse   --compress lzo (exercises the LZO read path)
#   fixture-{xxhash,sha256,blake2}.img.sparse  alternate checksum algorithms
#   fixture-nestedsubvol.img.sparse  normal-dir/subvolume/subvolume path
#   fixture-manyfiles.img.sparse  400 files -> a multi-level FS b-tree
#   fixture-defaultsubvol.img.sparse  default subvolume set to `def`
#   fixture-sector8k.img.sparse  8 KiB sectors/nodes; non-native-sector I/O
#   fixture-quota.img.sparse  quota tree + level-1 parent qgroup
#   fixture-squota.img.sparse Linux simple-quota mode + owned post-enable data
#   fixture-fst.img.sparse   like fixture.img but WITH a free-space tree
#                            (space_cache=v2); exercises the write path's
#                            free-space-tree maintenance
#   fixture-bgt.img.sparse   block-group-tree + CachyOS subvolume layout
#   fixture-tall.img.sparse  4K nodes, @ fs tree three levels deep
#   fixture-raid{0,1,1c3,1c4,10,5,6}-N.img.sparse  genuine multi-device members;
#                            RAID6 uses RAID6 for metadata as well as data so
#                            two-member degraded recovery is testable
#
# Staging tree: hello.txt (tiny -> inline; carries a user.narf xattr),
# big.dat (12000 B -> regular extents), subdir/note.txt, link.txt (a symlink to
# hello.txt), hardlink.txt (a hard link to hello.txt), nulldev/blkdev/fifo
# (device + FIFO special files), and snap/inside.txt where snap is created as a
# nested subvolume (its dir entry resolves to a ROOT_ITEM).
#
# Pinned so a future btrfs-progs can't silently drift the layout:
#   --csum crc32c            writable fixture checksum (alternate read-only
#                            checksum fixtures are generated separately)
#   --sectorsize 4096        page-sized sectors
#   --nodesize 4096          required by mixed mode; keeps the image at 16 MiB
#   -M                       mixed block groups (small-image layout)
#   -O ^free-space-tree,^no-holes   explicit hole extents
#
# btrfs-progs pinned at: v6.17.1 (update this line if you regen with a newer one).
set -euo pipefail
cd "$(dirname "$0")"

stage="$(mktemp -d)"
img="$(mktemp)"
imgz="$(mktemp)"
imgzst="$(mktemp)"
imglzo="$(mktemp)"
imgxx="$(mktemp)"
imgsha="$(mktemp)"
imgblake="$(mktemp)"
imgsector8k="$(mktemp)"
imgquota="$(mktemp)"
quotamnt="$(mktemp -d)"
imgsquota="$(mktemp)"
squotamnt="$(mktemp -d)"
nestedstage="$(mktemp -d)"
imgnested="$(mktemp)"
trap 'umount "$quotamnt" 2>/dev/null || true; umount "$squotamnt" 2>/dev/null || true; rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgxx" "$imgsha" "$imgblake" "$imgsector8k" "$imgquota" "$quotamnt" "$imgsquota" "$squotamnt" "$nestedstage" "$imgnested"' EXIT

sparse_encode() { # <image> <dst.sparse>
    python3 - "$1" "$2" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
data = open(src, 'rb').read()
bs = 4096
runs = []
i = 0
while i < len(data):
    if any(data[i:i+bs]):
        j = i
        while j < len(data) and any(data[j:j+bs]):
            j += bs
        runs.append((i, data[i:j]))
        i = j
    else:
        i += bs
with open(dst, 'wb') as f:
    f.write(b'NARFBTR1')
    f.write(len(data).to_bytes(8, 'little'))
    f.write(len(runs).to_bytes(4, 'little'))
    for off, blob in runs:
        f.write(off.to_bytes(8, 'little'))
        f.write(len(blob).to_bytes(8, 'little'))
        f.write(blob)
print("wrote %s: total=%d runs=%d payload=%d"
      % (dst, len(data), len(runs), sum(len(b) for _, b in runs)))
PY
}

# fixture-times.img.sparse: exact inode timestamps. `mkfs.btrfs --rootdir`
# copies only whole seconds (and stamps ctime with the host clock), so the
# btrfs_timespec {__le64 sec; __le32 nsec} fields of every INODE_ITEM are
# patched to fixed values with distinct nanoseconds, the leaf CRC32C is
# recomputed, and `btrfs check` + `dump-tree` confirm the result. Tree:
# /, fonts/, fonts/a.txt, fonts/b.txt.
generate_times_fixture() {
    local tstage timg
    tstage="$(mktemp -d)"
    timg="$(mktemp)"
    mkdir -p "$tstage/fonts"
    printf 'times\n' > "$tstage/fonts/a.txt"
    printf 'whole\n' > "$tstage/fonts/b.txt"
    truncate -s 16M "$timg"
    mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
        -O ^free-space-tree,^no-holes --rootdir "$tstage" "$timg" >/dev/null
    python3 - "$timg" <<'PY'
import struct, sys
path = sys.argv[1]
img = bytearray(open(path, 'rb').read())
# name (via the inode's INODE_REF; "/" = the root, 256) ->
# (atime, ctime, mtime, otime) as (sec, nsec). mkfs's inode numbering
# follows readdir order, so objectids are looked up, not assumed.
TIMES = {
    '/': ((1500000000, 750000000), (1500000001, 1), (1500000000, 250000000), (1499999999, 0)),
    'fonts': ((1650000000, 500000000), (1650000200, 2), (1650000123, 987654321), (1649999999, 3)),
    'a.txt': ((1600000000, 7), (1700000001, 111111111), (1700000000, 123456789), (1690000000, 4)),
    'b.txt': ((1700000000, 999999999), (1700000000, 0), (1700000000, 0), (1700000000, 999999999)),
}
def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF
fsid = img[0x10000 + 32:0x10000 + 48]
def fs_leaves():
    for blk in range(0, len(img), 4096):
        node = img[blk:blk + 4096]
        owner = struct.unpack_from('<Q', node, 88)[0]
        if node[32:48] == fsid and owner == 5 and node[100] == 0:
            yield blk
def items(blk):
    for i in range(struct.unpack_from('<I', img, blk + 96)[0]):
        p = blk + 101 + 25 * i
        objectid, ktype = struct.unpack_from('<QB', img, p)
        off, size = struct.unpack_from('<II', img, p + 17)
        yield objectid, ktype, blk + 101 + off, size
ino_times = {256: TIMES['/']}
for blk in fs_leaves():
    for objectid, ktype, body, size in items(blk):
        if ktype == 12 and objectid != 256:  # INODE_REF {index; name_len; name}
            nlen = struct.unpack_from('<H', img, body + 8)[0]
            name = bytes(img[body + 10:body + 10 + nlen]).decode()
            if name in TIMES:
                ino_times[objectid] = TIMES[name]
patched = set()
for blk in fs_leaves():
    for objectid, ktype, body, size in items(blk):
        if ktype != 1 or objectid not in ino_times or size != 160:
            continue
        for j, (sec, nsec) in enumerate(ino_times[objectid]):
            struct.pack_into('<QI', img, body + 112 + 12 * j, sec, nsec)
        patched.add(objectid)
    img[blk:blk + 4] = struct.pack('<I', crc32c(img[blk + 32:blk + 4096]))
assert len(patched) == len(TIMES), patched
open(path, 'wb').write(img)
PY
    btrfs check "$timg" >/dev/null
    btrfs inspect-internal dump-tree -t fs "$timg" | grep -E 'INODE_ITEM 0|INODE_REF|name: |time '
    sparse_encode "$timg" fixture-times.img.sparse
    rm -rf "$tstage" "$timg"
}

if [[ "${NARF_BTRFS_TIMES_ONLY:-0}" == 1 ]]; then
    generate_times_fixture
    exit 0
fi

mkdir -p "$stage/subdir" "$stage/snap"
printf 'narf\n' > "$stage/hello.txt"                               # tiny -> inline extent
python3 -c "import sys;sys.stdout.write(''.join('L%04d\n'%i for i in range(2000)))" \
    > "$stage/big.dat"                                             # 12000 B -> regular extents
printf 'nested file\n' > "$stage/subdir/note.txt"
printf 'inside subvol\n' > "$stage/snap/inside.txt"               # file in the snap subvolume
ln -s hello.txt "$stage/link.txt"                                  # symlink
ln "$stage/hello.txt" "$stage/hardlink.txt"                        # hardlink (shares hello.txt's inode)
mknod "$stage/nulldev" c 1 3                                       # char device 1:3
mknod "$stage/blkdev" b 8 0                                        # block device 8:0
mkfifo "$stage/fifo"                                               # FIFO
setfattr -n user.narf -v hi "$stage/hello.txt"                     # xattr

generate_raid_fixture() (
    profile="$1"
    case "$profile" in
        raid0|raid1) devices=2 ;;
        raid1c3|raid5) devices=3 ;;
        raid1c4|raid10|raid6) devices=4 ;;
        *) echo "unknown RAID profile: $profile" >&2; exit 2 ;;
    esac

    raid_dir="$(mktemp -d)"
    raid_mnt="$raid_dir/mnt"
    mkdir -p "$raid_mnt"
    loops=()
    cleanup_raid() {
        umount "$raid_mnt" 2>/dev/null || true
        for loop in "${loops[@]}"; do
            losetup -d "$loop" 2>/dev/null || true
        done
        rm -rf "$raid_dir"
    }
    trap cleanup_raid EXIT

    for i in $(seq 1 "$devices"); do
        image="$raid_dir/device-$i.img"
        # Leave genuinely unallocated device space so NARF's chunk-growth tests
        # can add DATA/METADATA/SYSTEM groups without resizing the members.
        truncate -s 256M "$image"
        loops+=("$(losetup --find --show "$image")")
    done

    metadata="$profile"
    case "$profile" in
        raid0|raid5) metadata=raid1 ;;
    esac
    features=()
    case "$profile" in
        raid5|raid6) features=(-O raid56) ;;
    esac
    mkfs.btrfs -f --csum crc32c --sectorsize 4096 --nodesize 4096 \
        "${features[@]}" -d "$profile" -m "$metadata" "${loops[@]}" >/dev/null
    mount "${loops[0]}" "$raid_mnt"
    cp fixture.img.sparse "$raid_mnt/payload.bin"
    printf 'multi-device %s\n' "$profile" > "$raid_mnt/profile.txt"
    sync
    umount "$raid_mnt"
    btrfs check "${loops[0]}" >/dev/null

    for i in $(seq 1 "$devices"); do
        sparse_encode "$raid_dir/device-$i.img" "fixture-$profile-$i.img.sparse"
    done
)

if [[ -n "${NARF_BTRFS_RAID_ONLY:-}" ]]; then
    generate_raid_fixture "$NARF_BTRFS_RAID_ONLY"
    exit 0
fi

generate_quota_fixture() {
    truncate -s 32M "$imgquota"
    mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
        -O ^no-holes --rootdir "$stage" "$imgquota" >/dev/null
    mount -o loop "$imgquota" "$quotamnt"
    btrfs quota enable "$quotamnt"
    btrfs quota rescan -w "$quotamnt" >/dev/null
    btrfs qgroup create 1/100 "$quotamnt"
    btrfs qgroup assign 0/5 1/100 "$quotamnt"
    sync
    umount "$quotamnt"
    btrfs check "$imgquota" >/dev/null
    sparse_encode "$imgquota" fixture-quota.img.sparse
    rm -f "$imgquota"
    rmdir "$quotamnt"
}

generate_squota_fixture() {
    truncate -s 32M "$imgsquota"
    mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
        -O ^no-holes --rootdir "$stage" "$imgsquota" >/dev/null
    mount -o loop "$imgsquota" "$squotamnt"
    btrfs quota enable --simple "$squotamnt"
    # Extents present at enable time remain uncharged. This deterministic copy
    # creates both metadata and a data owner-ref under simple quotas.
    cp "$stage/big.dat" "$squotamnt/simple-owned.dat"
    btrfs qgroup create 1/200 "$squotamnt"
    btrfs qgroup assign 0/5 1/200 "$squotamnt"
    sync
    umount "$squotamnt"
    btrfs check "$imgsquota" >/dev/null
    sparse_encode "$imgsquota" fixture-squota.img.sparse
    rm -f "$imgsquota"
    rmdir "$squotamnt"
}


# A genuine Linux-written tree-log, for the replay test in
# `drivers/fs/btrfs/src/tests/tree_log.rs`: the log `btrfs_sync_log` wrote
# for an `fsync` of an already-committed file, captured before the
# transaction commits, so the replay is tested against what Linux actually
# writes rather than what this driver writes. The file must already be
# committed when it is fsynced: a new file's log also carries its parent's
# directory entries, which NARF's replay gate refuses, while a committed
# file's log holds only the file's own items.
#
# Needs a loop mount (real root with /dev/loop*): it cannot be produced in
# a container without loop devices, and it must NOT be hand-crafted — a
# fake "Linux-like" blob proves nothing about interop. Record the
# provenance when it is generated (the function prints it): the kernel
# and btrfs-progs versions that wrote the log, and the capture below.
# The capture itself is the proof the log is real: the superblock of the
# copy names a log whose transid is the committed generation plus one,
# and a second copy remounted by Linux replays it to the fsynced content.
generate_linux_log_fixture() {
    local logstage logimg logmnt logcopy logscratch
    logstage="$(mktemp -d)"
    logimg="$(mktemp)"
    logmnt="$(mktemp -d)"
    logcopy="$(mktemp)"
    logscratch="$(mktemp)"
    cleanup_linux_log() {
        umount "$logmnt" 2>/dev/null || true
        rm -rf "$logstage" "$logimg" "$logcopy" "$logscratch"
        rmdir "$logmnt" 2>/dev/null || true
    }
    trap cleanup_linux_log EXIT
    echo "linux-log provenance: $(btrfs --version), kernel $(uname -r)"
    python3 -c "open('$logstage/logged.bin','wb').write(bytes((i*31 ^ (i>>8) ^ 2) & 0xff for i in range(9000)))"
    truncate -s 16M "$logimg"
    mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
        -O ^no-holes --rootdir "$logstage" "$logimg" >/dev/null
    mount -o loop "$logimg" "$logmnt"
    sync
    # Overwrite the committed file and fsync it; the log is durable as
    # soon as the fsync returns, so a straight copy of the backing file
    # is a crash-consistent snapshot of it — as long as it is taken
    # before the commit timer (30 s) or any unmount commits the
    # transaction and drops the log.
    python3 - "$logmnt/logged.bin" <<'PY'
import os, sys
with open(sys.argv[1], 'r+b') as f:
    f.write(b'fsynced!')
    f.flush()
    os.fsync(f.fileno())
PY
    cp "$logimg" "$logcopy"
    umount "$logmnt"
    python3 - "$logcopy" <<'PY'
import subprocess, sys
out = subprocess.check_output(
    ['btrfs', 'inspect-internal', 'dump-super', sys.argv[1]], text=True)
fields = {}
for line in out.splitlines():
    parts = line.split()
    if not parts:
        continue
    # 'log_root_transid (deprecated)' splits with '(deprecated)' second,
    # so it is parsed by its last field, not its second.
    if parts[0] == 'log_root_transid':
        fields['log_root_transid'] = int(parts[-1])
    elif len(parts) >= 2 and parts[0] in ('generation', 'log_root'):
        fields[parts[0]] = int(parts[1])
assert fields['log_root'] != 0, 'no log on the captured image'
assert fields['log_root_transid'] == fields['generation'] + 1, fields
print('linux-log: generation %(generation)d log_root %(log_root)d '
      'log_root_transid %(log_root_transid)d' % fields)
PY
    # Linux itself must replay the captured log to the fsynced content.
    cp "$logcopy" "$logscratch"
    mount -o loop "$logscratch" "$logmnt"
    test "$(head -c 8 "$logmnt/logged.bin")" = 'fsynced!' || {
        echo 'linux-log: Linux remount did not replay the log' >&2
        exit 1
    }
    umount "$logmnt"
    btrfs check "$logscratch" >/dev/null
    sparse_encode "$logcopy" fixture-linux-log.img.sparse
    trap - EXIT
    cleanup_linux_log
}

if [[ "${NARF_BTRFS_SECTOR_ONLY:-0}" == 1 ]]; then
    # A non-native sector geometry. Linux on a 4 KiB-page host cannot mount
    # this image, but mkfs.btrfs and btrfs check support it; NARF's block I/O
    # remains on the device's 512-byte logical blocks while Btrfs data/csum
    # allocation uses 8 KiB sectors.
    truncate -s 16M "$imgsector8k"
    mkfs.btrfs --csum crc32c --sectorsize 8192 --nodesize 8192 -M \
        -O ^free-space-tree,^no-holes --subvol rw:snap --rootdir "$stage" "$imgsector8k" >/dev/null
    btrfs check "$imgsector8k" >/dev/null
    sparse_encode "$imgsector8k" fixture-sector8k.img.sparse
    exit 0
fi

if [[ "${NARF_BTRFS_QUOTA_ONLY:-0}" == 1 ]]; then
    generate_quota_fixture
    exit 0
fi

if [[ "${NARF_BTRFS_SQUOTA_ONLY:-0}" == 1 ]]; then
    generate_squota_fixture
    exit 0
fi

if [[ "${NARF_BTRFS_LINUX_LOG_ONLY:-0}" == 1 ]]; then
    generate_linux_log_fixture
    exit 0
fi

# A normal directory followed by two nested subvolume roots. This distinguishes
# path walking from the old one-component lookup and exercises tree changes at
# both `container/outer` and `container/outer/inner`.
mkdir -p "$nestedstage/container/outer/inner" "$nestedstage/container/outer/rochild"
printf 'container file\n' > "$nestedstage/container/top.txt"
printf 'outer subvolume file\n' > "$nestedstage/container/outer/outer.txt"
printf 'deep subvolume file\n' > "$nestedstage/container/outer/inner/deep.txt"
printf 'read-only subvolume file\n' > "$nestedstage/container/outer/rochild/readonly.txt"
truncate -s 16M "$imgnested"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes \
    --subvol rw:container/outer --subvol rw:container/outer/inner \
    --subvol ro:container/outer/rochild \
    --rootdir "$nestedstage" "$imgnested" >/dev/null
btrfs check "$imgnested" >/dev/null
sparse_encode "$imgnested" fixture-nestedsubvol.img.sparse
rm -rf "$nestedstage"
rm -f "$imgnested"

if [[ "${NARF_BTRFS_NESTED_ONLY:-0}" == 1 ]]; then
    exit 0
fi

# Real mkfs images for every non-default checksum algorithm. These are mounted
# read-only by NARF; keeping them genuine also covers their CSUM_ITEM widths.
# Set NARF_BTRFS_CSUM_ONLY=1 to regenerate just these three fixtures.
for spec in \
    "xxhash:$imgxx:fixture-xxhash.img.sparse" \
    "sha256:$imgsha:fixture-sha256.img.sparse" \
    "blake2:$imgblake:fixture-blake2.img.sparse"
do
    IFS=: read -r algorithm checksum_img output <<<"$spec"
    truncate -s 16M "$checksum_img"
    mkfs.btrfs --csum "$algorithm" --sectorsize 4096 --nodesize 4096 -M \
        -O ^free-space-tree,^no-holes --subvol rw:snap --rootdir "$stage" "$checksum_img" >/dev/null
    btrfs check "$checksum_img" >/dev/null
    sparse_encode "$checksum_img" "$output"
done
rm -f "$imgxx" "$imgsha" "$imgblake"

if [[ "${NARF_BTRFS_CSUM_ONLY:-0}" == 1 ]]; then
    exit 0
fi

truncate -s 16M "$img"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes --subvol rw:snap --rootdir "$stage" "$img" >/dev/null
btrfs check "$img" >/dev/null
sparse_encode "$img" fixture.img.sparse

# A non-native sector geometry. Linux on a 4 KiB-page host cannot mount this
# image, but mkfs.btrfs and btrfs check support it; NARF's block I/O remains on
# the device's 512-byte logical blocks while Btrfs data/csum allocation uses 8K.
truncate -s 16M "$imgsector8k"
mkfs.btrfs --csum crc32c --sectorsize 8192 --nodesize 8192 -M \
    -O ^free-space-tree,^no-holes --subvol rw:snap --rootdir "$stage" "$imgsector8k" >/dev/null
btrfs check "$imgsector8k" >/dev/null
sparse_encode "$imgsector8k" fixture-sector8k.img.sparse
rm -f "$imgsector8k"

generate_quota_fixture
generate_squota_fixture
generate_times_fixture

truncate -s 16M "$imgz"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes --subvol rw:snap --compress zlib --rootdir "$stage" "$imgz" >/dev/null
btrfs check "$imgz" >/dev/null
sparse_encode "$imgz" fixture-zlib.img.sparse

truncate -s 16M "$imgzst"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes --subvol rw:snap --compress zstd --rootdir "$stage" "$imgzst" >/dev/null
btrfs check "$imgzst" >/dev/null
sparse_encode "$imgzst" fixture-zstd.img.sparse

truncate -s 16M "$imglzo"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes --subvol rw:snap --compress lzo --rootdir "$stage" "$imglzo" >/dev/null
btrfs check "$imglzo" >/dev/null
sparse_encode "$imglzo" fixture-lzo.img.sparse

# Same small mixed layout as the base fixture but WITH the free-space tree
# (space_cache=v2) enabled (btrfs-progs default; only `^no-holes` is overridden).
# A minimal staging tree (hello.txt + big.dat, no subvolumes/specials) keeps the
# fs/csum/extent/root/free-space trees each a single leaf so the COW write path —
# including its free-space-tree maintenance — is exercised, and the NARF-written
# image stays `btrfs check`-clean for a real Linux kernel.
imgfst="$(mktemp)"
fststage="$(mktemp -d)"
trap 'rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgfst" "$fststage"' EXIT
printf 'narf\n' > "$fststage/hello.txt"
python3 -c "import sys;sys.stdout.write(''.join('L%04d\n'%i for i in range(2000)))" \
    > "$fststage/big.dat"
truncate -s 16M "$imgfst"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^no-holes --rootdir "$fststage" "$imgfst" >/dev/null
btrfs check "$imgfst" >/dev/null
sparse_encode "$imgfst" fixture-fst.img.sparse

# A tiny image whose default subvolume is set to `def` (not FS_TREE), so a plain
# mount must land inside `def` rather than at the top-level FS_TREE.
defstage="$(mktemp -d)"
imgdef="$(mktemp)"
trap 'rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgfst" "$fststage" "$defstage" "$imgdef"' EXIT
mkdir -p "$defstage/def"
printf 'root file\n' > "$defstage/rootfile.txt"
printf 'default subvol file\n' > "$defstage/def/dfile.txt"
truncate -s 16M "$imgdef"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes --subvol default:def --rootdir "$defstage" "$imgdef" >/dev/null
btrfs check "$imgdef" >/dev/null
sparse_encode "$imgdef" fixture-defaultsubvol.img.sparse

# A realistic *laptop distro* image: non-mixed block groups, nodesize 16384,
# zstd, and — unlike the other fixtures — btrfs-progs DEFAULT features
# (free-space-tree / space_cache=v2, no-holes, extref, skinny-metadata,
# big-metadata), with a Fedora/openSUSE-style subvolume layout (`root` as the
# default subvolume, `home` as a second subvolume). Proves the driver reads what
# a real laptop's btrfs root looks like. Non-mixed btrfs has a ~128 MiB floor.
labstage="$(mktemp -d)"
imglab="$(mktemp)"
trap 'rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgfst" "$fststage" "$defstage" "$imgdef" "$many" "$imgmany" "$labstage" "$imglab"' EXIT
mkdir -p "$labstage/root/etc" "$labstage/home/user"
printf 'NAME="NARF Laptop"\nID=narf\n' > "$labstage/root/etc/os-release"
printf 'root subvol file\n' > "$labstage/root/rootfile.txt"
python3 -c "import sys;sys.stdout.write(''.join('L%04d\n'%i for i in range(2000)))" \
    > "$labstage/root/big.dat"
printf 'home user file\n' > "$labstage/home/user/notes.txt"
truncate -s 128M "$imglab"
mkfs.btrfs --csum crc32c --nodesize 16384 --sectorsize 4096 --compress zstd \
    --subvol default:root --subvol rw:home --rootdir "$labstage" "$imglab" >/dev/null
btrfs check "$imglab" >/dev/null
sparse_encode "$imglab" fixture-laptop.img.sparse

# A separate tree of 400 small (inline) files, forcing the FS b-tree to grow to
# more than one level so tests exercise internal-node descent and leaf-to-leaf
# cursor advance. Needs a 32 MiB image for the extra metadata.
many="$(mktemp -d)"
imgmany="$(mktemp)"
trap 'rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgfst" "$fststage" "$defstage" "$imgdef" "$many" "$imgmany" "$labstage" "$imglab"' EXIT
python3 -c "
for i in range(400):
    open('$many/file%03d.txt'%i,'w').write('content-of-file-%03d\n'%i)
"
truncate -s 32M "$imgmany"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^free-space-tree,^no-holes --rootdir "$many" "$imgmany" >/dev/null
btrfs check "$imgmany" >/dev/null
sparse_encode "$imgmany" fixture-manyfiles.img.sparse

# A 96 MiB image large enough that mkfs writes a SECOND superblock copy (the
# 64 MiB mirror; the 256 GiB one still doesn't fit). Small feature set (mixed
# block groups, nodesize 4096, free-space tree, no compression) so the COW write
# path applies — this exercises writing all superblock mirrors in lockstep and
# leaves room past 64 MiB to grow a chunk without overlapping the mirror.
mirrstage="$(mktemp -d)"
imgmirr="$(mktemp)"
trap 'rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgfst" "$fststage" "$defstage" "$imgdef" "$many" "$imgmany" "$labstage" "$imglab" "$mirrstage" "$imgmirr"' EXIT
printf 'narf\n' > "$mirrstage/hello.txt"
python3 -c "import sys;sys.stdout.write(''.join('L%04d\n'%i for i in range(2000)))" \
    > "$mirrstage/big.dat"
truncate -s 96M "$imgmirr"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M \
    -O ^no-holes --rootdir "$mirrstage" "$imgmirr" >/dev/null
btrfs check "$imgmirr" >/dev/null
sparse_encode "$imgmirr" fixture-mirror.img.sparse

# Like fixture-mirror (96 MiB mixed + free-space tree, hello.txt + big.dat), but
# with one data block group deliberately **fragmented** so its free space is
# tracked with a `FREE_SPACE_BITMAP` (`btrfs` converts to bitmaps once a group has
# many free extents) instead of `FREE_SPACE_EXTENT`s. Exercises the write path's
# bitmap read/set/recount. Needs a loop mount to fragment (root); `fstrim`
# discards the freed blocks so the sparse blob stays small.
imgbm="$(mktemp)"
bmmnt="$(mktemp -d)"
trap 'rm -rf "$stage" "$img" "$imgz" "$imgzst" "$imglzo" "$imgfst" "$fststage" "$defstage" "$imgdef" "$many" "$imgmany" "$labstage" "$imglab" "$mirrstage" "$imgmirr" "$imgbm"; umount "$bmmnt" 2>/dev/null; rmdir "$bmmnt" 2>/dev/null' EXIT
truncate -s 96M "$imgbm"
mkfs.btrfs --csum crc32c --sectorsize 4096 --nodesize 4096 -M -O ^no-holes "$imgbm" >/dev/null
mount -o loop "$imgbm" "$bmmnt"
printf 'narf\n' > "$bmmnt/hello.txt"
python3 -c "open('$bmmnt/big.dat','w').write(''.join('L%04d\n'%i for i in range(2000)))"
python3 -c "
import os
for i in range(160): open('$bmmnt/f%04d'%i,'wb').write(bytes([(i*7)&0xff])*4096)
os.sync()
for i in range(0,160,2): os.remove('$bmmnt/f%04d'%i)  # alternating -> fragmented free space
os.sync()
"
sync; fstrim "$bmmnt"; sync; umount "$bmmnt"
btrfs check "$imgbm" >/dev/null
btrfs inspect-internal dump-tree -t FREE_SPACE "$imgbm" | grep -q FREE_SPACE_BITMAP \
    || { echo "fixture-bitmap has no FREE_SPACE_BITMAP" >&2; exit 1; }
sparse_encode "$imgbm" fixture-bitmap.img.sparse

# A CachyOS-root lookalike (512 MiB so the boot write smoke can grow it
# four times): the host's real feature set (compat_ro 0xb =
# free-space-tree + valid + BLOCK_GROUP_TREE, incompat 0x371), crc32c, 4 KiB
# sectors, 16 KiB nodes, zstd, and its subvolume layout (@, @home, @root, @srv,
# @cache, @tmp, @log) created by mkfs `--subvol` (no mount needed). The
# top level also carries hello.txt + big.dat so the boot-time NVMe read/write
# smokes can run against it (`XTASK_BTRFS_NVME_FIXTURE=bgt`). Generated with
# btrfs-progs v7.1 (block-group-tree needs >= 6.1).
bgtstage="$(mktemp -d)"
imgbgt="$(mktemp)"
for d in @ @home @root @srv @cache @tmp @log; do mkdir -p "$bgtstage/$d"; done
mkdir -p "$bgtstage/@/etc" "$bgtstage/@home/user"
printf 'NAME="CachyOS Linux"\nID=cachyos\n' > "$bgtstage/@/etc/os-release"
printf 'home user file\n' > "$bgtstage/@home/user/notes.txt"
printf 'narf\n' > "$bgtstage/hello.txt"
python3 -c "import sys;sys.stdout.write(''.join('L%04d\n'%i for i in range(2000)))" \
    > "$bgtstage/big.dat"
truncate -s 512M "$imgbgt"
mkfs.btrfs --csum crc32c --nodesize 16384 --sectorsize 4096 --compress zstd \
    -O block-group-tree,free-space-tree,no-holes \
    --subvol rw:@ --subvol rw:@home --subvol rw:@root --subvol rw:@srv \
    --subvol rw:@cache --subvol rw:@tmp --subvol rw:@log \
    --rootdir "$bgtstage" "$imgbgt" >/dev/null
btrfs check --readonly "$imgbgt" >/dev/null
btrfs inspect-internal dump-super "$imgbgt" | grep -q 'compat_ro_flags.*0xb' \
    || { echo "fixture-bgt lacks block-group-tree" >&2; exit 1; }
sparse_encode "$imgbgt" fixture-bgt.img.sparse
rm -rf "$bgtstage" "$imgbgt"

# A TALL tree: 4 KiB nodes, single metadata, 1800 empty files in @ so the
# @ fs tree is three levels deep (root at level 2) and the extent and root
# trees are two, in under 1 MiB of payload. The many-small-files writer bugs
# a one-level fixture cannot reach (node splits under an internal root,
# path re-search after COW) are exercised here.
tallstage="$(mktemp -d)"
imgtall="$(mktemp)"
mkdir -p "$tallstage/@/usr/lib" "$tallstage/@home"
python3 -c "
import os
for d in range(12):
    p='$tallstage/@/usr/lib/d%02d'%d; os.makedirs(p)
    for i in range(150): open(p+'/f%03d'%i,'w').close()
"
truncate -s 256M "$imgtall"
mkfs.btrfs --csum crc32c --nodesize 4096 --sectorsize 4096 -m single -d single \
    -O block-group-tree,free-space-tree,no-holes --subvol rw:@ --subvol rw:@home \
    --rootdir "$tallstage" "$imgtall" >/dev/null
btrfs check --readonly "$imgtall" >/dev/null
btrfs inspect-internal dump-tree -t 257 "$imgtall" | grep -qm1 '^node .* level 2' \
    || { echo "fixture-tall: @ tree is not three levels deep" >&2; exit 1; }
sparse_encode "$imgtall" fixture-tall.img.sparse
rm -rf "$tallstage" "$imgtall"

for profile in raid0 raid1 raid10 raid5 raid6; do
    generate_raid_fixture "$profile"
done

echo "regenerated btrfs single-device, checksum, quota, compression, and RAID fixtures"
