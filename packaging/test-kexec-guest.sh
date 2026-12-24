#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# QEMU guest-kexec harness for #4008 slice 6 (validation):
#
#   QEMU -> Linux guest (kernel + generated initramfs)
#        -> guest /init runs: kexec -c -l /narf-bzimage [--initrd=...]
#                             --append=<append>; sync; kexec -e
#        -> purgatory enters the NARF bzImage 32-bit entry
#        -> serial log must show the NARF banner AFTER the guest's
#           exec marker (ordering is the point: a banner printed by
#           anything before kexec -e proves nothing), `uname -a`
#           from BOTH kernels (Linux guest before the exec marker,
#           NARF userspace after it, via --uname-both), and no
#           kernel panic after the exec marker. A banner followed
#           by a panic is a FAIL, not a pass (run 50388929838:
#           banner, `boot parse failed: BadMagic`, scheduler panic
#           on the missing memory map — and the old verdict said
#           PASS).
#
# This script is deliberately independent of how the bzImage was
# produced: it takes the image as an input file. Producing that image
# is slice 1b (`cargo narf build bzimage`, #4056); until that merges,
# pass any bzImage-format file. Feeding it a kernel ELF is rejected by
# the setup-header check below, not by a confusing guest failure.
#
# No boot claim is made by this file existing. A pass is only a pass
# when this script has actually run against a real Linux guest and a
# real NARF bzImage and printed PASS. `--self-test` exercises the
# marker classification, header check and initramfs staging against
# synthetic inputs only; it boots nothing.
#
# Exit codes:
#   0  PASS (banner + both uname -a lines, no panic after exec),
#      or self-test passed
#   1  FAIL (guest ran but the kexec path failed; see classification)
#   2  usage / prerequisite error (missing tool or input, bad image)
#   3  timeout with no verdict marker in the serial log
#
# Guest prerequisites (see docs/KEXEC_GUEST_TEST.md):
#   - a Linux x86_64 bzImage with CONFIG_KEXEC=y (and serial console)
#   - static busybox for the guest initramfs, and a kexec binary:
#     static, or dynamic plus --guest-libs staging its loader+libs
#     (distro kexec-tools ships no static build)
#   - qemu-system-x86_64 and gzip on the host (cpio optional;
#     a python3 newc fallback covers its absence)

set -euo pipefail

# Markers printed by the guest /init. Keep these stable: CI and humans
# grep for them, and classify_log() keys its verdicts off them.
MARKER_READY='NARF-KEXEC-GUEST-READY'
MARKER_LOAD_OK='NARF-KEXEC-LOAD-OK'
# Which loader placed the image: the userspace 32-bit-entry
# loader (kexec_load, -c) or the kernel's (kexec_file_load, -s).
# Both carry the LOAD-OK prefix classify_log keys on.
MARKER_LOAD_OK_USERSPACE='NARF-KEXEC-LOAD-OK-USERSPACE'
MARKER_LOAD_OK_FILE='NARF-KEXEC-LOAD-OK-FILE'
MARKER_LOAD_FAIL='NARF-KEXEC-LOAD-FAIL'
MARKER_EXEC='NARF-KEXEC-EXEC'
MARKER_EXEC_FAIL='NARF-KEXEC-EXEC-FAIL'
# `uname -a` evidence from both kernels. The Linux line is printed
# by the guest /init before kexec; the NARF line by the initramfs
# PID 1 (--uname-both) after the handoff. classify_log requires
# both, in that order around the exec marker.
MARKER_UNAME_LINUX='NARF-KEXEC-UNAME-LINUX:'
MARKER_UNAME_NARF='NARF-KEXEC-UNAME-NARF:'

# Default pass evidence: the first banner frame/src/bare_main.rs
# prints on every boot path. It proves shim + boot_params parser +
# _start handoff. For a stricter userspace-reached verdict pass
# --expect with a later marker from the image under test.
DEFAULT_EXPECT='hello from a bare kernel'
DRIVER_MODULES=(narf_drivers_net_e1000.ko narf_drivers_nvme.ko narf_drivers_virtio_blk.ko)

usage() {
    cat <<'EOF'
Usage:
  packaging/test-kexec-guest.sh --bzimage PATH --linux-kernel PATH [options]
  packaging/test-kexec-guest.sh --self-test
  packaging/test-kexec-guest.sh --classify LOG [--expect REGEX]

Options:
  --bzimage PATH       NARF bzImage to kexec into (required)
  --linux-kernel PATH  Linux x86_64 bzImage for the guest (required,
                       CONFIG_KEXEC=y, serial console)
  --narf-initrd PATH   initrd handed to NARF via kexec --initrd
  --kexec PATH         static kexec binary for the guest initramfs
                       (default: kexec from PATH; must be static)
  --busybox PATH       static busybox for the guest initramfs
                       (default: busybox from PATH; must be static)
  --guest-libs DIR     tree of loader/shared libs for a dynamic
                       --kexec, mirrored at absolute paths into the
                       guest initramfs (e.g. lib64/ld-linux-*.so.*,
                       usr/lib/.../liblzma.so.*)
  --append STRING      cmdline transport for NARF
                       (default: "console=ttyS0 init=/usr/lib/systemd/systemd")
  --expect REGEX       serial evidence required AFTER the exec marker
                       (default: "hello from a bare kernel")
  --uname-both         stage a NARF initramfs (busybox + /uname.sh,
                       uncompressed newc) as the kexec initrd; pair
                       with --append 'console=ttyS0
                       init=/bin/busybox -- sh /uname.sh' so NARF
                       userspace prints its uname -a and powers off
  --driver-modules DIR test e1000, NVMe and virtio-blk .ko files from
                       DIR on Q35. Supplies both init scripts and NARF
                       cmdline. See docs/KEXEC_GUEST_TEST.md for Linux
                       drivers and BusyBox requirements.
  --timeout SECONDS    overall QEMU timeout (default: 180)
  --memory MIB         guest memory (default: 2048)
  --cpus N             guest vCPUs (default: 2; >1 exercises AP bringup)
  --log PATH           serial log destination (default: temp file, kept)
  --keep-workdir       keep the staging dir (initramfs etc.) for debug
  --self-test          synthetic-input tests; boots nothing
  --classify LOG       classify an existing serial log and exit
  -h, --help           this text
EOF
}

die_usage() {
    echo "test-kexec-guest: $*" >&2
    exit 2
}

# classify_log LOG EXPECT_REGEX
# Prints one verdict line; returns 0 pass, 10 no guest, 11 load fail,
# 12 exec fail, 13 exec happened but no expected banner after it,
# 14 guest kernel panicked before reaching /init, 15 kernel panic
# after the exec marker, 16 a uname -a line missing or out of order,
# 17 missing or out-of-order driver evidence.
classify_log() {
    local log=$1 expect=$2 drivers=${3:-}
    local ready load_ok load_fail exec_line exec_fail banner
    local uname_linux uname_narf panic_after
    ready=$(grep -n -F "$MARKER_READY" "$log" | head -1 | cut -d: -f1 || true)
    load_fail=$(grep -n -F "$MARKER_LOAD_FAIL" "$log" | head -1 | cut -d: -f1 || true)
    exec_fail=$(grep -n -F "$MARKER_EXEC_FAIL" "$log" | head -1 | cut -d: -f1 || true)
    # Anchor the exec marker so EXEC-FAIL does not also match EXEC.
    exec_line=$(grep -n -E "${MARKER_EXEC}[[:space:]]*$" "$log" | head -1 | cut -d: -f1 || true)
    load_ok=$(grep -n -F "$MARKER_LOAD_OK" "$log" | head -1 | cut -d: -f1 || true)

    if [[ -z $ready ]]; then
        # A panic before /init is its own verdict: the guest
        # userspace never ran, so nothing about kexec was tested.
        # (First CI runs: busybox init died on an AVX instruction
        # under TCG -cpu qemu64 and panicked here.)
        local panic_line
        panic_line=$(grep -n -F 'Kernel panic - not syncing' "$log" | head -1 | cut -d: -f1 || true)
        if [[ -n $panic_line ]]; then
            echo "FAIL guest-panic: Linux guest panicked at line $panic_line before $MARKER_READY (guest /init never ran; kexec untested)"
            return 14
        fi
        echo "FAIL no-guest: $MARKER_READY never appeared (Linux guest did not reach /init)"
        return 10
    fi
    if [[ -n $load_fail ]]; then
        echo "FAIL load: guest kexec -l failed (see serial log around line $load_fail)"
        return 11
    fi
    if [[ -n $exec_fail ]]; then
        echo "FAIL exec: guest kexec -e returned instead of jumping (line $exec_fail)"
        return 12
    fi
    if [[ -n $drivers ]] && grep -q -F 'NARF-KEXEC-IO-FAIL' "$log"; then
        echo "FAIL drivers: guest I/O failed (see serial log)"
        return 17
    fi
    if [[ -z $exec_line ]]; then
        echo "FAIL no-exec: guest ready${load_ok:+ and load ok} but $MARKER_EXEC never appeared"
        return 12
    fi
    # The whole point: expected evidence strictly after the exec line.
    banner=$(awk -v start="$exec_line" -v pat="$expect" \
        'NR > start && $0 ~ pat { print NR; exit }' "$log" || true)
    if [[ -z $banner ]]; then
        echo "FAIL no-banner: kexec -e issued at line $exec_line but /$expect/ never appeared after it"
        return 13
    fi
    # A panic after the exec marker is a failed boot, however good
    # the banner looked (run 50388929838).
    panic_after=$(awk -v start="$exec_line" \
        'NR > start && (/KERNEL PANIC/ || /Kernel panic/) { print NR; exit }' \
        "$log" || true)
    if [[ -n $panic_after ]]; then
        echo "FAIL panic-after-exec: kernel panicked at line $panic_after, after $MARKER_EXEC at line $exec_line"
        return 15
    fi
    # uname -a from both kernels, ordered around the exec marker:
    # Linux guest before it, NARF userspace after it.
    uname_linux=$(grep -n -F "$MARKER_UNAME_LINUX" "$log" | head -1 | cut -d: -f1 || true)
    uname_narf=$(awk -v start="$exec_line" -v pat="$MARKER_UNAME_NARF" \
        'NR > start && index($0, pat) { print NR; exit }' "$log" || true)
    if [[ -z $uname_linux || $uname_linux -gt $exec_line ]]; then
        echo "FAIL uname: no Linux guest uname -a ($MARKER_UNAME_LINUX) before $MARKER_EXEC at line $exec_line"
        return 16
    fi
    if [[ -z $uname_narf ]]; then
        echo "FAIL uname: no NARF userspace uname -a ($MARKER_UNAME_NARF) after $MARKER_EXEC at line $exec_line"
        return 16
    fi
    if [[ -n $drivers ]]; then
        local marker
        if ! awk -v stop="$exec_line" 'NR < stop && /^NARF-KEXEC-IO-OK linux[[:space:]]*$/ {ok=1} END {exit !ok}' "$log"; then
            echo "FAIL drivers: Linux did not finish I/O before $MARKER_EXEC"
            return 17
        fi
        if awk -v start="$exec_line" 'NR > start && /init: subsys \/ (e1000|nvme|virtio-blk-pci) \.\.\./ {found=1} END {exit !found}' "$log"; then
            echo "FAIL drivers: competing built-in driver registered"
            return 17
        fi
        for marker in 'modules: autoloaded e1000 from' 'modules: autoloaded nvme from' \
            'modules: autoloaded virtio_blk from' 'e1000(.ko): DMA rings' \
            'nvme(.ko): polled controller live' 'virtio_blk(.ko): polled virtqueue live' \
            'NARF-KEXEC-IPV4-OK eth0 10.0.2.15/25' 'NARF-KEXEC-IO-OK narf'; do
            if ! awk -v start="$exec_line" -v pat="$marker" \
                'NR > start && index($0, pat) {found=1; exit} END {exit !found}' "$log"; then
                echo "FAIL drivers: missing after $MARKER_EXEC: $marker"
                return 17
            fi
        done
    fi
    echo "PASS: /$expect/ at serial line $banner, after $MARKER_EXEC at line $exec_line; uname -a Linux line $uname_linux, NARF line $uname_narf; no panic after exec${drivers:+; driver probes and I/O confirmed}"
    return 0
}

# check_bzimage_header PATH
# Setup header lives at file offset 0x1f1; boot flag 0xAA55 at 0x1fe,
# "HdrS" magic at 0x202 (Linux x86 boot protocol). Reject anything
# else up front -- most likely a kernel ELF passed by mistake.
check_bzimage_header() {
    local image=$1 flag magic
    [[ -f $image ]] || die_usage "bzImage not found: $image"
    flag=$(dd if="$image" bs=1 skip=510 count=2 2>/dev/null | od -An -tx1 | tr -d ' \n')
    magic=$(dd if="$image" bs=1 skip=514 count=4 2>/dev/null || true)
    if [[ $flag != '55aa' || $magic != 'HdrS' ]]; then
        die_usage "$image is not a bzImage (boot flag 0x$flag, magic '$magic'; want 0x55aa/'HdrS'). A kernel ELF needs slice 1b emission first."
    fi
}

# Run inside each guest. Only QEMU's two scratch disks and private
# TFTP directory participate. The Linux writes must survive kexec.
driver_probe() {
    cat <<'PROBE'
set -e
bb=/bin/busybox
if [ "$1" = linux ]; then
    tag=src
    for ko in /linux-modules/*.ko; do
        [ ! -f "$ko" ] || $bb insmod "$ko"
    done
    $bb ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up
    $bb sleep 2
else
    tag=dst
    # Start with an unnumbered NIC. A boot-time address would hide a
    # missing SIOCSIFADDR. Use /25 to catch a fixed /24 netmask getter.
    before=$($bb ip addr show dev eth0)
    case "$before" in
        *"inet "*) echo "kexec: eth0 already has IPv4 before ifconfig"; exit 1 ;;
    esac
    $bb ifconfig eth0 10.0.2.15 netmask 255.255.255.128 up
    status=$($bb ifconfig eth0)
    echo "$status"
    case "$status" in
        *10.0.2.15*255.255.255.128*) ;;
        *) echo "kexec: ifconfig address or mask mismatch"; exit 1 ;;
    esac
    # Read back through rtnetlink and require an off-link route lookup.
    addrs=$($bb ip addr show dev eth0)
    echo "$addrs"
    case "$addrs" in
        *"inet 10.0.2.15/25 "*) ;;
        *) echo "kexec: ip addr disagrees with ifconfig"; exit 1 ;;
    esac
    $bb ip route add default via 10.0.2.2 dev eth0
    route=$($bb ip route get 10.0.2.170)
    echo "$route"
    case "$route" in
        *"via 10.0.2.2 dev eth0"*) ;;
        *) echo "kexec: off-link lookup missed the default route"; exit 1 ;;
    esac
    echo "NARF-KEXEC-IPV4-OK eth0 10.0.2.15/25"
fi
for disk in nvme0n1 vda; do
    dev=/dev/$disk
    if [ "$1" = narf ]; then
        [ "$($bb head -n 1 "$dev")" = "src-$disk" ] || {
            echo "kexec: missing Linux write on $dev"
            exit 1
        }
    else
        [ -b "$dev" ]
    fi
    echo "$tag-$disk" >"$dev"
    $bb sync
    [ "$($bb head -n 1 "$dev")" = "$tag-$disk" ]
    echo "kexec: $1 read and wrote $dev"
done
reply=$($bb tftp -g -l - -r "$1" 10.0.2.2)
[ "$reply" = "handoff-$1" ]
echo "NARF-KEXEC-IO-OK $1"
PROBE
}

# build_guest_initramfs OUT BUSYBOX KEXEC BZIMAGE NARF_INITRD APPEND STAGE [GUEST_LIBS] [DRIVERS]
build_guest_initramfs() {
    local out=$1 busybox=$2 kexec_bin=$3 bzimage=$4 narf_initrd=$5 append=$6 stage=$7
    local guest_libs=${8:-} drivers=${9:-}
    mkdir -p "$stage/bin" "$stage/proc" "$stage/sys" "$stage/dev"
    cp "$busybox" "$stage/bin/busybox"
    cp "$kexec_bin" "$stage/bin/kexec"
    if [[ -n $guest_libs ]]; then
        # Mirror loader+libs at their absolute guest paths so a
        # dynamic kexec's PT_INTERP resolves inside the initramfs.
        cp -a "$guest_libs"/. "$stage"/
    fi
    cp "$bzimage" "$stage/narf-bzimage"
    if [[ -n $narf_initrd ]]; then
        cp "$narf_initrd" "$stage/narf-initrd"
    fi
    # Append travels as a file, not interpolated shell, so quoting in
    # the cmdline can never break (or inject into) the guest /init.
    printf '%s' "$append" >"$stage/append.txt"
    cat >"$stage/init" <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || mdev -s
echo $MARKER_READY
echo "$MARKER_UNAME_LINUX \$(uname -a)"
EOF
    if [[ -n $drivers ]]; then
        driver_probe >"$stage/probe.sh"
        echo '/bin/busybox sh /probe.sh linux || { echo NARF-KEXEC-IO-FAIL; poweroff -f; exit 1; }' >>"$stage/init"
    fi
    cat >>"$stage/init" <<EOF
# Load-failure evidence: kexec-tools' locate_hole reads
# the guest memory ranges (/sys/firmware/memmap, falling
# back to /proc/iomem), so dump both (and meminfo) before
# loading; a "Could not find a free area" failure is
# undiagnosable without the guest's reserved-memory map.
# (Run 50174382840: 2 GiB RAM, System RAM 0x1000-0x9fbff and
# 0x100000-0x7ffdffff, NARF pref 0x10000000 + init_size
# 0x134f6000 fits clear, yet both load attempts failed
# locate_hole on 0x9000. Diagnosed #4158: kexec-tools >= 2.0.27
# implies --kexec-syscall-auto; the file-load probe rejects this
# image (no XLF_CAN_BE_LOADED_ABOVE_4G) and the fallback reaches
# the userspace loader with memory_ranges empty, so every
# locate_hole fails regardless of the map. The dumps stay so a
# recurrence is diagnosable from the serial log alone.)
echo '--- /proc/iomem ---'
cat /proc/iomem
echo '--- /sys/firmware/memmap ---'
for d in /sys/firmware/memmap/*; do
    [ -d "\$d" ] && echo "\$d \$(cat \$d/start) \$(cat \$d/end) \$(cat \$d/type)"
done
echo '--- /proc/meminfo (head) ---'
head -5 /proc/meminfo
append=\$(cat /append.txt)
load_image() {
    if [ -f /narf-initrd ]; then
        /bin/kexec "\$@" -d -l /narf-bzimage --initrd=/narf-initrd --append="\$append"
    else
        /bin/kexec "\$@" -d -l /narf-bzimage --append="\$append"
    fi
}
# Force the kexec_load syscall path (-c) first: it populates
# the memory ranges and uses the 32-bit-entry userspace
# loader this image supports (relocatable, pref-bounded;
# kexec-tools >= 2.0.30 honors pref_address). Default auto
# mode and -s both go through kexec_file_load first, whose
# bzImage64 probe rejects the image for lacking
# XLF_CAN_BE_LOADED_ABOVE_4G, and auto's fallback then dies
# in locate_hole on empty ranges (#4158) -- that pair is
# kept only as a diagnostic second attempt, with the guest
# kernel log dumped so the probe rejection is visible
# instead of masked by the fallback. The marker names which
# path loaded; LOAD-FAIL only when both fail.
if load_image -c; then
    echo $MARKER_LOAD_OK_USERSPACE
elif load_image -s; then
    echo $MARKER_LOAD_OK_FILE
else
    echo '--- kexec_loaded ---'
    cat /sys/kernel/kexec_loaded 2>/dev/null || echo '(unreadable)'
    echo '--- dmesg (tail) ---'
    dmesg 2>/dev/null | tail -30 || echo '(dmesg unavailable)'
    echo $MARKER_LOAD_FAIL
    poweroff -f
fi
sync
echo $MARKER_EXEC
/bin/kexec -e
echo $MARKER_EXEC_FAIL
poweroff -f
EOF
    chmod +x "$stage/init" "$stage/bin/busybox" "$stage/bin/kexec"
    if command -v cpio >/dev/null 2>&1; then
        (cd "$stage" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9 >"$out")
    else
        # Minimal newc writer so the harness does not hard-depend on
        # cpio being installed (it is absent on some CI images).
        python3 - "$stage" "$out" <<'PYEOF'
import gzip, os, stat, sys
stage, out = sys.argv[1], sys.argv[2]
ino = 1
def entry(name, mode, data=b""):
    global ino
    namesize = len(name) + 1
    hdr = b"070701" + b"".join(
        b"%08x" % v for v in
        (ino, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0,
         len(data), 0, 0, 0, 0, namesize, 0))
    ino += 1
    blob = hdr + name.encode() + b"\0"
    blob += b"\0" * (-len(blob) % 4)
    blob += data + b"\0" * (-len(data) % 4)
    return blob
chunks = []
for root, dirs, files in os.walk(stage):
    dirs.sort()
    for d in dirs:
        path = os.path.join(root, d)
        chunks.append(entry(os.path.relpath(path, stage),
                            stat.S_IMODE(os.lstat(path).st_mode) | stat.S_IFDIR))
    for f in sorted(files):
        path = os.path.join(root, f)
        with open(path, "rb") as fh:
            chunks.append(entry(os.path.relpath(path, stage),
                                stat.S_IMODE(os.lstat(path).st_mode) | stat.S_IFREG,
                                fh.read()))
chunks.append(entry("TRAILER!!!", 0))
with open(out, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9,
                       fileobj=raw, mtime=0) as fh:
        fh.write(b"".join(chunks))
PYEOF
    fi
}

# build_narf_uname_initrd OUT BUSYBOX STAGE
# Uncompressed newc cpio (the format NARF's initramfs parser reads;
# gzip is rejected there) carrying busybox and /uname.sh. PID 1 is
# busybox itself via init=/bin/busybox -- sh /uname.sh: the script
# prints the NARF uname -a marker and powers off, so a pass needs
# initramfs staging, root mount, ELF exec and the uname syscall,
# not just the banner.
build_narf_uname_initrd() {
    local out=$1 busybox=$2 stage=$3 drivers=${4:-}
    mkdir -p "$stage/bin" "$stage/proc" "$stage/sys" "$stage/dev"
    cp "$busybox" "$stage/bin/busybox"
    cat >"$stage/uname.sh" <<EOF
echo "$MARKER_UNAME_NARF \$(/bin/busybox uname -a)"
EOF
    if [[ -n $drivers ]]; then
        mkdir -p "$stage/lib/modules"
        local mod
        for mod in "${DRIVER_MODULES[@]}"; do
            cp "$drivers/$mod" "$stage/lib/modules/"
        done
        driver_probe >"$stage/probe.sh"
        echo '/bin/busybox sh /probe.sh narf || echo NARF-KEXEC-IO-FAIL' >>"$stage/uname.sh"
    fi
    echo '/bin/busybox poweroff -f' >>"$stage/uname.sh"
    chmod +x "$stage/bin/busybox" "$stage/uname.sh"
    if command -v cpio >/dev/null 2>&1; then
        (cd "$stage" && find . -print0 | cpio --null -o -H newc --quiet >"$out")
    else
        python3 - "$stage" "$out" <<'PYEOF'
import os, stat, sys
stage, out = sys.argv[1], sys.argv[2]
ino = 1
def entry(name, mode, data=b""):
    global ino
    namesize = len(name) + 1
    hdr = b"070701" + b"".join(
        b"%08x" % v for v in
        (ino, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0,
         len(data), 0, 0, 0, 0, namesize, 0))
    ino += 1
    blob = hdr + name.encode() + b"\0"
    blob += b"\0" * (-len(blob) % 4)
    blob += data + b"\0" * (-len(data) % 4)
    return blob
chunks = []
for root, dirs, files in os.walk(stage):
    dirs.sort()
    for d in dirs:
        path = os.path.join(root, d)
        chunks.append(entry(os.path.relpath(path, stage),
                            stat.S_IMODE(os.lstat(path).st_mode) | stat.S_IFDIR))
    for f in sorted(files):
        path = os.path.join(root, f)
        with open(path, "rb") as fh:
            chunks.append(entry(os.path.relpath(path, stage),
                                stat.S_IMODE(os.lstat(path).st_mode) | stat.S_IFREG,
                                fh.read()))
chunks.append(entry("TRAILER!!!", 0))
with open(out, "wb") as fh:
    fh.write(b"".join(chunks))
PYEOF
    fi
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die_usage "required host command not found: $1"
}

# A dynamic guest binary fails in the initramfs with a bare ENOENT
# from exec; catch it here where the message can name the fix.
warn_if_dynamic() {
    local name=$1 path=$2
    if command -v file >/dev/null 2>&1; then
        if file "$path" | grep -q 'dynamically linked'; then
            echo "test-kexec-guest: WARNING: $name ($path) is dynamically linked; it needs --guest-libs staging its loader+libs, or a static build." >&2
        fi
    fi
}

self_test() {
    local tmp failures=0
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/narf-kexec-selftest.XXXXXX")

    expect_classify() {
        local name=$1 want=$2 log=$3 got=0
        classify_log "$log" "$DEFAULT_EXPECT" "${4:-}" >"$tmp/verdict" || got=$?
        if [[ $got -eq $want ]]; then
            echo "self-test ok: $name -> $(cat "$tmp/verdict")"
        else
            echo "self-test FAIL: $name -> exit $got, want $want: $(cat "$tmp/verdict")" >&2
            failures=$((failures + 1))
        fi
    }

    printf 'linux boot\n%s\n%s Linux guest 7.0\n%s\n%s\n[0.0] NARF Stage 1 — %s.\n%s Linux narf 7.0.0-narf\n' \
        "$MARKER_READY" "$MARKER_UNAME_LINUX" "$MARKER_LOAD_OK" "$MARKER_EXEC" \
        "$DEFAULT_EXPECT" "$MARKER_UNAME_NARF" >"$tmp/pass.log"
    expect_classify pass 0 "$tmp/pass.log"
    expect_classify uname-without-devices 17 "$tmp/pass.log" drivers
    {
        echo 'NARF-KEXEC-IO-OK linux'
        cat "$tmp/pass.log"
        printf '%s\n' 'modules: autoloaded e1000 from lib/modules/a.ko' \
            'modules: autoloaded nvme from lib/modules/b.ko' \
            'modules: autoloaded virtio_blk from lib/modules/c.ko' \
            'e1000(.ko): DMA rings' 'nvme(.ko): polled controller live' \
            'virtio_blk(.ko): polled virtqueue live, registered vda'
    } >"$tmp/devices.log"
    expect_classify loaded-without-io 17 "$tmp/devices.log" drivers
    cp "$tmp/devices.log" "$tmp/no-ifconfig.log"
    echo 'NARF-KEXEC-IO-OK narf' >>"$tmp/no-ifconfig.log"
    expect_classify io-without-ifconfig 17 "$tmp/no-ifconfig.log" drivers
    echo 'NARF-KEXEC-IPV4-OK eth0 10.0.2.15/25' >>"$tmp/devices.log"
    echo 'NARF-KEXEC-IO-OK narf' >>"$tmp/devices.log"
    expect_classify devices 0 "$tmp/devices.log" drivers
    cp "$tmp/devices.log" "$tmp/competing.log"
    echo '  init: subsys / e1000 ...' >>"$tmp/competing.log"
    expect_classify competing-builtin 17 "$tmp/competing.log" drivers
    {
        echo 'nvme(.ko): polled controller live'
        sed '/^nvme(\.ko)/d' "$tmp/devices.log"
    } >"$tmp/early-probe.log"
    expect_classify probe-before-exec 17 "$tmp/early-probe.log" drivers

    # Banner before exec only: ordering must reject it.
    printf '%s\n%s\n%s\n' "$DEFAULT_EXPECT" "$MARKER_READY" "$MARKER_EXEC" >"$tmp/early.log"
    expect_classify banner-before-exec 13 "$tmp/early.log"

    printf 'linux boot only\n' >"$tmp/noguest.log"
    expect_classify no-guest 10 "$tmp/noguest.log"

    printf 'linux boot\ntraps: init[1] trap invalid opcode\nKernel panic - not syncing: Attempted to kill init!\n' >"$tmp/panic.log"
    expect_classify guest-panic-before-init 14 "$tmp/panic.log"

    printf '%s\nkexec: error\n%s\n' "$MARKER_READY" "$MARKER_LOAD_FAIL" >"$tmp/loadfail.log"
    expect_classify load-fail 11 "$tmp/loadfail.log"

    # File-load fallback success carries the LOAD-OK prefix
    # and classifies as a pass like the userspace path.
    printf '%s\n%s Linux guest\n%s\n%s\n[0.0] NARF Stage 1 — %s.\n%s Linux narf\n' \
        "$MARKER_READY" "$MARKER_UNAME_LINUX" "$MARKER_LOAD_OK_FILE" \
        "$MARKER_EXEC" "$DEFAULT_EXPECT" "$MARKER_UNAME_NARF" >"$tmp/passfile.log"
    expect_classify pass-via-file-load 0 "$tmp/passfile.log"

    # Banner then panic is a failed boot, not a pass (50388929838).
    printf '%s\n%s Linux guest\n%s\n%s\n%s.\n  boot parse failed: BadMagic\n*** KERNEL PANIC ***\n' \
        "$MARKER_READY" "$MARKER_UNAME_LINUX" "$MARKER_LOAD_OK" \
        "$MARKER_EXEC" "$DEFAULT_EXPECT" >"$tmp/panicafter.log"
    expect_classify panic-after-exec 15 "$tmp/panicafter.log"

    # Banner without NARF userspace uname is not a pass either.
    printf '%s\n%s Linux guest\n%s\n%s\n%s.\n' \
        "$MARKER_READY" "$MARKER_UNAME_LINUX" "$MARKER_LOAD_OK" \
        "$MARKER_EXEC" "$DEFAULT_EXPECT" >"$tmp/nouname.log"
    expect_classify missing-narf-uname 16 "$tmp/nouname.log"

    printf '%s\n%s\n%s\n%s.\n%s Linux narf\n' \
        "$MARKER_READY" "$MARKER_LOAD_OK" "$MARKER_EXEC" \
        "$DEFAULT_EXPECT" "$MARKER_UNAME_NARF" >"$tmp/nolinuxuname.log"
    expect_classify missing-linux-uname 16 "$tmp/nolinuxuname.log"

    printf '%s\n%s\n%s\n%s\n' "$MARKER_READY" "$MARKER_LOAD_OK" \
        "$MARKER_EXEC" "$MARKER_EXEC_FAIL" >"$tmp/execfail.log"
    expect_classify exec-fail 12 "$tmp/execfail.log"

    printf '%s\n%s\n%s\nsilence\n' "$MARKER_READY" "$MARKER_LOAD_OK" \
        "$MARKER_EXEC" >"$tmp/nobanner.log"
    expect_classify exec-no-banner 13 "$tmp/nobanner.log"

    # Header check: synthetic bzImage prefix passes, ELF is rejected.
    dd if=/dev/zero of="$tmp/fake-bzimage" bs=1 count=4096 2>/dev/null
    printf '\x55\xaa' | dd of="$tmp/fake-bzimage" bs=1 seek=510 conv=notrunc 2>/dev/null
    printf 'HdrS' | dd of="$tmp/fake-bzimage" bs=1 seek=514 conv=notrunc 2>/dev/null
    if (check_bzimage_header "$tmp/fake-bzimage") 2>/dev/null; then
        echo "self-test ok: synthetic bzImage header accepted"
    else
        echo "self-test FAIL: synthetic bzImage header rejected" >&2
        failures=$((failures + 1))
    fi
    printf '\x7fELF' >"$tmp/fake-elf"
    dd if=/dev/zero bs=1 count=4092 >>"$tmp/fake-elf" 2>/dev/null
    if (check_bzimage_header "$tmp/fake-elf") 2>/dev/null; then
        echo "self-test FAIL: ELF accepted as bzImage" >&2
        failures=$((failures + 1))
    else
        echo "self-test ok: ELF rejected as bzImage"
    fi

    # Initramfs staging with dummy payloads: contents, not execution.
    if command -v gzip >/dev/null 2>&1 &&
        { command -v cpio >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; }; then
        printf 'dummy' >"$tmp/busybox"
        printf 'dummy' >"$tmp/kexec"
        printf 'dummy' >"$tmp/initrd"
        mkdir -p "$tmp/guest-libs/lib64"
        printf 'dummy' >"$tmp/guest-libs/lib64/ld-linux-x86-64.so.2"
        build_guest_initramfs "$tmp/guest.cpio.gz" "$tmp/busybox" "$tmp/kexec" \
            "$tmp/fake-bzimage" "$tmp/initrd" 'console=ttyS0 init=/sbin/init' \
            "$tmp/stage" "$tmp/guest-libs"
        local listing
        if command -v cpio >/dev/null 2>&1; then
            listing=$(gzip -dc "$tmp/guest.cpio.gz" | cpio -t --quiet)
        else
            # newc headers carry NUL-terminated names; grep the raw
            # stream one name per line for the membership check.
            listing=$(gzip -dc "$tmp/guest.cpio.gz" | tr '\0' '\n')
        fi
        local entry
        for entry in init bin/busybox bin/kexec narf-bzimage narf-initrd append.txt lib64/ld-linux-x86-64.so.2; do
            if grep -qF -- "$entry" <<<"$listing"; then
                echo "self-test ok: initramfs contains $entry"
            else
                echo "self-test FAIL: initramfs missing $entry" >&2
                failures=$((failures + 1))
            fi
        done
        if grep -q "$MARKER_EXEC" "$tmp/stage/init" &&
            grep -q 'load_image -c' "$tmp/stage/init" &&
            grep -q 'load_image -s' "$tmp/stage/init" &&
            grep -q "$MARKER_UNAME_LINUX" "$tmp/stage/init" &&
            grep -q 'uname -a' "$tmp/stage/init" &&
            grep -q '/sys/firmware/memmap' "$tmp/stage/init"; then
            echo "self-test ok: guest /init carries load+exec markers"
        else
            echo "self-test FAIL: guest /init missing markers" >&2
            failures=$((failures + 1))
        fi
    else
        echo "self-test skip: gzip unavailable, initramfs staging untested" >&2
    fi

    # NARF uname initrd staging: uncompressed newc, busybox +
    # uname.sh carrying the marker.
    printf 'dummy' >"$tmp/busybox"
    build_narf_uname_initrd "$tmp/narf.cpio" "$tmp/busybox" "$tmp/narf-stage"
    if [[ $(head -c 6 "$tmp/narf.cpio") == '070701' ]] &&
        grep -q "$MARKER_UNAME_NARF" "$tmp/narf-stage/uname.sh" &&
        grep -q 'uname -a' "$tmp/narf-stage/uname.sh" &&
        tr '\0' '\n' <"$tmp/narf.cpio" | grep -q 'bin/busybox' &&
        tr '\0' '\n' <"$tmp/narf.cpio" | grep -q 'uname.sh'; then
        echo "self-test ok: narf uname initrd staging (uncompressed newc)"
    else
        echo "self-test FAIL: narf uname initrd staging" >&2
        failures=$((failures + 1))
    fi

    local mod
    for mod in "${DRIVER_MODULES[@]}"; do
        echo "$mod" >"$tmp/$mod"
    done
    build_narf_uname_initrd "$tmp/drivers.cpio" "$tmp/busybox" "$tmp/drivers" "$tmp"
    for mod in "${DRIVER_MODULES[@]}"; do
        if ! grep -aFq "lib/modules/$mod" "$tmp/drivers.cpio"; then
            echo "self-test FAIL: NARF initramfs missing $mod" >&2
            failures=$((failures + 1))
        fi
    done
    rm -rf "$tmp"
    if [[ $failures -ne 0 ]]; then
        echo "self-test: $failures failure(s)" >&2
        return 1
    fi
    echo "self-test: all checks passed (synthetic inputs only; nothing booted)"
    return 0
}

main() {
    local bzimage='' linux_kernel='' narf_initrd='' kexec_bin='' busybox='' guest_libs=''
    local append='console=ttyS0 init=/usr/lib/systemd/systemd'
    local expect=$DEFAULT_EXPECT timeout_s=180 memory=2048 cpus=2
    local log='' keep_workdir=0 classify='' uname_both=0 drivers='' append_set=0
    local -a devices=()

    while [[ $# -gt 0 ]]; do
        case $1 in
            --bzimage) bzimage=$2; shift 2 ;;
            --linux-kernel) linux_kernel=$2; shift 2 ;;
            --narf-initrd) narf_initrd=$2; shift 2 ;;
            --kexec) kexec_bin=$2; shift 2 ;;
            --busybox) busybox=$2; shift 2 ;;
            --guest-libs) guest_libs=$2; shift 2 ;;
            --append) append=$2; append_set=1; shift 2 ;;
            --expect) expect=$2; shift 2 ;;
            --timeout) timeout_s=$2; shift 2 ;;
            --memory) memory=$2; shift 2 ;;
            --cpus) cpus=$2; shift 2 ;;
            --log) log=$2; shift 2 ;;
            --keep-workdir) keep_workdir=1; shift ;;
            --uname-both) uname_both=1; shift ;;
            --driver-modules)
                [[ -n ${2:-} ]] || die_usage "--driver-modules needs a directory"
                drivers=$2; shift 2 ;;
            --classify) classify=$2; shift 2 ;;
            --self-test) self_test; return $? ;;
            -h|--help) usage; return 0 ;;
            *) die_usage "unknown argument: $1 (see --help)" ;;
        esac
    done

    if [[ -n $classify ]]; then
        [[ -f $classify ]] || die_usage "log not found: $classify"
        local rc=0
        classify_log "$classify" "$expect" "$drivers" || rc=$?
        [[ $rc -eq 0 ]] && return 0
        return 1
    fi

    [[ -n $bzimage ]] || die_usage "--bzimage is required (see --help)"
    [[ -n $linux_kernel ]] || die_usage "--linux-kernel is required (see --help)"
    [[ -f $linux_kernel ]] || die_usage "Linux kernel not found: $linux_kernel"
    [[ -z $narf_initrd || -f $narf_initrd ]] ||
        die_usage "NARF initrd not found: $narf_initrd"
    [[ -z $guest_libs || -d $guest_libs ]] ||
        die_usage "guest libs dir not found: $guest_libs"
    check_bzimage_header "$bzimage"
    check_bzimage_header "$linux_kernel"

    require_command qemu-system-x86_64
    require_command gzip
    if ! command -v cpio >/dev/null 2>&1; then
        require_command python3
    fi
    require_command timeout

    kexec_bin=${kexec_bin:-$(command -v kexec || true)}
    [[ -n $kexec_bin && -f $kexec_bin ]] ||
        die_usage "no kexec binary: pass --kexec with a static kexec-tools build"
    busybox=${busybox:-$(command -v busybox || true)}
    [[ -n $busybox && -f $busybox ]] ||
        die_usage "no busybox: pass --busybox with a static busybox build"
    warn_if_dynamic kexec "$kexec_bin"
    warn_if_dynamic busybox "$busybox"

    local workdir
    workdir=$(mktemp -d "${TMPDIR:-/tmp}/narf-kexec-guest.XXXXXX")
    if [[ $keep_workdir -eq 0 ]]; then
        # Expand $workdir NOW: it is a main() local, out of scope
        # when the EXIT trap fires, and set -u turns the deferred
        # reference into "workdir: unbound variable" (seen in CI).
        local cleanup
        printf -v cleanup 'rm -rf -- %q' "$workdir"
        # shellcheck disable=SC2064
        trap "$cleanup" EXIT
    else
        echo "test-kexec-guest: workdir kept at $workdir" >&2
    fi
    log=${log:-$workdir/serial.log}
    : >"$log"

    if [[ -n $drivers ]]; then
        require_command cmp
        require_command truncate
        [[ $append_set -eq 0 && -z $narf_initrd ]] ||
            die_usage "--driver-modules supplies its own --append and --narf-initrd"
        local mod paths='' disk
        for mod in "${DRIVER_MODULES[@]}"; do
            [[ -f $drivers/$mod ]] || die_usage "missing NARF driver: $drivers/$mod"
            paths+="${paths:+,}lib/modules/$mod"
        done
        append="console=ttyS0 modules_load=$paths init=/bin/busybox -- sh /uname.sh"
        uname_both=1
        mkdir "$workdir/tftp"
        echo handoff-linux >"$workdir/tftp/linux"
        echo handoff-narf >"$workdir/tftp/narf"
        for disk in nvme0n1 vda; do
            truncate -s 8M "$workdir/$disk.img"
        done
        # The default i440fx machine has no MCFG. NARF would skip PCI
        # enumeration and reach userspace with no drivers bound.
        devices=(-machine q35
            -drive "if=none,id=nvm,file=$workdir/nvme0n1.img,format=raw"
            -device "nvme,drive=nvm,serial=narf"
            -drive "if=none,id=blk,file=$workdir/vda.img,format=raw"
            -device "virtio-blk-pci,drive=blk,disable-legacy=on"
            -netdev "user,id=net0,restrict=on,tftp=$workdir/tftp"
            -device "e1000,netdev=net0")
    fi
    if [[ $uname_both -eq 1 ]]; then
        [[ -z $narf_initrd ]] || die_usage "--uname-both stages its own initrd; drop --narf-initrd"
        narf_initrd="$workdir/narf-uname.cpio"
        build_narf_uname_initrd "$narf_initrd" "$busybox" "$workdir/narf-stage" "$drivers"
    fi

    build_guest_initramfs "$workdir/guest.cpio.gz" "$busybox" "$kexec_bin" \
        "$bzimage" "$narf_initrd" "$append" "$workdir/stage" "$guest_libs" "$drivers"

    # TCG fallback must be -cpu max, never qemu64: distro guest
    # userspace (busybox/kexec from the runner) is built for a
    # modern baseline and dies on AVX under qemu64 before /init
    # prints anything (first kexec-guest CI runs, #4158), and
    # NARF itself expects RDTSCP/RDSEED-class features. -cpu max
    # is the repo-wide QEMU convention for the same reason.
    local accel_args=(-cpu max)
    if [[ -w /dev/kvm ]]; then
        accel_args=(-enable-kvm -cpu host)
    else
        echo "test-kexec-guest: WARNING: /dev/kvm unavailable, TCG emulation will be slow" >&2
    fi

    echo "test-kexec-guest: booting Linux guest, kexec into $bzimage (cpus=$cpus memory=${memory}MiB timeout=${timeout_s}s)" >&2
    echo "test-kexec-guest: serial log: $log" >&2

    # -no-reboot: a triple fault / reboot request exits QEMU instead
    # of looping the guest, so the log stays a single attempt.
    timeout --signal=TERM "$timeout_s" qemu-system-x86_64 \
        "${accel_args[@]}" \
        "${devices[@]}" \
        -m "$memory" -smp "$cpus" \
        -kernel "$linux_kernel" \
        -initrd "$workdir/guest.cpio.gz" \
        -append 'console=ttyS0 earlyprintk=serial panic=-1 rdinit=/init' \
        -serial "file:$log" \
        -display none -monitor none -no-reboot &
    local qemu_pid=$!

    # Poll for a terminal verdict so a pass/fail does not burn the
    # whole timeout; QEMU exiting on its own also ends the wait.
    local verdict_rc='' waited=0
    while kill -0 "$qemu_pid" 2>/dev/null; do
        if grep -q -F "$MARKER_LOAD_FAIL" "$log" ||
            grep -q -F "$MARKER_EXEC_FAIL" "$log" ||
            grep -q -F 'Kernel panic - not syncing' "$log" ||
            grep -q -F 'KERNEL PANIC' "$log"; then
            break
        fi
        # With drivers, wait for guest I/O and poweroff after uname.
        if [[ -z $drivers ]] && grep -q -E "${MARKER_EXEC}[[:space:]]*$" "$log" &&
            classify_log "$log" "$expect" >/dev/null 2>&1; then
            break
        fi
        if [[ $waited -ge $timeout_s ]]; then
            break
        fi
        # QEMU exited on its own (guest poweroff, panic reboot
        # under -no-reboot, triple fault): no more serial output
        # is coming, so classify what exists instead of burning
        # the whole timeout waiting for markers that cannot come.
        if ! kill -0 "$qemu_pid" 2>/dev/null; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done
    if kill -0 "$qemu_pid" 2>/dev/null; then
        kill "$qemu_pid" 2>/dev/null || true
    fi
    local qemu_rc=0
    wait "$qemu_pid" || qemu_rc=$?

    local verdict
    verdict_rc=0
    verdict=$(classify_log "$log" "$expect" "$drivers") || verdict_rc=$?
    if [[ $verdict_rc -eq 0 && -n $drivers ]]; then
        if [[ $qemu_rc -ne 0 ]]; then
            echo "FAIL drivers: QEMU did not shut down cleanly (exit $qemu_rc)" >&2
            return 1
        fi
        for disk in nvme0n1 vda; do
            echo "dst-$disk" >"$workdir/expected"
            truncate -s 8M "$workdir/expected"
            cmp "$workdir/expected" "$workdir/$disk.img" || {
                echo "FAIL drivers: unexpected $disk contents" >&2
                return 1
            }
        done
    fi
    echo "$verdict"
    if [[ $verdict_rc -eq 0 ]]; then
        return 0
    fi
    # No verdict markers at all and we hit the wall clock: that is a
    # timeout (3), distinct from a guest that ran and failed (1).
    if [[ $waited -ge $timeout_s && $verdict_rc -eq 10 ]]; then
        echo "test-kexec-guest: TIMEOUT after ${timeout_s}s with no guest marker; serial log: $log" >&2
        return 3
    fi
    echo "test-kexec-guest: FAIL (qemu exit $qemu_rc); serial log: $log" >&2
    return 1
}

main "$@"
