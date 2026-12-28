#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# QEMU NARF-to-NARF kexec harness (#4274 validation):
#
#   QEMU -> NARF kernel ELF by PVH (kernel + generated initramfs)
#        -> guest /init.sh runs: kexec-file-load /narf-bzimage
#           /initrd2.cpio CMDLINE; kexec -e
#        -> NARF staging + AP park + DMA/MSI/IOMMU quiesce +
#           purgatory copy enters the second NARF bzImage at
#           code32_start + 0x200 with %rsi = zero page
#        -> serial log must show the banner and a userspace
#           uname -a on BOTH sides of the exec marker, and no
#           panic after it.
#
# `--self-test` exercises only the log classifier on synthetic
# inputs; it boots nothing and makes no boot claim.

set -euo pipefail

MARKER_READY='NARF-KEXEC-GUEST-READY'
MARKER_LOAD_OK='NARF-KEXEC-LOAD-OK'
MARKER_LOAD_FAIL='NARF-KEXEC-LOAD-FAIL'
MARKER_EXEC='NARF-KEXEC-EXEC'
MARKER_EXEC_FAIL='NARF-KEXEC-EXEC-FAIL'
MARKER_UNAME_FIRST='NARF-KEXEC-UNAME-FIRST:'
MARKER_UNAME_SECOND='NARF-KEXEC-UNAME-SECOND:'
EXPECT='hello from a bare kernel'

usage() {
    cat <<'EOF'
Usage:
  packaging/test-kexec-narf-narf.sh --kernel ELF --bzimage PATH [options]
  packaging/test-kexec-narf-narf.sh --self-test
  packaging/test-kexec-narf-narf.sh --classify LOG

Options:
  --kernel ELF     NARF kernel that QEMU boots first. The bzImage
                   has no BIOS boot code, so QEMU cannot start it
  --bzimage PATH   NARF bzImage of the same build, kexec'd into
  --kexec PATH     kexec binary for the guest initramfs (kexec -e)
  --busybox PATH   static busybox for the guest initramfs
  --guest-libs DIR loader/shared libs for a dynamic --kexec,
                   mirrored at absolute paths
  --timeout SECS   overall QEMU timeout (default: 600)
  --memory MIB     guest memory (default: 2048)
  --cpus N         guest vCPUs (default: 4; exercises AP park)
  --log PATH       serial log destination
  --self-test      synthetic classifier tests; boots nothing
  --classify LOG   classify an existing serial log and exit
EOF
}

classify_log() {
    local log=$1
    local ready load_ok load_fail exec_line exec_fail
    local banner_before banner_after uname_first uname_second panic_after
    ready=$(grep -n -F "$MARKER_READY" "$log" | head -1 | cut -d: -f1 || true)
    load_fail=$(grep -n -F "$MARKER_LOAD_FAIL" "$log" | head -1 | cut -d: -f1 || true)
    exec_fail=$(grep -n -F "$MARKER_EXEC_FAIL" "$log" | head -1 | cut -d: -f1 || true)
    exec_line=$(grep -n -E "${MARKER_EXEC}[[:space:]]*$" "$log" | head -1 | cut -d: -f1 || true)
    load_ok=$(grep -n -F "$MARKER_LOAD_OK" "$log" | head -1 | cut -d: -f1 || true)
    if [[ -z $ready ]]; then
        echo "FAIL no-guest: $MARKER_READY never appeared (first NARF did not reach userspace)"
        return 10
    fi
    if [[ -n $load_fail ]]; then
        echo "FAIL load: guest kexec_file_load failed (line $load_fail)"
        return 11
    fi
    if [[ -n $exec_fail ]]; then
        echo "FAIL exec: guest kexec -e returned instead of jumping (line $exec_fail)"
        return 12
    fi
    if [[ -z $load_ok || -z $exec_line ]]; then
        echo "FAIL no-exec: load-ok/exec marker missing"
        return 12
    fi
    banner_before=$(awk -v stop="$exec_line" -v pat="$EXPECT" \
        'NR < stop && $0 ~ pat { print NR; exit }' "$log" || true)
    banner_after=$(awk -v start="$exec_line" -v pat="$EXPECT" \
        'NR > start && $0 ~ pat { print NR; exit }' "$log" || true)
    if [[ -z $banner_before || -z $banner_after ]]; then
        echo "FAIL banner: need banner before and after $MARKER_EXEC at line $exec_line"
        return 13
    fi
    panic_after=$(awk -v start="$exec_line" \
        'NR > start && (/KERNEL PANIC/ || /Kernel panic/) { print NR; exit }' \
        "$log" || true)
    if [[ -n $panic_after ]]; then
        echo "FAIL panic-after-exec: line $panic_after"
        return 15
    fi
    uname_first=$(grep -n -F "$MARKER_UNAME_FIRST" "$log" | head -1 | cut -d: -f1 || true)
    uname_second=$(awk -v start="$exec_line" -v pat="$MARKER_UNAME_SECOND" \
        'NR > start && index($0, pat) { print NR; exit }' "$log" || true)
    if [[ -z $uname_first || $uname_first -gt $exec_line || -z $uname_second ]]; then
        echo "FAIL uname: need userspace uname -a on both sides of $MARKER_EXEC"
        return 16
    fi
    echo "PASS narf-to-narf kexec: banner+uname both sides of exec at line $exec_line, no panic after"
    return 0
}

self_test() {
    local dir log
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' RETURN
    log=$dir/pass.log
    cat >"$log" <<EOF
$EXPECT
$MARKER_READY
$MARKER_UNAME_FIRST Linux narf 7.0.0
$MARKER_LOAD_OK
$MARKER_EXEC
$EXPECT
$MARKER_UNAME_SECOND Linux narf 7.0.0
EOF
    classify_log "$log" >/dev/null || { echo "self-test: pass log rejected" >&2; return 1; }
    sed '/UNAME-SECOND/d' "$log" >"$dir/no-second.log"
    if classify_log "$dir/no-second.log" >/dev/null; then
        echo "self-test: missing second uname accepted" >&2; return 1
    fi
    printf '%s\nKERNEL PANIC\n' "$(cat "$log")" >"$dir/panic.log"
    if classify_log "$dir/panic.log" >/dev/null; then
        echo "self-test: panic after exec accepted" >&2; return 1
    fi
    echo "self-test PASS (classifier only; nothing booted)"
}

KERNEL='' BZIMAGE='' KEXEC='' BUSYBOX='' GUEST_LIBS='' TIMEOUT=600 MEMORY=2048 CPUS=4 LOG=''
while [[ $# -gt 0 ]]; do
    case $1 in
        --kernel) KERNEL=$2; shift 2 ;;
        --bzimage) BZIMAGE=$2; shift 2 ;;
        --kexec) KEXEC=$2; shift 2 ;;
        --busybox) BUSYBOX=$2; shift 2 ;;
        --guest-libs) GUEST_LIBS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --memory) MEMORY=$2; shift 2 ;;
        --cpus) CPUS=$2; shift 2 ;;
        --log) LOG=$2; shift 2 ;;
        --self-test) self_test; exit $? ;;
        --classify) classify_log "$2"; exit $? ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n $KERNEL && -f $KERNEL ]] || { echo "--kernel ELF required" >&2; exit 2; }
[[ $(head -c 4 "$KERNEL") == $'\x7fELF' ]] || { echo "--kernel $KERNEL is no ELF" >&2; exit 2; }
[[ -n $BZIMAGE && -f $BZIMAGE ]] || { echo "--bzimage PATH required" >&2; exit 2; }
KEXEC=${KEXEC:-$(command -v kexec || true)}
BUSYBOX=${BUSYBOX:-$(command -v busybox || true)}
[[ -n $KEXEC && -x $KEXEC ]] || { echo "kexec binary not found" >&2; exit 2; }
[[ -n $BUSYBOX && -x $BUSYBOX ]] || { echo "busybox not found" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "qemu-system-x86_64 not found" >&2; exit 2; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
LOG=${LOG:-$WORK/serial.log}

# Second-stage initramfs: busybox + uname script. The second
# kernel's cmdline names it as init, so its uname is userspace
# evidence from after the jump.
mkdir -p "$WORK/stage2/bin"
cp "$BUSYBOX" "$WORK/stage2/bin/busybox"
cat >"$WORK/stage2/uname.sh" <<EOF
#!/bin/busybox sh
echo "$MARKER_UNAME_SECOND \$(/bin/busybox uname -a)"
/bin/busybox poweroff -f
EOF
chmod +x "$WORK/stage2/uname.sh"
(cd "$WORK/stage2" && find . -print0 | cpio --null -o -H newc --quiet) >"$WORK/initrd2.cpio"

# First-stage initramfs: busybox, kexec (+libs), the loader, the
# image to load, and the second initramfs.
mkdir -p "$WORK/stage1/bin" "$WORK/stage1/sbin"
cp "$BUSYBOX" "$WORK/stage1/bin/busybox"
cp "$KEXEC" "$WORK/stage1/sbin/kexec"
"${CC:-cc}" -static -O2 -Wall -Werror -o "$WORK/stage1/sbin/kexec-file-load" \
    "$(dirname "${BASH_SOURCE[0]}")/kexec-file-load.c"
cp "$BZIMAGE" "$WORK/stage1/narf-bzimage"
cp "$WORK/initrd2.cpio" "$WORK/stage1/initrd2.cpio"
if [[ -n $GUEST_LIBS ]]; then
    cp -a "$GUEST_LIBS"/. "$WORK/stage1/"
fi
cat >"$WORK/stage1/init.sh" <<EOF
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc 2>/dev/null
/bin/busybox mount -t sysfs sysfs /sys 2>/dev/null
echo "$MARKER_READY"
echo "$MARKER_UNAME_FIRST \$(/bin/busybox uname -a)"
if /sbin/kexec-file-load /narf-bzimage /initrd2.cpio \\
    "console=ttyS0 init=/bin/busybox -- sh /uname.sh"; then
    echo "$MARKER_LOAD_OK"
    echo "kexec_loaded=\$(/bin/busybox cat /sys/kernel/kexec_loaded)"
else
    echo "$MARKER_LOAD_FAIL"
    /bin/busybox poweroff -f
fi
/bin/busybox sync
echo "$MARKER_EXEC"
if ! /sbin/kexec -e; then
    echo "$MARKER_EXEC_FAIL"
fi
/bin/busybox poweroff -f
EOF
chmod +x "$WORK/stage1/init.sh"
(cd "$WORK/stage1" && find . -print0 | cpio --null -o -H newc --quiet) >"$WORK/initrd1.cpio"

set +e
timeout "$TIMEOUT" qemu-system-x86_64 \
    -machine q35 -cpu max -smp "$CPUS" -m "$MEMORY" \
    -kernel "$KERNEL" -initrd "$WORK/initrd1.cpio" \
    -append "console=ttyS0 init=/bin/busybox -- sh /init.sh" \
    -serial "file:$LOG" -display none -no-reboot
qemu_rc=$?
set -e
echo "qemu exit: $qemu_rc; serial log: $LOG"
classify_log "$LOG"
