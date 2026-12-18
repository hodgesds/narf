#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Read-only kexec preflight report for #4158 (DMA-quiesce
# follow-through + P14s validation prep).
#
# Run this on the source kernel you intend to kexec FROM
# -- Linux today, NARF itself once it grows a kexec source
# (#4275/#4274); the interfaces read here (/sys/firmware/memmap,
# efivars, kexec-tools) are ones both publish. It answers,
# from evidence the host itself exposes:
#
#   - Does [pref_address, pref_address+init_size) fit in
#     one System RAM range of /sys/firmware/memmap — the
#     range source kexec-tools' locate_hole reads? (The
#     guest locate_hole failure was diagnosed in #4158:
#     kexec-tools auto mode fell back from a probe-rejected
#     kexec_file_load with an empty range list. The fit
#     check stays: a range straddling a reserved hole
#     fails here visibly instead of inside `kexec -c -l`,
#     and fit is necessary, not sufficient.)
#   - Is Secure Boot on (unsigned image + lockdown =
#     refusal, slice 5)?
#   - Is kexec-tools present and new enough (>= 2.0.30
#     honors pref_address placement; older releases place
#     a relocatable kernel from 1 MiB, below NARF's link
#     base, where the stub stops visibly)? Is
#     /sys/kernel/kexec_loaded readable (the honest
#     unprivileged signal of kexec support; absent on a
#     NARF source until its kexec slice lands, hence warn)?
#   - How many IOMMU groups exist — the translation state
#     the source kernel may leave is part of the
#     device-quiesce audit, and the count belongs in the
#     bring-up log.
#
# This script loads nothing, executes nothing, writes
# nothing, and needs no sudo. A READY verdict is not a
# boot claim: P14s validation is still the load/exec
# itself, after the QEMU guest harness passes.
#
# Exit codes: 0 READY, 1 NOT-READY (a check failed),
# 2 usage error. Fixture overrides for --self-test:
# NARF_PREFLIGHT_MEMMAP_DIR, NARF_PREFLIGHT_EFIVARS_DIR,
# NARF_PREFLIGHT_IOMMU_DIR.

set -uo pipefail

PREF_DEFAULT=0x10000000 # 256 MiB link base, docs/KEXEC.md

usage() {
    cat <<'EOF'
Usage:
  packaging/kexec-preflight.sh --init-size BYTES [--pref ADDR]
  packaging/kexec-preflight.sh --self-test

  --init-size BYTES  bzImage init_size from the setup header
                     (decimal or 0x hex; required)
  --pref ADDR        pref_address (default 0x10000000)
EOF
}

# Does [pref, pref+size) fit inside one System RAM memmap
# range? Prints the containing range, or the reason not.
check_memmap_fit() {
    local dir=$1 pref=$2 size=$3
    pref=$((pref)); size=$((size))
    local end=$((pref + size)) d start range_end type
    local found=0
    for d in "$dir"/*; do
        [ -d "$d" ] || continue
        start=$(cat "$d/start" 2>/dev/null) || continue
        range_end=$(cat "$d/end" 2>/dev/null) || continue
        type=$(cat "$d/type" 2>/dev/null) || continue
        [ "$type" = "System RAM" ] || continue
        found=1
        # memmap end is inclusive.
        if [ $((start)) -le "$pref" ] && [ "$end" -le $((range_end + 1)) ]; then
            printf 'fit: [%#x, %#x) inside System RAM [%s, %s]\n' \
                "$pref" "$end" "$start" "$range_end"
            return 0
        fi
    done
    if [ "$found" = 0 ]; then
        echo "no System RAM ranges readable under $dir"
    else
        printf 'no fit: [%#x, %#x) is not inside one System RAM range\n' \
            "$pref" "$end"
    fi
    return 1
}

secure_boot_state() {
    local dir=$1 var byte
    for var in "$dir"/SecureBoot-*; do
        [ -e "$var" ] || continue
        byte=$(od -An -tu1 -j4 -N1 "$var" 2>/dev/null | tr -d ' ')
        case "$byte" in
            1) echo on; return ;;
            0) echo off; return ;;
        esac
    done
    echo unknown
}

# kexec-tools >= 2.0.30 honors pref_address when placing a
# relocatable kernel; older releases place from 1 MiB.
# Prints ok / old / unknown for a `kexec --version` line.
kexec_tools_version_ok() {
    local ver major minor patch
    ver=$(printf '%s' "$1" | sed -n 's/.*\([0-9][0-9]*\)\.\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2 \3/p')
    [ -n "$ver" ] || { echo unknown; return; }
    read -r major minor patch <<<"$ver"
    if [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -gt 0 ]; } \
        || { [ "$major" -eq 2 ] && [ "$minor" -eq 0 ] && [ "$patch" -ge 30 ]; }; then
        echo ok
    else
        echo old
    fi
}

report() {
    local pref=$1 size=$2
    local memmap=${NARF_PREFLIGHT_MEMMAP_DIR:-/sys/firmware/memmap}
    local efivars=${NARF_PREFLIGHT_EFIVARS_DIR:-/sys/firmware/efi/efivars}
    local iommu=${NARF_PREFLIGHT_IOMMU_DIR:-/sys/kernel/iommu_groups}
    local fail=0

    echo "kexec preflight (read-only; loads and executes nothing)"
    if check_memmap_fit "$memmap" "$pref" "$size"; then
        echo "ok:   image range fits System RAM"
    else
        echo "FAIL: image range does not fit (locate_hole would fail)"
        fail=1
    fi

    case "$(secure_boot_state "$efivars")" in
        on) echo "FAIL: Secure Boot on; unsigned image refused by lockdown (slice 5)"; fail=1 ;;
        off) echo "ok:   Secure Boot off" ;;
        *) echo "warn: Secure Boot state unknown (no efivars readable)" ;;
    esac

    if command -v kexec >/dev/null 2>&1; then
        echo "ok:   kexec-tools present ($(command -v kexec))"
        local ver
        ver=$(kexec --version 2>/dev/null | head -1)
        case "$(kexec_tools_version_ok "$ver")" in
            ok) echo "ok:   kexec-tools version honors pref_address ($ver)" ;;
            old) echo "FAIL: kexec-tools too old to honor pref_address ($ver; need >= 2.0.30)"; fail=1 ;;
            *) echo "warn: kexec-tools version unparseable ($ver); need >= 2.0.30 for pref_address placement" ;;
        esac
    else
        echo "FAIL: kexec (kexec-tools) not in PATH"
        fail=1
    fi
    if [ -r /sys/kernel/kexec_loaded ]; then
        echo "ok:   /sys/kernel/kexec_loaded readable (loaded=$(cat /sys/kernel/kexec_loaded 2>/dev/null))"
    else
        echo "warn: /sys/kernel/kexec_loaded not readable; CONFIG_KEXEC unconfirmed"
    fi

    local groups=0 d
    for d in "$iommu"/*; do [ -d "$d" ] && groups=$((groups + 1)); done
    echo "info: IOMMU groups: $groups (translation state the source kernel leaves is #4158 audit input)"

    if [ "$fail" = 0 ]; then
        echo "READY: preflight checks pass (not a boot claim)"
    else
        echo "NOT-READY: fix the FAIL lines before attempting kexec -c -l"
    fi
    return "$fail"
}

self_test() {
    local tmp
    tmp=$(mktemp -d)
    mkdir -p "$tmp/memmap/0" "$tmp/memmap/1" "$tmp/efivars" "$tmp/iommu/0"
    # Guest-shaped map: RAM either side of a reserved hole
    # at the 256 MiB pref base.
    printf '0x0000000000000000' > "$tmp/memmap/0/start"
    printf '0x000000000009fbff' > "$tmp/memmap/0/end"
    printf 'System RAM' > "$tmp/memmap/0/type"
    printf '0x0000000010000000' > "$tmp/memmap/1/start"
    printf '0x000000007fffffff' > "$tmp/memmap/1/end"
    printf 'System RAM' > "$tmp/memmap/1/type"
    printf '\x07\x00\x00\x00\x00' > "$tmp/efivars/SecureBoot-test"
    export NARF_PREFLIGHT_MEMMAP_DIR="$tmp/memmap"
    export NARF_PREFLIGHT_EFIVARS_DIR="$tmp/efivars"
    export NARF_PREFLIGHT_IOMMU_DIR="$tmp/iommu"

    # 0x133e9000 init_size at pref 0x10000000 fits the
    # upper range: the guest numbers from #4158.
    if check_memmap_fit "$tmp/memmap" 0x10000000 0x133e9000 >/dev/null; then
        echo "self-test ok: guest-shaped range fits"
    else
        echo "self-test FAIL: guest-shaped range rejected" >&2
        rm -rf "$tmp"; return 1
    fi
    # An image straddling the hole must not fit.
    if check_memmap_fit "$tmp/memmap" 0x0f000000 0x02000000 >/dev/null; then
        echo "self-test FAIL: hole-straddling range accepted" >&2
        rm -rf "$tmp"; return 1
    fi
    echo "self-test ok: hole-straddling range refused"
    [ "$(kexec_tools_version_ok 'kexec-tools 2.0.32')" = ok ] \
        && [ "$(kexec_tools_version_ok 'kexec-tools 2.0.30')" = ok ] \
        && [ "$(kexec_tools_version_ok 'kexec-tools 2.0.29')" = old ] \
        && [ "$(kexec_tools_version_ok 'nonsense')" = unknown ] \
        && echo "self-test ok: kexec-tools version gate" \
        || { echo "self-test FAIL: kexec-tools version gate" >&2; rm -rf "$tmp"; return 1; }
    [ "$(secure_boot_state "$tmp/efivars")" = off ] \
        && echo "self-test ok: Secure Boot off decoded" \
        || { echo "self-test FAIL: Secure Boot decode" >&2; rm -rf "$tmp"; return 1; }
    rm -rf "$tmp"
    echo "self-test: all passed (nothing loaded or executed)"
}

main() {
    local pref=$PREF_DEFAULT size=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --init-size) size=$2; shift 2 ;;
            --pref) pref=$2; shift 2 ;;
            --self-test) self_test; return ;;
            -h|--help) usage; return ;;
            *) echo "kexec-preflight: unknown argument: $1" >&2; usage >&2; return 2 ;;
        esac
    done
    [ -n "$size" ] || { usage >&2; return 2; }
    report $((pref)) $((size))
}

main "$@"
