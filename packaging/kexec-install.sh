#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Verify-first kexec installer prep for #4008 slices 5+7.
#
# The demo path is: download bzImage + initrd + SHA256
# manifest over HTTPS, verify hashes, then (and only
# then) offer the sudo kexec load/exec. Signature
# verification is non-negotiable before the sudo step
# (#4008): until slice 5 signing lands, the manifest hash
# check is the gate, and a Secure-Boot-on host refuses
# outright because lockdown would reject the unsigned
# image anyway — failing here, before download, beats
# failing inside kexec_file_load.
#
# Honest limits: no release artifacts are published yet,
# so there is no default URL and no boot claim. URLs are
# required arguments. Default mode is dry-run: it prints
# the exact commands it would run and executes nothing
# privileged. --load additionally requires typing the
# confirmation word; --exec is a separate, second
# confirmation after a successful load, mirroring
# `sync && sudo kexec -e` as its own deliberate step.
#
# Exit codes: 0 ok/dry-run printed, 1 verification or
# refusal, 2 usage/prerequisite error.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  packaging/kexec-install.sh --bzimage-url URL --initrd-url URL \
      --sha256-url URL [--append STR] [--workdir DIR] [--load] [--exec]
  packaging/kexec-install.sh --self-test

Options:
  --bzimage-url URL  HTTPS URL of the NARF bzImage (required)
  --initrd-url URL   HTTPS URL of the uncompressed CPIO initrd (required)
  --sha256-url URL   HTTPS URL of the SHA256 manifest (required);
                     must list both files by basename
  --append STR       kernel cmdline (default: init=/usr/lib/systemd/systemd)
  --workdir DIR      download directory (default: mktemp -d)
  --load             after verification, run sudo kexec -s -l
                     (typed confirmation required)
  --exec             after a successful --load, sync + sudo kexec -e
                     (second typed confirmation; implies --load)
  --self-test        synthetic-input tests; downloads nothing,
                     runs no kexec
EOF
}

die() { echo "kexec-install: $*" >&2; exit 1; }
usage_die() { echo "kexec-install: $*" >&2; usage >&2; exit 2; }

# Only HTTPS may carry an image that will run under sudo.
# file:// is accepted solely so --self-test can exercise
# the verify path against synthetic inputs.
require_https() {
    case "$1" in
        https://*) ;;
        file://*) [ "${KEXEC_INSTALL_SELF_TEST:-0}" = 1 ] \
            || die "refusing non-HTTPS URL: $1" ;;
        *) die "refusing non-HTTPS URL: $1" ;;
    esac
}

# Secure Boot state from the EFI variable, when readable:
# byte 4 of SecureBoot-<guid> is 1 when enabled. Absent
# efivars (BIOS boot, no EFI) reads as "unknown", not off.
secure_boot_state() {
    local var
    for var in /sys/firmware/efi/efivars/SecureBoot-*; do
        [ -e "$var" ] || continue
        local byte
        byte=$(od -An -tu1 -j4 -N1 "$var" 2>/dev/null | tr -d ' ') || byte=""
        case "$byte" in
            1) echo on; return ;;
            0) echo off; return ;;
        esac
    done
    echo unknown
}

# Verify both downloads against the manifest. The manifest
# must name both basenames; a manifest that omits a file
# verifies nothing about it and refuses.
verify_manifest() {
    local dir=$1 manifest=$2 bz=$3 initrd=$4
    local name
    for name in "$bz" "$initrd"; do
        grep -Eq "^[0-9a-f]{64}[[:space:]][* ]?$name\$" "$manifest" \
            || die "manifest does not list $name; refusing unverified image"
    done
    (cd "$dir" && sha256sum -c --quiet "$manifest") \
        || die "SHA256 verification FAILED; refusing to load"
    echo "kexec-install: SHA256 verified for $bz and $initrd"
}

fetch() { # url dest
    curl -fsSL --proto '=https,file' -o "$2" "$1" \
        || die "download failed: $1"
}

confirm() { # word prompt
    local reply
    printf '%s Type %s to continue: ' "$2" "$1" >&2
    read -r reply
    [ "$reply" = "$1" ] || die "confirmation not given; nothing run"
}

self_test() {
    export KEXEC_INSTALL_SELF_TEST=1
    local tmp
    tmp=$(mktemp -d)
    printf 'synthetic bzimage' > "$tmp/narf-bzImage"
    printf 'synthetic initrd' > "$tmp/initrd.cpio"
    (cd "$tmp" && sha256sum narf-bzImage initrd.cpio > narf.sha256)

    # Happy path: verify passes on matching manifest.
    verify_manifest "$tmp" "$tmp/narf.sha256" narf-bzImage initrd.cpio \
        >/dev/null || { echo "self-test FAIL: good manifest rejected" >&2; return 1; }
    echo "self-test ok: matching manifest verifies"

    # Tampered image must refuse.
    printf 'tampered' >> "$tmp/narf-bzImage"
    if (verify_manifest "$tmp" "$tmp/narf.sha256" narf-bzImage initrd.cpio) \
            >/dev/null 2>&1; then
        echo "self-test FAIL: tampered image verified" >&2; return 1
    fi
    echo "self-test ok: tampered image refused"

    # Manifest omitting a file must refuse.
    grep initrd "$tmp/narf.sha256" > "$tmp/partial.sha256"
    if (verify_manifest "$tmp" "$tmp/partial.sha256" narf-bzImage initrd.cpio) \
            >/dev/null 2>&1; then
        echo "self-test FAIL: partial manifest verified" >&2; return 1
    fi
    echo "self-test ok: partial manifest refused"

    # Plain HTTP must refuse even in self-test mode.
    if (require_https "http://example.invalid/narf") 2>/dev/null; then
        echo "self-test FAIL: http URL accepted" >&2; return 1
    fi
    echo "self-test ok: http URL refused"
    rm -rf "$tmp"
    echo "self-test: all passed (nothing downloaded, no kexec run)"
}

main() {
    local bz_url="" initrd_url="" sha_url="" workdir=""
    local append="init=/usr/lib/systemd/systemd"
    local do_load=0 do_exec=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --bzimage-url) bz_url=$2; shift 2 ;;
            --initrd-url) initrd_url=$2; shift 2 ;;
            --sha256-url) sha_url=$2; shift 2 ;;
            --append) append=$2; shift 2 ;;
            --workdir) workdir=$2; shift 2 ;;
            --load) do_load=1; shift ;;
            --exec) do_exec=1; do_load=1; shift ;;
            --self-test) self_test; return ;;
            -h|--help) usage; return ;;
            *) usage_die "unknown argument: $1" ;;
        esac
    done
    [ -n "$bz_url" ] && [ -n "$initrd_url" ] && [ -n "$sha_url" ] \
        || usage_die "--bzimage-url, --initrd-url and --sha256-url are all required (no published default yet)"
    command -v curl >/dev/null || usage_die "curl not found"
    command -v sha256sum >/dev/null || usage_die "sha256sum not found"
    require_https "$bz_url"; require_https "$initrd_url"; require_https "$sha_url"

    local sb
    sb=$(secure_boot_state)
    case "$sb" in
        on) die "Secure Boot is ON: the bzImage is unsigned (slice 5) and lockdown will refuse it; disable Secure Boot for the demo path or wait for signing" ;;
        off) echo "kexec-install: Secure Boot off (unsigned demo path)" ;;
        *) echo "kexec-install: Secure Boot state unknown (no efivars); if it is on, the unsigned image will be refused by lockdown" >&2 ;;
    esac

    [ -n "$workdir" ] || workdir=$(mktemp -d)
    mkdir -p "$workdir"
    local bz initrd
    bz=$(basename "$bz_url"); initrd=$(basename "$initrd_url")
    fetch "$bz_url" "$workdir/$bz"
    fetch "$initrd_url" "$workdir/$initrd"
    fetch "$sha_url" "$workdir/narf.sha256"
    verify_manifest "$workdir" "$workdir/narf.sha256" "$bz" "$initrd"

    # -s: kexec_file_load, the kernel bzImage64 loader —
    # the same path the guest harness falls back to when
    # userspace locate_hole cannot place the image (#4158).
    local load_cmd=(sudo kexec -s -l "$workdir/$bz"
        --initrd="$workdir/$initrd" --append="$append")
    if [ "$do_load" = 0 ]; then
        echo "kexec-install: dry-run, verified image in $workdir"
        printf 'would run:'; printf ' %q' "${load_cmd[@]}"; echo
        echo "would then offer: sync && sudo kexec -e  (reboot returns to Linux)"
        return
    fi
    command -v kexec >/dev/null || usage_die "kexec (kexec-tools) not found"
    confirm LOAD "About to load NARF via kexec (does not reboot yet)."
    "${load_cmd[@]}"
    echo "kexec-install: loaded. Reboot returns to Linux; disk untouched."
    if [ "$do_exec" = 1 ]; then
        confirm EXEC "About to kexec -e into NARF now."
        sync
        sudo kexec -e
    fi
}

main "$@"
