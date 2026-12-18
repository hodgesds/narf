#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Verify-first kexec installer prep for #4008 slices 5+7.
#
# The demo path is: download bzImage + initrd + SHA256
# manifest over HTTPS, verify hashes, then (and only
# then) offer the sudo kexec load/exec. The source kernel
# is whichever kernel is running this: Linux today, NARF
# itself once it grows a kexec source (#4275/#4274) -- nothing
# here assumes a Linux source beyond the interfaces both
# publish (efivars, kexec-tools, /sys/firmware/memmap).
# Signature verification is non-negotiable before the sudo
# step (#4008): a detached signature over the manifest
# (--signature-url + --pubkey) is verified before load,
# and --load refuses an unsigned image unless the operator
# explicitly passes --allow-unsigned for the demo path.
# No signing key is published yet (slice 5 owns key
# ownership), so there is no default trust root here. A
# Secure-Boot-on host refuses outright regardless: kernel
# lockdown would reject the unsigned bzImage itself, and
# a signed manifest does not change that.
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
      --sha256-url URL [--signature-url URL --pubkey PATH] \
      [--allow-unsigned] [--append STR] [--workdir DIR] [--load] [--exec]
  packaging/kexec-install.sh --self-test

Options:
  --bzimage-url URL  HTTPS URL of the NARF bzImage (required)
  --initrd-url URL   HTTPS URL of the uncompressed CPIO initrd (required)
  --sha256-url URL   HTTPS URL of the SHA256 manifest (required);
                     must list both files by basename
  --signature-url URL  HTTPS URL of a detached signature over the
                     SHA256 manifest; verified before load
  --pubkey PATH      public key (PEM) for --signature-url
  --allow-unsigned   explicit demo opt-in: permit --load without a
                     verified signature (refused by default)
  --append STR       kernel cmdline (default: init=/usr/lib/systemd/systemd)
  --workdir DIR      download directory (default: mktemp -d)
  --load             after verification, run sudo kexec -c -l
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

# Verify a detached signature over the manifest with the
# operator-supplied public key. Refuses when openssl is
# absent: an unverifiable signature is not a signature.
verify_signature() { # manifest signature pubkey
    command -v openssl >/dev/null \
        || die "openssl not found; cannot verify signature, refusing to load"
    openssl dgst -sha256 -verify "$3" -signature "$2" "$1" >/dev/null 2>&1 \
        || die "signature verification FAILED; refusing to load"
    echo "kexec-install: manifest signature verified"
}

# Refuse-unsigned-by-default gate for the privileged step.
# Dry-run may print the commands; --load may not run them
# without a verified signature or the explicit opt-in.
require_signed_or_optin() { # signed allow_unsigned do_load
    if [ "$3" = 1 ] && [ "$1" = 0 ] && [ "$2" = 0 ]; then
        die "refusing to load unsigned image: pass --signature-url + --pubkey, or --allow-unsigned for the demo path"
    fi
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

    # Unsigned load gate: refused by default, explicit
    # opt-in passes, dry-run is not gated.
    if (require_signed_or_optin 0 0 1) 2>/dev/null; then
        echo "self-test FAIL: unsigned load accepted" >&2; return 1
    fi
    require_signed_or_optin 0 1 1 || { echo "self-test FAIL: allow-unsigned refused" >&2; return 1; }
    require_signed_or_optin 0 0 0 || { echo "self-test FAIL: dry-run gated" >&2; return 1; }
    require_signed_or_optin 1 0 1 || { echo "self-test FAIL: signed load refused" >&2; return 1; }
    echo "self-test ok: unsigned load refused by default"

    # Detached-signature verification, when openssl exists.
    if command -v openssl >/dev/null 2>&1; then
        printf 'synthetic bzimage' > "$tmp/narf-bzImage"
        (cd "$tmp" && sha256sum narf-bzImage initrd.cpio > narf.sha256)
        openssl genrsa -out "$tmp/key.pem" 2048 >/dev/null 2>&1
        openssl rsa -in "$tmp/key.pem" -pubout -out "$tmp/pub.pem" >/dev/null 2>&1
        openssl dgst -sha256 -sign "$tmp/key.pem" \
            -out "$tmp/narf.sha256.sig" "$tmp/narf.sha256"
        verify_signature "$tmp/narf.sha256" "$tmp/narf.sha256.sig" "$tmp/pub.pem" \
            >/dev/null || { echo "self-test FAIL: good signature rejected" >&2; return 1; }
        echo "self-test ok: manifest signature verifies"
        printf 'tampered' >> "$tmp/narf.sha256"
        if (verify_signature "$tmp/narf.sha256" "$tmp/narf.sha256.sig" "$tmp/pub.pem") \
                >/dev/null 2>&1; then
            echo "self-test FAIL: tampered manifest signature verified" >&2; return 1
        fi
        echo "self-test ok: tampered manifest signature refused"
    else
        echo "self-test skip: openssl unavailable, signature check untested"
    fi
    rm -rf "$tmp"
    echo "self-test: all passed (nothing downloaded, no kexec run)"
}

main() {
    local bz_url="" initrd_url="" sha_url="" workdir=""
    local sig_url="" pubkey="" allow_unsigned=0
    local append="init=/usr/lib/systemd/systemd"
    local do_load=0 do_exec=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --bzimage-url) bz_url=$2; shift 2 ;;
            --initrd-url) initrd_url=$2; shift 2 ;;
            --sha256-url) sha_url=$2; shift 2 ;;
            --signature-url) sig_url=$2; shift 2 ;;
            --pubkey) pubkey=$2; shift 2 ;;
            --allow-unsigned) allow_unsigned=1; shift ;;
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
    if [ -n "$sig_url" ] || [ -n "$pubkey" ]; then
        [ -n "$sig_url" ] && [ -n "$pubkey" ] \
            || usage_die "--signature-url and --pubkey must be given together"
        require_https "$sig_url"
        [ -f "$pubkey" ] || usage_die "pubkey not found: $pubkey"
    fi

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
    local signed=0
    if [ -n "$sig_url" ]; then
        fetch "$sig_url" "$workdir/narf.sha256.sig"
        verify_signature "$workdir/narf.sha256" "$workdir/narf.sha256.sig" "$pubkey"
        signed=1
    fi
    require_signed_or_optin "$signed" "$allow_unsigned" "$do_load"

    # -c forces the kexec_load syscall path. Default auto
    # mode (kexec-tools >= 2.0.27) tries kexec_file_load,
    # whose bzImage64 probe rejects this image (no
    # XLF_CAN_BE_LOADED_ABOVE_4G claim), then falls back to
    # the userspace loader with an empty memory-range list
    # and dies in locate_hole (#4158). -c populates the
    # ranges and uses the 32-bit-entry loader; it needs
    # kexec-tools >= 2.0.30 to honor pref_address placement
    # (preflight checks the version). Source-agnostic: the
    # same command is the NARF-to-NARF path once NARF
    # implements kexec_load.
    local load_cmd=(sudo kexec -c -l "$workdir/$bz"
        --initrd="$workdir/$initrd" --append="$append")
    if [ "$do_load" = 0 ]; then
        echo "kexec-install: dry-run, verified image in $workdir"
        printf 'would run:'; printf ' %q' "${load_cmd[@]}"; echo
        echo "would then offer: sync && sudo kexec -e  (reboot returns to the source kernel)"
        [ "$signed" = 1 ] || echo "note: unsigned image; --load would refuse without --signature-url/--pubkey or --allow-unsigned"
        return
    fi
    command -v kexec >/dev/null || usage_die "kexec (kexec-tools) not found"
    confirm LOAD "About to load NARF via kexec (does not reboot yet)."
    "${load_cmd[@]}"
    echo "kexec-install: loaded. Reboot returns to the source kernel; disk untouched."
    if [ "$do_exec" = 1 ]; then
        confirm EXEC "About to kexec -e into NARF now."
        sync
        sudo kexec -e
    fi
}

main "$@"
