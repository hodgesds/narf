#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

# Build the disk image for the test where NARF compiles a Rust crate itself.
#
# The image is an Ubuntu system with gcc (for its linker driver and libc
# files), the Rust toolchain that `rust-toolchain.toml` pins, `crate/` and
# `run.sh`. NARF's own CI jobs compile with the same tools, so this is the
# first step towards running them on NARF. NARF mounts the image at /mnt, and
# `chroot_run` starts `run.sh` in it.
#
# Before the image is packed, `run.sh` runs in the same tree on the host's
# Linux. A failure there is one of the image and not of NARF.
#
#   verification/data/rust-on-narf/REGEN_rust_rootfs.sh
#
# docs/RUNNING_ON_LINUX.md, section 5.5, has the command that boots it.
#
# Output: target/narf-rust-vblk.img (2 GiB, sparse). NOT committed.
# Needs: x86_64 Linux, rustup, debootstrap, mke2fs, root (it asks sudo), and
# the Ubuntu archive.
#
#   NARF_RUST_MIRROR=<url>   Ubuntu mirror (default archive.ubuntu.com)
set -euo pipefail

SUITE=noble
MIRROR="${NARF_RUST_MIRROR:-http://archive.ubuntu.com/ubuntu}"
TRIPLE=x86_64-unknown-linux-gnu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
OUT="$ROOT/target/narf-rust-vblk.img"

if [ "$(id -u)" -ne 0 ]; then
  # rustup belongs to the caller, so ask it before the change of user. In the
  # repository it answers for the pinned toolchain.
  SYSROOT=$(cd "$ROOT" && rustc --print sysroot)
  mkdir -p "$ROOT/target"
  exec sudo env NARF_RUST_MIRROR="$MIRROR" NARF_RUST_SYSROOT="$SYSROOT" "$0" "$@"
fi
SYSROOT="${NARF_RUST_SYSROOT:-$(cd "$ROOT" && rustc --print sysroot)}"

# Not in /tmp: debootstrap refuses a `nodev` tmpfs, as Ubuntu 26.04 has there.
mkdir -p "$ROOT/target"
WORK=$(mktemp -d -p "$ROOT/target")
trap 'rm -rf "$WORK"' EXIT
R="$WORK/root"

echo "rust-on-narf: installing Ubuntu $SUITE with gcc"
debootstrap --variant=minbase --include=gcc,libc6-dev "$SUITE" "$R" "$MIRROR" \
  > "$WORK/debootstrap.log" 2>&1 ||
  { tail -n 40 "$WORK/debootstrap.log" >&2; exit 1; }
# NARF binds its own /dev here. The rest is only weight in the image.
rm -rf "$R"/dev/* "$R"/var/cache/apt/* "$R"/var/lib/apt/lists/* \
  "$R"/usr/share/{doc,man,locale,info}/*

echo "rust-on-narf: adding the toolchain from $SYSROOT"
# Left out: the parts of clippy, rustfmt, rust-src and llvm-tools (which has a
# second copy of libLLVM), the sanitizers' runtimes and the manuals.
mkdir -p "$R/opt/rust/bin" "$R/opt/rust/lib/rustlib/$TRIPLE/bin"
cp -a "$SYSROOT"/bin/{cargo,rustc,rustdoc} "$R/opt/rust/bin/"
cp -a "$SYSROOT"/lib/*.so* "$R/opt/rust/lib/"
cp -a "$SYSROOT/lib/rustlib/$TRIPLE"/bin/{gcc-ld,rust-lld} \
  "$R/opt/rust/lib/rustlib/$TRIPLE/bin/"
mkdir "$R/opt/rust/lib/rustlib/$TRIPLE/lib"
cp -a "$SYSROOT/lib/rustlib/$TRIPLE"/lib/*.rlib \
  "$SYSROOT/lib/rustlib/$TRIPLE"/lib/libstd-*.so \
  "$R/opt/rust/lib/rustlib/$TRIPLE/lib/"
chown -R 0:0 "$R/opt/rust"

mkdir "$R/crate"
cp -r "$HERE/crate/." "$R/crate/"
install -m 0755 "$HERE/run.sh" "$R/"

echo "rust-on-narf: running run.sh in the image's tree on Linux"
# In mount and pid namespaces of its own, with the /proc, /dev and /tmp that
# `chroot_run` gives it on NARF.
unshare --mount --pid --fork --kill-child -- /bin/bash -euc '
  mount -t proc proc "$1/proc"
  mount --bind /dev "$1/dev"
  mount -t tmpfs -o mode=1777 tmpfs "$1/tmp"
  exec env -i PATH=/bin:/usr/bin:/sbin:/usr/sbin LD_LIBRARY_PATH=/usr/lib:/lib \
    chroot "$1" /bin/sh /run.sh
' -- "$R" | tee "$WORK/linux.log"
grep -qx RUST-ON-NARF-DONE "$WORK/linux.log"

echo "rust-on-narf: packing $OUT"
rm -f "$OUT"
mke2fs -q -t ext4 -b 4096 -d "$R" "$OUT" 2G
if [ -n "${SUDO_USER:-}" ]; then
  chown "$SUDO_USER" "$OUT"
fi
echo "rust-on-narf: built $OUT ($(du -h "$OUT" | cut -f1) used)"
