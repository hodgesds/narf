#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Build the guest's static BusyBox against musl from the published archive.
# Usage: busybox.sh SOURCES OUTPUT (needs musl-tools and linux-libc-dev)
set -eu
sources=$(realpath "$1")
output=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar xf "$sources/busybox-1.36.1.tar.bz2" -C "$work"
cd "$work/busybox-1.36.1"

# musl-gcc does not search the host's headers. Give it the kernel's only.
mkdir "$work/include"
ln -s /usr/include/linux /usr/include/mtd /usr/include/asm-generic "$work/include/"
ln -s "/usr/include/$(gcc -print-multiarch)/asm" "$work/include/asm"

make -s defconfig
# tc uses kernel interfaces that were removed from the headers.
sed -i -e 's/^# CONFIG_STATIC is not set/CONFIG_STATIC=y/' -e 's/^CONFIG_TC=y/# CONFIG_TC is not set/' \
    -e '/^CONFIG_FEATURE_TC_INGRESS/d' .config
# As in Debian's static BusyBox: the shell runs its own applets without an exec,
# which is slow in an emulator and needs no link for each applet.
sed -i -E 's/^# (CONFIG_FEATURE_PREFER_APPLETS|CONFIG_FEATURE_SH_STANDALONE) is not set/\1=y/' .config
yes '' | make -s oldconfig >/dev/null
for option in STATIC FEATURE_PREFER_APPLETS FEATURE_SH_STANDALONE; do
    grep -qx "CONFIG_$option=y" .config
done
KCONFIG_NOTIMESTAMP=1 make -s -j"$(nproc)" CC=musl-gcc \
    EXTRA_CFLAGS="-idirafter $work/include" busybox
cp busybox "$output/busybox"
cp .config "$output/busybox.config"
dpkg-query -W -f '${Version}' musl-dev >"$output/musl-version"
mkdir -p "$output/licenses/busybox" "$output/licenses/musl"
cp LICENSE "$output/licenses/busybox/GPL-2.0.txt"
cp /usr/share/doc/musl-dev/copyright "$output/licenses/musl/LICENSE.txt"
