#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
# Links to all of BusyBox's programs. They are made here since NARF takes the
# symlinks of the boot archive for plain files.
/bin/busybox mount -t tmpfs tmpfs /run
/bin/busybox --install -s /run
export PATH=/run:/bin
/bin/busybox uname -a
export PS1='narf \w # '
exec /bin/busybox sh -i
