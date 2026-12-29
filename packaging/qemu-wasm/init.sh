#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

# The kernel has mounted /proc, /sys, /dev and /tmp by now.

# Links to all of BusyBox's programs, which BusyBox makes from its own list.
/bin/busybox mount -t tmpfs tmpfs /run
/bin/busybox --install -s /run
export PATH=/run:/bin
/bin/busybox uname -a
export PS1='narf \w # '
exec /bin/busybox sh -i
