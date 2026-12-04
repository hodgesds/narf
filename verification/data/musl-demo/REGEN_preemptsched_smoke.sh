#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

musl-gcc -O2 -Wall -fPIE -pie -mcmodel=large preemptsched_smoke_x86_64.c -o preemptsched_smoke_x86_64
