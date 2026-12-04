#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
if [[ ${1:-} == --limine ]]; then
    exec packaging/test-secure-boot-limine.sh
fi
if [[ ${NARF_UEFI_SKIP_BASE_ISO_BOOT:-0} != 1 ]]; then
    cargo narf build efi-image --smoke
fi
exec python3 packaging/test-native-secure-boot.py "${NARF_NATIVE_EFI:-target/narf-x86_64-smoke.efi}"
