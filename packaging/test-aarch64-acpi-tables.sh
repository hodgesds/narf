#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Firmware-side ACPI table census for QEMU `virt` + AAVMF (aarch64):
# boots AAVMF with acpi=on and NO kernel, runs the UEFI shell from
# the ESP fallback path, runs `acpiview` from startup.nsh, and checks
# the published table list. Exists for the aarch64 ACPI boot
# programme (issue #3222, P0):
# the P2 MADT/GTDT parsers must be designed against the tables this
# image actually publishes, not an assumed list.
#
# Deliberately kernel-free: #2099 faults in EDK2's exception handler
# in the NARF loader's post-ExitBootServices window, so no kernel-side
# verdict is reachable there. This job never loads the loader and never
# calls ExitBootServices — EDK2's DXE/BDS phase, which completes in
# every #2099 sighting, is all it needs. It also pins the `-cpu
# neoverse-n2` choice from the UEFI smoke: AAVMF builds from edk2
# stable202508 through stable202602 fault on their first instruction
# after the banner when the guest CPU exposes LPA2 under TCG
# (tianocore/edk2#11962, fixed upstream in edk2-stable202605).

set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

for command_name in mformat mcopy mmd qemu-system-aarch64 sfdisk; do
    command -v "$command_name" >/dev/null 2>&1 || {
        echo "aarch64 ACPI table dump requires $command_name" >&2
        exit 1
    }
done

aavmf=${AAVMF_CODE:-}
if [[ -z $aavmf ]]; then
    for candidate in \
        /usr/share/AAVMF/AAVMF_CODE.fd \
        /usr/share/AAVMF/AAVMF_CODE.ms.fd \
        /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
        /usr/share/qemu/edk2-aarch64-code.fd \
        /usr/share/edk2/aarch64/QEMU_EFI.fd \
        /usr/share/edk2-armvirt/aarch64/QEMU_EFI.fd
    do
        if [[ -f $candidate ]]; then
            aavmf=$candidate
            break
        fi
    done
fi
[[ -f $aavmf ]] || {
    echo "aarch64 ACPI table dump cannot find AAVMF; set AAVMF_CODE" >&2
    exit 1
}

# Ubuntu's AAVMF does NOT drop to a UEFI shell when no boot entry
# loads: with `-bios` (no NVRAM vars) the default BootOrder is the
# ESP misc device, then PXE. An ESP carrying only startup.nsh fails
# to load ("BdsDxe: failed to load Boot0002 ... Not Found"), PXE
# burns the rest of the timeout, and acpiview never runs — every
# expected table reports missing (main run 49550215711). Ship the
# shell binary itself on the ESP as the removable-media fallback
# \EFI\BOOT\BOOTAA64.EFI so BDS loads it from the misc device.
# Ubuntu/Debian package it as efi-shell-aa64 (same edk2 source as
# qemu-efi-aarch64); EFI_SHELL_AA64 overrides the search.
shell=${EFI_SHELL_AA64:-}
if [[ -z $shell ]]; then
    for candidate in \
        /usr/share/efi-shell-aa64/shellaa64.efi \
        /usr/share/edk2-shell/shellaa64.efi \
        /usr/share/qemu/shellaa64.efi
    do
        if [[ -f $candidate ]]; then
            shell=$candidate
            break
        fi
    done
fi
[[ -f $shell ]] || {
    echo "aarch64 ACPI table dump cannot find shellaa64.efi" \
        "(install efi-shell-aa64 or set EFI_SHELL_AA64)" >&2
    exit 1
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/narf-aarch64-acpi-tables.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# startup.nsh: the UEFI shell runs it automatically at startup.
# Which directory it searches first depends on how the shell was
# launched (ESP root vs \EFI\BOOT), so copies land in both below.
# `acpiview -l` lists every installed table and bare `acpiview`
# dumps them all (RSDP/XSDT headers included); the per-table dumps
# give the P2 lane the field-level detail (GICC entries, GTDT timer
# GSIVs, SPCR base) without a second run. `reset -s` powers the
# guest off so QEMU exits promptly; if it does not, the timeout
# below still ends the run and the grep verdict below decides.
cat >"$tmp/startup.nsh" <<'EOF'
echo NARF_ACPI_DUMP_START
acpiview -l
acpiview
acpiview -s APIC
acpiview -s GTDT
acpiview -s SPCR
acpiview -s PPTT
acpiview -s IORT
echo NARF_ACPI_DUMP_DONE
reset -s
EOF

# GPT ESP layout copied from packaging/test-aarch64-package-boot.sh.
truncate -s 160M "$tmp/esp.img"
sfdisk "$tmp/esp.img" >/dev/null <<'EOF'
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=325599, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
EOF
mformat -i "$tmp/esp.img@@1048576" -T 325599 -F -v NARF_ACPI ::
mmd -i "$tmp/esp.img@@1048576" ::/EFI ::/EFI/BOOT
mcopy -i "$tmp/esp.img@@1048576" "$shell" ::/EFI/BOOT/BOOTAA64.EFI
mcopy -i "$tmp/esp.img@@1048576" "$tmp/startup.nsh" ::/startup.nsh
mcopy -i "$tmp/esp.img@@1048576" "$tmp/startup.nsh" ::/EFI/BOOT/startup.nsh

# No `dtb=` here on purpose: with acpi=on and no DTB, QEMU hands
# EDK2 ACPI tables only, and BDS loads the shell from the ESP
# fallback path above. The NARF loader is never involved.
# `-nic none`: the default virtio-net only adds PXE boot entries
# after the ESP; if the shell ever fails to load, PXE would burn
# the whole timeout before the grep verdict. No ACPI table in the
# expected set depends on a NIC.
timeout "${ACPI_TABLE_DUMP_TIMEOUT_SECS:-90}" qemu-system-aarch64 \
    -machine "virt,gic-version=3,mte=on,highmem-ecam=off,acpi=on" \
    -cpu neoverse-n2 \
    -smp 2 \
    -m 512M \
    -bios "$aavmf" \
    -drive "if=none,id=esp,format=raw,readonly=on,file=$tmp/esp.img" \
    -device virtio-blk-pci,drive=esp,disable-legacy=on,disable-modern=off \
    -nic none \
    -serial stdio \
    -display none \
    -no-reboot \
    >"$tmp/acpi-tables.log" 2>&1 || true

# Expected table set for QEMU 8.2 `virt` + AAVMF 2025.11, from the P0
# source census (QEMU hw/arm/virt-acpi-build.c @ v8.2.0, EDK2
# stable202511 ArmVirtQemu): RSDP (rev 2, XSDT only — no RSDT),
# XSDT, FACP, APIC (MADT), GTDT, MCFG, SPCR, PPTT, IORT, DBG2, DSDT.
# Absent by construction: FACS (QEMU builds none for ARM virt),
# SRAT/SLIT/HMAT (no NUMA), HEST (no RAS/GED), TPM2 (no TPM),
# VIOT (no virtio-iommu), CEDT/NFIT (no CXL/NVDIMM), WDAT (no SBSA
# watchdog device).
expected=(RSDP XSDT FACP APIC GTDT MCFG SPCR PPTT IORT DBG2 DSDT)
missing=()
for table in "${expected[@]}"; do
    grep -Fq "$table" "$tmp/acpi-tables.log" || missing+=("$table")
done
if [[ ${#missing[@]} -ne 0 ]]; then
    tail -200 "$tmp/acpi-tables.log" >&2
    if ! grep -Fq NARF_ACPI_DUMP_START "$tmp/acpi-tables.log"; then
        echo "aarch64 ACPI table dump: UEFI shell/startup.nsh never" \
            "ran (see BdsDxe lines above)" >&2
    fi
    echo "aarch64 ACPI table dump is missing: ${missing[*]}" >&2
    exit 1
fi

echo "aarch64 ACPI tables present: ${expected[*]}"
