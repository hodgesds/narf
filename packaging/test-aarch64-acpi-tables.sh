#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Firmware-side ACPI table census for QEMU `virt` + AAVMF (aarch64):
# boots AAVMF with acpi=on and NO kernel, drops to the UEFI shell,
# runs `acpiview` from startup.nsh, and checks the published table
# list. Exists for the aarch64 ACPI boot programme (issue #3222, P0):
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

for command_name in mformat mcopy qemu-system-aarch64 sfdisk; do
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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/narf-aarch64-acpi-tables.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# startup.nsh: the UEFI shell runs it automatically from the first
# filesystem it finds (the ESP below is the only drive). `acpiview -l`
# lists every installed table; the per-table dumps give the P2 lane the
# field-level detail (GICC entries, GTDT timer GSIVs, SPCR base)
# without a second run. `reset -s` powers the guest off so QEMU exits
# promptly; if it does not, the timeout below still ends the run and
# the grep verdict below decides.
cat >"$tmp/startup.nsh" <<'EOF'
acpiview -l
acpiview -s APIC
acpiview -s GTDT
acpiview -s SPCR
acpiview -s PPTT
acpiview -s IORT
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
mcopy -i "$tmp/esp.img@@1048576" "$tmp/startup.nsh" ::/startup.nsh

# No `dtb=` here on purpose: with acpi=on and no DTB, QEMU hands
# EDK2 ACPI tables only, and the firmware boots its UEFI shell (no
# BOOTAA64.EFI exists on the ESP). The NARF loader is never involved.
timeout "${ACPI_TABLE_DUMP_TIMEOUT_SECS:-90}" qemu-system-aarch64 \
    -machine "virt,gic-version=3,mte=on,highmem-ecam=off,acpi=on" \
    -cpu neoverse-n2 \
    -smp 2 \
    -m 512M \
    -bios "$aavmf" \
    -drive "if=none,id=esp,format=raw,readonly=on,file=$tmp/esp.img" \
    -device virtio-blk-pci,drive=esp,disable-legacy=on,disable-modern=off \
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
    echo "aarch64 ACPI table dump is missing: ${missing[*]}" >&2
    exit 1
fi

echo "aarch64 ACPI tables present: ${expected[*]}"
