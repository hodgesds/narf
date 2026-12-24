#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# Firmware-side ACPI table census for QEMU `virt` + AAVMF (aarch64):
# boots AAVMF with acpi=on and NO kernel, runs the in-tree
# narf-acpi-dump UEFI application from the ESP fallback path, and
# checks the published table list. Exists for the aarch64 ACPI boot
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
#
# History: this census originally ran `acpiview` from a UEFI shell
# startup.nsh. Ubuntu's AAVMF does not drop to a shell on its own
# (main run 49550215711: BDS failed the ESP, PXE burned the timeout),
# and shipping the packaged efi-shell-aa64 shell as BOOTAA64.EFI did
# not fix it either: `acpiview` is not part of any UEFI shell profile,
# so that shell answered every acpiview line with "not recognized"
# (main run 49724435291). narf-acpi-dump
# (build/uefi-loader/src/bin/narf-acpi-dump.rs) walks the EFI
# configuration table -> RSDP -> XSDT chain itself and prints one
# anchored `NARF_ACPI_TABLE <SIG> ... checksum=ok` line per table,
# which the verdict below greps for. Anchored lines cannot
# false-positive on echoed command text the way the old bare
# signature grep did (APIC/GTDT/... "passed" off the startup.nsh
# echo in run 49724435291 while no dump had run at all).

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

# Build the census application the same way cargo-narf builds the
# aarch64 UEFI loader (same manifest, target, and build-std flags),
# reusing the loader target directory the iso-boot step already
# populated in this job. ACPI_DUMP_EFI overrides with a prebuilt
# binary and skips the build.
dump_efi=${ACPI_DUMP_EFI:-}
if [[ -z $dump_efi ]]; then
    CARGO_TARGET_DIR="$root/target/uefi-loader" cargo build \
        --manifest-path build/uefi-loader/Cargo.toml \
        --bin narf-acpi-dump \
        --target aarch64-unknown-uefi \
        --release \
        -Zbuild-std=core,compiler_builtins,alloc \
        -Zbuild-std-features=compiler-builtins-mem
    dump_efi="$root/target/uefi-loader/aarch64-unknown-uefi/release/narf-acpi-dump.efi"
fi
[[ -f $dump_efi ]] || {
    echo "aarch64 ACPI table dump cannot find $dump_efi" >&2
    exit 1
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/narf-aarch64-acpi-tables.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# GPT ESP layout copied from packaging/test-aarch64-package-boot.sh.
# The census app is the removable-media fallback
# \EFI\BOOT\BOOTAA64.EFI, which is what BDS loads from the ESP misc
# device with `-bios` (no NVRAM vars, default BootOrder).
truncate -s 160M "$tmp/esp.img"
sfdisk "$tmp/esp.img" >/dev/null <<'EOF'
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=325599, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
EOF
mformat -i "$tmp/esp.img@@1048576" -T 325599 -F -v NARF_ACPI ::
mmd -i "$tmp/esp.img@@1048576" ::/EFI ::/EFI/BOOT
mcopy -i "$tmp/esp.img@@1048576" "$dump_efi" ::/EFI/BOOT/BOOTAA64.EFI

# No `dtb=` here on purpose: with acpi=on and no DTB, QEMU hands
# EDK2 ACPI tables only, and BDS loads the census app from the ESP
# fallback path above. The NARF loader is never involved. The app
# powers the guest off when done; the timeout is only a backstop.
# `-nic none`: the default virtio-net only adds PXE boot entries
# after the ESP; if the app ever fails to load, PXE would burn the
# whole timeout before the verdict. No ACPI table in the expected
# set depends on a NIC.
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
# Each table must appear as an anchored census line with a valid
# checksum — present-but-corrupt fails the same as absent.
expected=(RSDP XSDT FACP APIC GTDT MCFG SPCR PPTT IORT DBG2 DSDT)
missing=()
for table in "${expected[@]}"; do
    grep -Eq "^NARF_ACPI_TABLE $table .*checksum=ok([^a-z]|$)" \
        "$tmp/acpi-tables.log" || missing+=("$table")
done
if [[ ${#missing[@]} -ne 0 ]]; then
    tail -200 "$tmp/acpi-tables.log" >&2
    if ! grep -Fq NARF_ACPI_DUMP_START "$tmp/acpi-tables.log"; then
        echo "aarch64 ACPI table dump: narf-acpi-dump never ran" \
            "(see BdsDxe lines above)" >&2
    elif grep -Fq NARF_ACPI_DUMP_ERROR "$tmp/acpi-tables.log"; then
        echo "aarch64 ACPI table dump: census reported an error" \
            "(see NARF_ACPI_DUMP_ERROR above)" >&2
    fi
    echo "aarch64 ACPI table dump is missing: ${missing[*]}" >&2
    exit 1
fi

grep -E "^NARF_ACPI_TABLE " "$tmp/acpi-tables.log"
echo "aarch64 ACPI tables present: ${expected[*]}"
