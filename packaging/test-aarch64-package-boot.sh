#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

set -euo pipefail

# End-to-end native aarch64 package path:
# AAVMF -> package-owned NARF EFI loader -> digest-bound packaged kernel.
root=$(git rev-parse --show-toplevel)
cd "$root"

if [[ ${NARF_UEFI_SKIP_BASE_ISO_BOOT:-0} != 1 ]]; then
    cargo narf build iso-boot --arch=aarch64
fi

for command_name in mformat mcopy qemu-system-aarch64 sfdisk; do
    command -v "$command_name" >/dev/null 2>&1 || {
        echo "aarch64 packaged UEFI boot test requires $command_name" >&2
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
    echo "aarch64 packaged UEFI boot test cannot find AAVMF; set AAVMF_CODE" >&2
    exit 1
}

loader=$root/target/narf-uefi-aarch64/narf.efi
[[ -f $loader ]] || {
    echo "aarch64 packaged UEFI boot test requires the preceding iso-boot artifacts" >&2
    exit 1
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/narf-package-aarch64-uefi.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# The machine this test boots, shared by the device-tree dump below and
# boot_image(), so the tree's /memory and /cpus always describe it. The
# tree `cargo narf build iso-boot` leaves in target/ is named after the
# guest size it was dumped for (target/qemu-virt-1024M.dtb under CI's
# NARF_QEMU_MEM_MB), not this test's 512 MiB, so dump our own.
# NARF_AARCH64_ACPI=1 boots the ACPI variant (#3222 P6): with
# acpi=on, AAVMF publishes ACPI tables and no DTB configuration
# table at all (ACPI and DT are mutually exclusive on
# ArmVirtQemu), so the loader synthesizes the minimal DTB the
# kernel entry ABI requires and the boot must consume ACPI
# live — MADT GIC probe, GICC SMP discovery, FADT PSCI conduit,
# AML namespace — asserted on the log below. The default leg
# stays acpi=off, the DT-only coverage.
acpi_mode=${NARF_AARCH64_ACPI:-0}
if [[ $acpi_mode == 1 ]]; then
    machine="virt,gic-version=3,mte=on,highmem-ecam=off,acpi=on"
else
    machine="virt,gic-version=3,mte=on,highmem-ecam=off,acpi=off"
fi
dtb=$tmp/qemu-virt.dtb
qemu-system-aarch64 \
    -machine "$machine,dumpdtb=$dtb" \
    -cpu max \
    -smp 2 \
    -m 512M \
    -display none \
    -no-reboot >/dev/null 2>&1 || true
[[ -s $dtb ]] || {
    echo "aarch64 packaged UEFI boot test could not dump the QEMU virt device tree" >&2
    exit 1
}

packaging/build-release.sh \
    --version 0.0.0-aarch64-uefi-test \
    --arch aarch64 \
    --skip-build \
    --formats tar \
    --uefi-loader "$loader" \
    --output "$tmp/packages"

mkdir -p "$tmp/tree" "$tmp/esp/EFI/BOOT"
tar -xzf "$tmp/packages/narf-0.0.0-aarch64-uefi-test-aarch64.tar.gz" -C "$tmp/tree"
NARF_UEFI_SOURCE_DIR="$tmp/tree/usr/lib/narf/uefi" \
NARF_UEFI_STATE_DIR="$tmp/state" \
NARF_UEFI_ALLOW_NON_ESP=1 \
    "$tmp/tree/usr/bin/narf-uefi" install \
    --esp "$tmp/esp" --no-manager-hooks --quiet
cp "$tmp/esp/EFI/NARF/narf.efi" "$tmp/esp/EFI/BOOT/BOOTAA64.EFI"

# Size the ESP from what goes on it: the debug smoke loader embeds the whole
# kernel and has outgrown a fixed 160 MiB image ("Disk full" from mcopy).
# Content plus a quarter and 32 MiB for FAT tables and cluster slack, never
# below the old 160 MiB. The image adds 1 MiB in front of the partition and
# 1 MiB behind it for the backup GPT.
esp_kib=$(du -sk --apparent-size "$tmp/esp" | cut -f1)
esp_mib=$((esp_kib * 5 / 4 / 1024 + 32))
if ((esp_mib < 160)); then
    esp_mib=160
fi
esp_sectors=$((esp_mib * 2048))
truncate -s "$((esp_mib + 2))M" "$tmp/esp.img"
sfdisk "$tmp/esp.img" >/dev/null <<EOF
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=$esp_sectors, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
EOF
mformat -i "$tmp/esp.img@@1048576" -T "$esp_sectors" -F -v NARF_AA64 ::
mcopy -s -i "$tmp/esp.img@@1048576" "$tmp/esp/EFI" ::/
mcopy -s -i "$tmp/esp.img@@1048576" "$tmp/esp/loader" ::/

# Boot the firmware on a named CPU model, as `cargo narf build iso-boot`
# does, not `-cpu max`: AAVMF from edk2 stable202508 through stable202602
# (Ubuntu ships 2025.11) faults on its first instruction after the banner
# when the guest CPU exposes LPA2 under TCG and spins forever before the
# loader runs (tianocore/edk2#11962). The device-tree dump above keeps
# `-cpu max`, like iso-boot's, because it boots no firmware.
boot_image() {
    local image=$1 log=$2 timeout_secs=$3
    timeout "$timeout_secs" qemu-system-aarch64 \
        -machine "$machine,dtb=$dtb" \
        -cpu neoverse-n2 \
        -smp 2 \
        -m 512M \
        -bios "$aavmf" \
        -drive "if=none,id=esp,format=raw,readonly=on,file=$image" \
        -device virtio-blk-pci,drive=esp,disable-legacy=on,disable-modern=off \
        -serial stdio \
        -display none \
        -no-reboot \
        -semihosting \
        >"$log" 2>&1
}

if ! boot_image "$tmp/esp.img" "$tmp/positive.log" \
    "${XTASK_BOOT_SMOKE_TIMEOUT_SECS:-180}" ||
    ! grep -Fq 'boot-smoke: clean exit' "$tmp/positive.log" ||
    grep -Eq '\*\*\* KERNEL PANIC \*\*\*|panicked at|double fault|kernel page fault' "$tmp/positive.log"
then
    tail -200 "$tmp/positive.log" >&2
    echo "packaged aarch64 UEFI boot failed" >&2
    exit 1
fi

if [[ $acpi_mode == 1 ]]; then
    # ACPI-preferred consumption, each line a live consumer (#3222):
    # early MADT discovery, GIC probed from ACPI, SMP from GICC,
    # PSCI conduit from FADT, AML namespace built from DSDT.
    for marker in \
        'acpi: early MADT GIC discovery' \
        'gic: V3 enabled' \
        'Acpi), timer PPI' \
        'smp: 2 CPU(s) advertised (source: ACPI GICC)' \
        'psci: conduit=' \
        'method=Acpi' \
        'aml: namespace built'
    do
        if ! grep -Fq "$marker" "$tmp/positive.log"; then
            tail -200 "$tmp/positive.log" >&2
            echo "aarch64 ACPI boot missing consumption marker: $marker" >&2
            exit 1
        fi
    done
    echo "packaged aarch64 UEFI ACPI boot passed (ACPI-preferred consumption verified)"
    exit 0
fi

cp "$tmp/esp.img" "$tmp/tampered.img"
cp "$tmp/esp/EFI/NARF/narf-frame" "$tmp/tampered-kernel"
printf x >>"$tmp/tampered-kernel"
mcopy -o -i "$tmp/tampered.img@@1048576" "$tmp/tampered-kernel" \
    ::/EFI/NARF/narf-frame
set +e
boot_image "$tmp/tampered.img" "$tmp/tampered.log" 20
tampered_status=$?
set -e
if [[ $tampered_status -eq 0 ]] || grep -Fq 'boot-smoke: clean exit' "$tmp/tampered.log"; then
    tail -200 "$tmp/tampered.log" >&2
    echo "aarch64 UEFI loader accepted a tampered packaged kernel" >&2
    exit 1
fi

echo "packaged aarch64 UEFI boot passed and rejected a tampered kernel"
