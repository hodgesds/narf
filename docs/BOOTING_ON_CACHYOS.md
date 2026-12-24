# Booting NARF from CachyOS

## TLDR

The fastest path to a NARF boot on an x86_64 CachyOS machine:

```sh
# 1. From a NARF checkout, run the host tests, then boot under QEMU:
cargo narf test host-test
cargo narf run run --arch=x86_64

# 2. For hardware, build the ISO and write it to a spare USB stick
#    (check lsblk first; disk-write is destructive):
cargo narf build image --arch=x86_64
sudo cargo narf disk disk-write --device=/dev/sdX

# 3. One-shot graphical boot: build one EFI image and boot it once —
#    nothing is installed. The pattern is the same for any GPU: import
#    that GPU's firmware, build the image with its firmware globs and
#    systemd.unit=graphical.target, then boot the EFI file. (The command
#    line is baked in at build time; a different one means rebuilding
#    the image. See [Finding your GPU's firmware](#finding-your-gpus-firmware)
#    for where the firmware comes from and where the boot looks for it.)
#    HawkPoint (AMD Phoenix/HawkPoint-class iGPU, LUKS root — replace
#    <LUKS_UUID> with the container's UUID):
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor amdgpu
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor ath11k
cargo narf build efi-image --arch=x86_64 \
  --output target/narf-desktop.efi \
  --initramfs-firmware 'amdgpu/psp_13_0_4_*' \
  --initramfs-firmware 'amdgpu/gc_11_0_1_*' \
  --initramfs-firmware 'amdgpu/sdma_6_0_1.bin' \
  --initramfs-firmware 'amdgpu/vcn_4_0_2.bin' \
  --initramfs-firmware 'amdgpu/dcn_3_1_4_dmcub.bin' \
  --initramfs-firmware 'ath11k/WCN6855/hw2.1/*' \
  --cmdline "narf.disks=root-rw root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 \
amdgpu.rdna2_accel=1 systemd.unit=graphical.target"
#    Tiger Lake (Intel Gen12, LUKS root — same <LUKS_UUID> replacement):
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor i915
cargo narf build efi-image --arch=x86_64 \
  --output target/narf-desktop-intel.efi \
  --initramfs-firmware 'i915/tgl_guc_70.bin' \
  --initramfs-firmware 'i915/tgl_dmc_ver2_12.bin' \
  --cmdline "narf.disks=root-rw root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 \
systemd.unit=graphical.target"
```

Outcome: QEMU reaches a NARF login; the USB stick boots the machine to a
NARF console without touching the installed system. Either EFI image
boots to a Plasma login — see [One-shot graphical
boot](#one-shot-graphical-boot) for the details and first-trial advice.
Keep `linux-cachyos`
installed and selected by default. To boot the installed CachyOS root
instead, read [Booting the installed root](#booting-the-installed-root)
and run `cargo narf smoke cachyos-gate` first. For a permanent install
rather than a one-shot boot, see [Native package](#native-package):
the installed config is remembered for upgrades.

Two things to know before you start:

- The kernel command line is baked into the EFI image at build time.
  Bootloader or boot-manager options do not override it: to change the
  command line, rebuild the image and replace the EFI file. (See
  [NATIVE_UEFI.md](NATIVE_UEFI.md).)
- No tagged NARF release exists yet, so there is no release package to
  download. Build the package locally as described in
  [Native package](#native-package).

## What works

| Goal | Status |
| --- | --- |
| Build and boot NARF under QEMU on a CachyOS host | Supported |
| Boot the NARF ISO or a NARF USB image on a spare machine | Supported in QEMU; hardware coverage varies |
| Install the native Arch package on a legacy-BIOS GRUB system | Implemented; GRUB searches for the kernel on either common `/boot` layout |
| Install the native Arch package on a UEFI GRUB system | Implemented through a package-owned Limine EFI payload |
| Boot the installed CachyOS root to a console login | Experimental: `narf.disks=root-ro` / `root-rw` (see below); run `cachyos-gate` first |
| Boot an encrypted CachyOS root | Implemented in QEMU (`cachyos-root-smoke --luks`); hardware validation pending; not through the native package entry |
| Plasma desktop on the native AMDGPU path | Native desktop checkpoint reached 2026-12-04; broader desktop qualification remains open |
| CachyOS Limine, systemd-boot, or rEFInd | Implemented through native registration, BLS, or EFI discovery |
| Signed native package with Secure Boot enabled | Implemented; enforcement is OVMF-gated, physical firmware validation pending |
| Loadable kernel modules (`.ko`) in a release build | Implemented in the v7.0.0 release build: an 18-module set ships in the x86_64 initramfs (autoloaded), in packages under `/usr/lib/narf/modules/<version>/`, and as release assets; aarch64 ships via packages and assets only. No release has been published yet, so the first tagged release is the end-to-end test. |

In this guide, **supported** means the exact workflow has a repeatable
end-to-end acceptance test. **Implemented** means the relevant code exists
and has narrower tests; it does not imply that a particular physical
machine has passed. **Experimental** means the path is useful for
development but still has an important integration or hardware-validation
gap. A driver being present in the source tree does not mean every device
ID, firmware revision, and laptop wiring has passed on real hardware.

CachyOS currently offers GRUB, Limine, systemd-boot, and rEFInd. NARF's
native package installs an isolated Limine application, kernel, and
configuration under `/EFI/NARF` on the ESP. UEFI GRUB chainloads it,
systemd-boot uses its Boot Loader Specification entry, rEFInd discovers
it, and CachyOS Limine is registered through `limine-entry-tool`.
Legacy-BIOS GRUB loads the Multiboot2 kernel directly. See the CachyOS
[boot-manager overview](https://wiki.cachyos.org/installation/boot_managers/)
before changing an installed machine.

## Safety checklist

Before a bare-metal test:

1. Keep `linux-cachyos` installed and configured as the default entry.
2. Have a CachyOS live USB or another known-good recovery path.
3. Back up important data. Do not use an experimental kernel boot as a
   backup test.
4. For unsigned release media, disable Secure Boot for the NARF attempt.
   For a native package, either do that or sign its bound loader with the
   machine's existing enrolled `sbctl` policy as described below.
5. Start with QEMU, then a dedicated NARF USB, and only then add a native
   boot entry.

Confirm the machine and boot layout without changing anything:

```sh
uname -m
if test -d /sys/firmware/efi; then echo UEFI; else echo "legacy BIOS"; fi
findmnt /boot /boot/efi
test -f /boot/grub/grub.cfg && echo "GRUB configuration found"
sbctl status 2>/dev/null || true
```

The CachyOS native package path uses `x86_64`. It does not change UEFI
NVRAM, replace the active manager, or make NARF the default.

## Prerequisites

Install the build and virtualization prerequisites listed in
[Running on Linux](RUNNING_ON_LINUX.md). On CachyOS these are available
through `pacman`; package names can change, but the required tools include
the base build toolchain, Rustup, QEMU x86_64, `libisoburn`/`xorriso`,
`mtools`, OVMF, and GRUB utilities.

## First test: QEMU

From a NARF checkout:

```sh
cargo narf test host-test
cargo narf run run --arch=x86_64
cargo narf test boot-smoke --arch=x86_64
cargo narf test test --arch=x86_64
```

The first Rust command installs the repository-pinned toolchain through
Rustup when it is not already present. `/dev/kvm` is used automatically
when the current user can access it; otherwise QEMU falls back to slower
software emulation.

Exercise the same x86_64 UEFI/Limine image layout used for release media:

```sh
cargo narf build iso-boot --arch=x86_64
```

This is the most useful first compatibility report because failure leaves
the host boot configuration untouched. When reporting a problem, include
the QEMU command, serial log, CPU model, and the final test summary.

Before testing networking on hardware, run both end-to-end virtual paths:

```sh
cargo narf smoke net-smoke --arch=x86_64
cargo narf smoke e1000-module-net-smoke --arch=x86_64
```

Both require successful host-to-guest TCP and UDP exchanges plus a guest
DNS lookup. The second additionally proves that the e1000 driver was
built, ABI-stamped, loaded before PCI probing, and used as the exclusive
owner of the emulated NIC.

## Standalone ISO or USB test

Build the release image:

```sh
cargo narf build image --arch=x86_64
sha256sum target/narf-x86_64.iso
```

The ISO boots through Limine's removable-media UEFI path and requires
Secure Boot to be disabled. It is independent of the boot manager
installed by CachyOS.

For a dedicated USB device, first identify the exact target:

```sh
lsblk -o NAME,SIZE,MODEL,TRAN,MOUNTPOINTS
```

Then write it with the guarded cargo narf command:

```sh
sudo cargo narf disk disk-write --device=/dev/sdX
sync
sudo eject /dev/sdX
```

`disk-write` is destructive to the selected device and selects
USB-attached devices. Replace `/dev/sdX` only after checking its model
and size. Do not select the CachyOS system disk.

On first real-hardware attempts, capture the serial console if the
platform exposes one and record the exact CPU, motherboard/laptop,
storage controller, GPU, network adapter, and boot result. A successful
QEMU boot does not imply every physical driver is ready.

### Disposable partitioned ext4 USB

After the live ISO boots, the next storage test is a dedicated partitioned
USB. This exercises GPT discovery, a FAT32 ESP, root-device selection,
and an ext4 root without touching the CachyOS disk:

```sh
cargo narf build image --arch=x86_64
cargo narf disk disk-write-partitioned \
  --device=/dev/sdX \
  --root-fs=ext4 \
  --root-label=NARF_ROOT
```

The second command displays the target and asks for confirmation before
using `sudo` to repartition it. It destroys every existing partition and
byte of data on the selected USB device. Check its transport, model, and
size with `lsblk` immediately before answering the prompt.

This creates a NARF development root containing the in-tree init and
shell; it does not copy or convert the installed CachyOS system. ext4 is
the default because it is the most exercised persistent-root path. Use
this only after the non-partitioned ISO has established that the machine
reaches NARF at all.

### Boot image with persistent logging

A USB image can retain the kernel log for inspection after returning to
CachyOS:

```sh
cargo narf disk usb-image
# Add --initramfs-firmware "<device-firmware-pattern>" for each needed family.
```

The output is `target/narf-x86_64-usb.img`. It contains the loader,
kernel, initramfs and `/NARFLOG.ID`. The generated command line includes
`narf.disks=boot-only`, a random `narf.bootlog` token and
`log_buf_len=8M`. The kernel writes its log only to the matching
removable log partition. `--no-bootlog` disables this; `--qemu`
rehearses the image with disposable internal-disk decoys.

Write it to a dedicated USB device:

```sh
lsblk -o NAME,SIZE,MODEL,TRAN,MOUNTPOINTS
cargo narf disk disk-write --iso target/narf-x86_64-usb.img --device /dev/sdX
```

After the attempt, inspect the saved log under CachyOS.

#### Internal-disk safety (`narf.disks=boot-only`)

`cargo narf disk usb-image` puts `narf.disks=boot-only` on the command
line (`--allow-all-disks` leaves it off; never use that on a machine
whose disks hold data you want to keep). With it:

- Every block device is read-only until it is identified as the stick.
  The block registry wraps each disk and partition in a guard that
  passes reads and refuses writes.
- Only the stick becomes writable: a USB mass-storage FAT volume whose
  `/NARFLOG.ID` matches the `narf.bootlog=` token is identified, and
  from then on that stick's partitions are writable, and nothing else
  is. With `narf.bootlog=off`, or a `--no-bootlog` image, nothing is
  ever identified, so every disk stays read-only, the stick included.
- No automatic mount of anything else: root mounting, the ESP mount,
  and data-partition mounts are all skipped for unidentified disks.
- A misspelled `narf.disks=` value fails closed to `boot-only`.
  Removing the argument removes the guarantee.
- The guarantee is about disks. A panic still saves the end of the log in the
  machine's EFI variables, as Linux does. Boot with
  `efi_pstore.pstore_disable=1`, or with `narf.disks=root-ro`, to write none.
  [Reading a saved panic](REPORTING_BUGS.md#reading-a-saved-panic) says how to
  read and delete what was saved.

The guarantee covers what NARF does after the kernel starts; the UEFI
firmware and Limine run first and are outside it. It is validated in
QEMU (block-layer model tests, two-controller NVMe model and QEMU runs,
ext and btrfs read-only mount tests, and the `usb-image --qemu` decoy
hashes). It has not been validated on hardware. Identify disks by
filesystem UUID or PARTUUID, not by device name: names shift when
enumeration changes.

## Native package

No tagged release exists yet, so build the package locally. Use your own
version string in place of `<version>` below.

```sh
cargo install --path build/cargo-narf
cargo narf pkg detect
cargo narf pkg install --version <version> \
  --limine-efi /usr/share/limine/BOOTX64.EFI \
  --dry-run
cargo narf pkg install --version <version> \
  --limine-efi /usr/share/limine/BOOTX64.EFI
```

Use the path from CachyOS's `limine` package. If the machine does not use
Limine as its primary manager, installing that package supplies build
input; it does not by itself change the active boot manager or firmware
default.

The package installs `/boot/narf-kernel-<version>`, the package-owned
UEFI source payload under `/usr/lib/narf/uefi`, the `narf-uefi`
administrator tool, and `/etc/grub.d/42_narf`. When a FAT ESP is mounted
at `/efi`, `/boot`, or `/boot/efi`, its package hook also installs:

```text
/EFI/NARF/narf.efi
/EFI/NARF/narf-frame
/EFI/NARF/limine.conf
/boot/limine/limine.conf
/loader/entries/narf.conf
```

These are ESP-relative paths. The `/boot/limine/limine.conf` copy is a
marked GRUB-chainload fallback. The installer does not overwrite an
unrelated file at that path, and it skips that fallback when another
Limine EFI application is already present, then reports a warning.

It does not replace or remove any CachyOS kernel, write UEFI NVRAM
variables, or change the default entry.

Before rebooting, verify the package and ESP payload:

```sh
pacman -Ql narf-kernel
grub-file --is-x86-multiboot2 /boot/narf-kernel-<version>
sudo narf-uefi status
```

If CachyOS already manages an enrolled Secure Boot policy with `sbctl`,
sign the NARF loader after package installation. This explicit choice
persists and future package upgrades re-sign the replacement loader:

```sh
sudo sbctl status
sudo narf-uefi install --sign-with-sbctl
sudo narf-uefi status
sudo sbctl verify /boot/EFI/NARF/narf.efi
```

Adjust the final path to the actual ESP mount point. Do not create or
enroll keys solely for this test without first accounting for CachyOS,
Windows, firmware updates, and option ROM trust. NARF never changes PK,
KEK, `db`, MOK, or the firmware Secure Boot setting. See
[UEFI Secure Boot](SECURE_BOOT.md) for the trust-chain and recovery
model.

If `status` says no ESP is mounted, identify and mount the actual ESP,
then install explicitly. Do not substitute the root or data partition:

```sh
findmnt -t vfat
sudo narf-uefi install --esp /boot
sudo narf-uefi status --esp /boot
```

Replace `/boot` with the mount point reported on the machine. On UEFI
GRUB, the generated entry searches for the recorded ESP filesystem UUID,
so another disk or USB with an older `/EFI/NARF/narf.efi` cannot take
precedence. Regenerate `/boot/grub/grub.cfg` after a manual install and
verify that the NARF entry contains `chainloader`:

```sh
sudo grub-mkconfig -o /boot/grub/grub.cfg
grep -n -A12 -B1 "NARF <version>" /boot/grub/grub.cfg
```

On legacy BIOS the same generator searches first for
`/narf-kernel-<version>` and then `/boot/narf-kernel-<version>`,
selecting the filesystem that actually owns the file before issuing
`multiboot2`.

No manual menu edit is needed for systemd-boot: it reads
`/loader/entries/narf.conf`. rEFInd discovers `/EFI/NARF/narf.efi`. On
a CachyOS Limine installation, the hook asks `limine-entry-tool` to
register the same EFI application; if the tool reports a warning,
reinstall it explicitly with `narf-uefi install` after confirming the
ESP and active manager.

For an existing hardware-test Limine menu that directly loads
`boot():/boot/narf-frame`, adopt that config so the package also updates
the kernel the menu actually selects:

```sh
sudo narf-uefi install --esp /boot/efi \
  --limine-config /boot/efi/boot/limine/limine.conf
sudo narf-uefi status --esp /boot/efi
```

Use the actual ESP and config path. The config must contain exactly one
NARF Multiboot2 entry. Its command line, writable-root policy, graphical
target, and firmware modules remain intact. The selected kernel must
report `host Limine kernel matches package: yes` before rebooting. The
adopted config is remembered for future package upgrades.

When building a package for an installed-root Plasma test, first build
the production systemd kernel, then package that exact artifact with
`--skip-build`:

```sh
cargo narf build build --arch=x86_64 \
  --features boot-init,cgroup-all,container,firmware-allow-unsigned
cargo narf pkg package --version <version> --skip-build \
  --limine-efi /usr/share/limine/BOOTX64.EFI
```

`boot-init` enables `init=`; the cgroup and namespace features support
the distro's systemd services. Do not package the canonical artifact left
by a kernel-test run. The normal package build serves NARF's built-in
userspace and does not enable these installed-root features
automatically.

Installing a newer `narf-kernel` package upgrades the same package
name, removes the previous package-owned NARF image, and regenerates
GRUB. It does not retain an automatic older-NARF rollback entry. The
separately installed `linux-cachyos` package remains the recovery path
and should stay the default.

At the GRUB menu, leave CachyOS as the default and select the NARF
entry only for the test. The current entry boots NARF's built-in
userspace and does not need a CachyOS-generated initramfs.

To remove the package and regenerate GRUB entries:

```sh
sudo pacman -R narf-kernel
```

Package removal invokes `narf-uefi remove` and regenerates GRUB when
present. The ESP must be mounted during removal. If it is currently
unmounted, mount it and run
`sudo narf-uefi remove --esp <mount-point>` *before* `pacman -R`; the
package cannot clean an unmounted filesystem after its helper has been
removed.

## Pre-hardware validation gate

Run `cargo narf smoke cachyos-gate` before booting the installed CachyOS
root under NARF on the real machine, and again after every change to
storage, btrfs, the disk policy or the systemd path. It boots the same
`cargo narf build grub-image` bundle that goes on the host's ESP, against
disk images that have the host's shape, and prints one PASS/FAIL row per
check. It exits nonzero if any row fails. It never opens a host block
device. Everything it writes is a regular file under
`target/cachyos-gate/` (or `--work-dir`).

```sh
cargo narf smoke cachyos-gate                       # full matrix (Gates A/B)
cargo narf smoke cachyos-gate --cases ro,rw         # a subset, in matrix order
cargo narf smoke cachyos-gate --crash-runs 3 --cycles 3 --seed 42
cargo narf smoke cachyos-gate --skip-build --cases linux   # reuse the staged bundles
cargo narf smoke cachyos-gate --real-root <path-to-a-copy-of-the-host-root.img> \
  --work-dir <work-dir>                         # Gate C (see below)
```

The gate builds two bundles (`root-ro` and `root-rw`), boots them
through OVMF -> GRUB -> Limine -> NARF against a generated CachyOS root
image (GPT, ESP, btrfs with nodesize 16K, block-group tree,
free-space tree, no-holes, zstd, the seven `@` subvolumes, and the host's
fstab with image-only UUIDs), and drives each boot from the serial
console (`root` / `narf`, the image's test credentials).

| Row | Passes when |
| --- | --- |
| `topology` | Both bundles built; the root image's fsid and ESP serial differ from every host disk; its `/etc/fstab` names only the image's own btrfs and ESP UUIDs; no log tree. |
| `1 root-ro` | The getty login prompt is reached and the workload runs on the tmpfs overlay. Afterwards the SHA-256 of the whole root disk and of the decoy is unchanged, and so is the btrfs superblock generation. |
| `2 root-rw` | Login is reached with `/` mounted `rw`, and the workload and a clean `systemctl poweroff` complete. On the host, `btrfs check --readonly` and `btrfs check --readonly --check-data-csum` are clean, and `btrfs restore` yields exactly the expected files and content. `log_root` is 0. Every byte outside the btrfs partition (GPT, ESP, slack) and the whole decoy are unchanged. |
| `3 crash xN` | N times, QEMU is SIGKILLed at a uniformly random point of the workload. `btrfs check --readonly` must be clean after each kill. The next NARF root-rw boot must either mount `/` read-write (only allowed when `log_root` is 0), or refuse read-write with the `non-empty fsync log tree` reason while leaving the root partition's hash unchanged. |
| `4 cycles xN` | N consecutive root-rw boot -> workload -> poweroff cycles, each followed by the row 2 host checks. |
| `5 linux interop` | The host's own kernel boots the post-NARF image with systemd, mounts `/` rw, reads the files of the last NARF round, and runs the workload. `btrfs scrub start -B /` must find no errors, and the host checks must then be clean. NARF then boots the image root-rw again, reads the Linux-written files, writes a new round and powers off, and the host checks are clean again (round trip). |
| `boot chain` | Each NARF boot must show GRUB's `Booting 'NARF'` within 120 s, NARF's first console line within 180 s more, and its `disks: POLICY` line within 240 s after that. A boot that hangs before the kernel runs is killed and retried once; a second hang fails the row that was booting. |

The run ends with a table of one PASS/FAIL row per check, with the first
failure in each detail and the serial log's path, so a FAIL can be read
without rerunning. Full serial logs land under
`target/cachyos-gate/logs/`.

Do not boot the installed root on hardware until every row passes on the
current tree, first against the generated image (Gates A/B) and then
against a real copy of the host root (Gate C).

### Gate C: a real copy of the host root

Gate C runs the same matrix against a byte-level copy of the host's own
`@` (and optionally `@home`). Build the copy once, on a separate data
partition, giving it a new fsid, a new ESP serial, and an fstab that
names only those, so it can never be confused with the host root. Then,
unprivileged:

```sh
cargo narf smoke cachyos-gate --real-root <path-to-the-copy.img> \
  --work-dir <work-dir>
```

The gate refuses an image whose fsid or ESP serial matches a host disk,
or whose fstab names any other UUID. Expect a run to take hours for a
large root. Add `--in-place` to boot the given image itself and skip the
first copy; Gate C is then single-use until the copy is rebuilt.

## Booting the installed root

NARF can boot a supported installed CachyOS root, selected by its
filesystem UUID, with the installed systemd as PID 1, mount its fstab,
and reach a getty login on `tty1`. GRUB's default entry stays CachyOS.
NARF is a one-shot entry chosen from the boot menu, so rolling back
means rebooting and taking the default entry.

### Command lines

Find the current machine's values with `findmnt -no UUID /`,
`findmnt -no UUID /boot/efi` (or the actual ESP mount point), and
`findmnt -no FSROOT /`. Replace `<ROOT_UUID>` and `<ESP_UUID>` below.
The `subvol=/@` examples apply to a Btrfs `@` root; adapt or omit
`rootflags` for the actual layout. Firmware selections are optional and
must match the installed devices.

First trial, read-only:

```text
narf.disks=root-ro root=UUID=<ROOT_UUID> rootflags=subvol=/@ init=/usr/lib/systemd/systemd systemd.zram=0 systemd.unit=multi-user.target fsck.mode=skip
```

Read-write, after the root-ro trial worked:

```text
narf.disks=root-rw root=UUID=<ROOT_UUID> rootflags=subvol=/@ init=/usr/lib/systemd/systemd systemd.zram=0 systemd.unit=multi-user.target fsck.mode=skip
```

`cargo narf build grub-image --root-policy root-ro|root-rw --root-uuid <uuid>
--cmdline-extra "systemd.unit=multi-user.target fsck.mode=skip"` writes these
lines. Use `systemd.unit=multi-user.target` for the first trials: the host
defaults to `graphical.target`, and the KDE session is not part of this
recipe. `rootflags=subvol=@` (no slash) and `rootflags=subvolid=256`
are accepted too. `ro` / `rw` on the command line follow Linux: the last
one wins. Under `root-ro` the root is always read-only. Under `root-rw`
it is mounted writable unless the command line says `ro`.

Remember: the command line is baked into the image at build time.
Editing it at the boot menu does not change what the kernel receives;
rebuild the image to change it.

### What happens

- **Root.** `root=UUID=` is matched against the btrfs fsid of every
  partition, by identity and never by position. The matched partition
  is designated before the filesystem is built. Its `@` subvolume is
  then mounted, read-only under `root-ro`.
  - `root-ro`: systemd gets a writable tmpfs overlay over the
    read-only root. Everything it writes (journal, `/etc/machine-id`,
    `/var/lib`) lives in RAM and is gone at power-off. No byte reaches
    any disk.
  - `root-rw`: no overlay. `/` is the real `@` subvolume, written in
    place.
- **systemd runs in host mode, not container mode**
  (`systemd-detect-virt` prints the hypervisor or `none`), and its
  fstab units do the rest: `/home`, `/root`, `/srv`, `/var/cache`,
  `/var/tmp` and `/var/log` are btrfs subvolume mounts of the same
  filesystem. Under `root-ro` the kernel answers a writable mount of a
  read-only disk with `EROFS`, so `mount(8)` retries read-only, as for
  a write-protected disk on Linux. Under `root-rw` they are writable
  views of one shared btrfs instance.
  - `/boot/efi`: the ESP is checked by `fsck.vfat` and mounted writable
    under `root-rw` when verified, and read-only under `root-ro`.
  - `/tmp` is tmpfs.
- **udev.** udev sees the NVMe partitions, their filesystem UUIDs,
  input and DRM devices. `/dev/btrfs-control` answers udev's btrfs
  readiness check.
- **Logging.** journald logs to `/run/log/journal` under `root-ro`.
  Under `root-rw` it logs persistently to `/var/log/journal` (the
  `@log` subvolume).
- **Login.** getty@tty1 shows `<hostname> login:` on the framebuffer
  console. Log in with your normal user or root password (PAM, from the
  installed `/etc/shadow`). The USB keyboard is the input.
- **The boot stops visibly, never degrades.** A failed `root=` mount
  under either root policy prints `root-mount: narf.disks=... ROOT MOUNT
  FAILED: <reason>; NOT falling back`. It does not fall back to the
  initramfs or another disk.

### What fails, and why that is harmless

The QEMU acceptance run (`cargo narf smoke cachyos-root-smoke`, below)
boots a stock CachyOS `base` install. Under `root-ro` it reaches
`systemctl is-system-running` = `running` with no failed units. Expect
the host to add failures from the packages it has on top of `base`:

| Unit | When | Why | Effect |
| --- | --- | --- | --- |
| `systemd-sysusers`, `systemd-random-seed`, `ldconfig`, `systemd-update-done`, `systemd-journal-catalog-update` | `root-rw` only | First-boot or maintenance tasks that hit filesystem paths NARF does not yet cover | Each retries on the next boot. `/etc/ld.so.cache` and the random seed keep their previous contents. |
| `ananicy-cpp.service` | sometimes | it cannot create its cgroups (`Read-only file system`) | No automatic nice/ionice rules. |
| `dev-zram0.swap`, `systemd-zram-setup@zram0` | never generated | The root-policy command line carries `systemd.zram=0`, zram-generator's opt-out. NARF has `/dev/zram0` and `swapon(2)`, but the generator's units have not been tried on them yet; `--cmdline-extra systemd.zram=1` lets them in. NARF compresses with LZ4 only, so another `compression-algorithm` is refused. | No compressed swap by default. |
| `systemd-modules-load` messages | always | Linux `.ko` modules do not load under NARF (`Failed to find module`) | The unit succeeds; each module is skipped. |
| `[FAILED] Failed unmounting /root` at power-off | when a shell still has its cwd in `/root` | the unit-level unmount races the session's processes | systemd-shutdown unmounts it in its final pass, then remounts `/` read-only and syncs. |

Nothing here blocks `multi-user.target`. Under `root-rw` the system
reports `degraded`. KDE, NetworkManager, Wi-Fi, Bluetooth and sound are
not part of this recipe. Run `cargo narf smoke cachyos-gate` and check
`systemctl --failed` on the current tree before drawing conclusions
about any unit: the list above is a snapshot, not a contract.

Power-off is clean in both modes. `systemctl poweroff` runs:

1. systemd-shutdown remounts `/` read-only;
2. it syncs;
3. NARF flushes both NVMe controllers;
4. NARF completes `CC.SHN` (`nvme: nvme1: … CC.SHN normal shutdown: Complete`).

### Before a real root-rw boot

- Boot `root-ro` first and confirm the login prompt.
- Take a read-only snapshot on CachyOS:
  `sudo btrfs subvolume snapshot -r / /.snapshots/pre-narf`. Keep a backup of
  `/home`.
- In NARF, shut down cleanly (`systemctl poweroff`).
- Back on CachyOS, run `sudo btrfs scrub start -B /` and
  `sudo btrfs check --readonly` from a live medium if anything looks wrong.

### Rollback

GRUB's default entry is CachyOS, so a reboot without touching the menu
goes back to Linux. After a `root-ro` boot nothing needs undoing. After
a `root-rw` boot, a `btrfs subvolume snapshot` taken before is the
rollback point for the root filesystem. The verified ESP is also
writable; preserve the previous EFI image when updating it, since a
btrfs snapshot does not cover that FAT partition. Other data disks
remain protected.

### QEMU rehearsal (no root needed, no host disk touched)

```sh
cargo narf smoke cachyos-root-smoke          # root-ro, image SHA-256 must be unchanged
cargo narf smoke cachyos-root-smoke --rw     # root-rw on a scratch copy
cargo narf smoke cachyos-gate --cases ro,rw  # the same through OVMF -> GRUB -> Limine
```

`cachyos-root-smoke` builds `target/narf-cachyos-root.img` on first use.
The image has the host root's layout: a GPT ESP plus btrfs with nodesize
16K, block-group tree, free-space tree, no-holes, zstd and the seven `@`
subvolumes, and the host's fstab with image-only UUIDs. It is attached
behind a decoy disk as the second NVMe controller. The smoke then boots
the bare-metal command line, waits for the login prompt, logs in as
`root`/`narf` over the console, prints the failed units with their
journals, the fstab mounts and udev's view of the root, and checks the
decoy disk (and, under root-ro, the root image) is byte-identical.

```sh
cargo narf smoke cachyos-root-smoke --luks   # a LUKS1 + ext4 root layout, root-ro
```

boots the other installed layout from `target/narf-cachyos-luks.img`:
the same userspace on an ext4 root inside a LUKS1 container, with that
installer's crypttab and fstab and only the UUIDs changed. The command
line is the bare-metal one,
`narf.disks=root-ro root=UUID=<container> rd.luks.uuid=<container>
rd.luks.prompt=console`, and the passphrase is typed on the emulated
PS/2 keyboard. The smoke passes only if
`systemd-cryptsetup@luks-<uuid>.service` is active and its journal says
the volume is already active, udev created
`/dev/mapper/luks-<uuid>`, `/` is mounted from that name, the mounted
mapping refuses `dmsetup remove` with EBUSY, `systemctl --failed`
lists no unit, and the image is unchanged.

## Storage encryption and LUKS

NARF has a real encrypted-block implementation, but that does not yet
make an ordinary encrypted CachyOS installation bootable through the
native package entry. Use a one-shot EFI image with the passphrase
prompt instead.

| Capability | Current status |
| --- | --- |
| Open common LUKS1 volumes | Implemented for AES-XTS/`plain64` with bounded PBKDF2 profiles |
| Open common LUKS2 volumes | Implemented for one normal AES-XTS/`plain64` crypt segment with bounded PBKDF2 or Argon2i/Argon2id keyslots |
| Read and write the unlocked payload | Implemented; LUKS metadata itself is opened read-only |
| Supply a key from a measured NARF initramfs | Implemented with `rd.luks.key=/path` and optional `rd.luks.uuid=<uuid>` |
| Prompt interactively for a passphrase during boot | Implemented: `rd.luks.prompt=console` (built-in keyboard, US layout; serial too) or `rd.luks.prompt=serial`, with `rd.luks.uuid=<container-uuid>` |
| Format LUKS, edit keyslots, repair metadata, use integrity profiles, or resume reencryption | Not implemented |
| Unlock an installed CachyOS root from the current Arch package entry | Not integrated; use a native `efi-image` with the prompt (below) |

The keyfile path names a file *inside the staged NARF initramfs*, not a
path on the still-locked root filesystem. The current Arch package boots
built-in userspace and does not add the kernel arguments below.

An installed encrypted root is unlocked with the passphrase prompt.
Never use a keyfile for it: the image sits unencrypted on the ESP, so a
key inside it unlocks the disk for anyone who can read the ESP. Never
copy a production passphrase into a development image, and do not remove
encryption from the CachyOS installation to test NARF.

The prompt runs in the kernel while the root mounts, before PID 1. It
prints `LUKS <uuid> passphrase (no echo): ` and reads the built-in
keyboard (and the serial console, if there is one). Each keystroke goes
only to the prompt: not to the console, not to any `/dev/input/event*`
node. Enter submits, Backspace deletes a character, Ctrl-U clears the
line, and Escape or Ctrl-C gives up. A wrong passphrase prints `No key
available with this passphrase.` and asks again, up to `rd.luks.tries=`
times (default 3). Each attempt waits at most `rd.luks.timeout=`
seconds (default 90, at most 300). USB keyboards are best-effort at this
stage of boot; use the built-in one.

A read-only trial of a LUKS root (nothing on the disk is written;
systemd runs on a tmpfs overlay), chainloaded from GRUB like any native
image. Here `<LUKS_UUID>` is the container's own UUID, the one `lsblk
-f` shows for the `crypto_LUKS` partition. Under `root-ro` and
`root-rw`, `root=UUID=` names the container too, not the filesystem
inside it.

```sh
cargo narf build efi-image --output target/narf-root-ro.efi \
  --cmdline "narf.disks=root-ro root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 systemd.unit=multi-user.target"
```

`init=/usr/lib/systemd/systemd` on the command line selects the systemd
PID 1 kernel build, as `--root-policy` does for `grub-image`.

The unlocked root is what the CachyOS initrd would have left behind:
the device-mapper mapping `luks-<LUKS_UUID>` (`/dev/dm-0`), and `/` is
mounted from `/dev/mapper/luks-<LUKS_UUID>`.
`rd.luks.name=<LUKS_UUID>=<name>` gives it another name, as it does for
a systemd initrd; the name must be the one the installed `/etc/crypttab`
uses (the installer writes `luks-<LUKS_UUID>`). The installed system's
`systemd-cryptsetup@luks-<LUKS_UUID>.service` then reports `Volume
luks-<LUKS_UUID> already active.` and succeeds. NARF never removes the
mapping while the root is mounted: `cryptsetup close`, `dmsetup remove`
and `dmsetup suspend` on it fail with "Device or resource busy". The
crypttab keyfile is not used: the volume is already open.

#### An ext4 root, read-write

`narf.disks=root-rw` takes an ext4 root as well as a btrfs one, the
LUKS-unlocked root above included:

```sh
cargo narf build efi-image --output target/narf-root-rw.efi \
  --cmdline "narf.disks=root-rw root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 systemd.unit=multi-user.target"
```

- A root with a journal (the CachyOS default) writes metadata through
  it: each operation's changes commit together, every few seconds and
  at every `fsync`, and file data reaches the disk before the commit
  that references it (`data=ordered`). After a NARF crash, the next
  mount, NARF's or CachyOS's, replays the journal: the root comes back
  as of the last commit, with no full e2fsck.
- A root without a journal writes metadata in place; after a crash the
  next fsck runs a full check.
- The root mounts read-only instead, with the reason on the boot
  banner, when the filesystem has recorded errors or was not cleanly
  unmounted (run e2fsck), or has features NARF cannot write (quota,
  project, bigalloc, verity, legacy `gdt_csum`), or a default directory
  hash other than legacy, half-MD4 or TEA. A root with an incompat
  feature NARF cannot read (`meta_bg`, `inline_data`, `encrypt`,
  `casefold`, `largedir`, `ea_inode`, `mmp`) does not mount at all. A
  mkfs.ext4 default root (metadata_csum, 64bit, flex_bg, orphan_file,
  dir_nlink, huge_file) passes.
- **Before the first `root-rw` boot**, back up the root. Then boot the
  `root-ro` image above once, to prove the unlock and the mount with
  nothing written. Shut NARF down cleanly (`systemctl poweroff`). Back
  in CachyOS, `sudo dumpe2fs -h "$(findmnt -no SOURCE /)" | grep -i state`
  must say `clean`.

The exact accepted profiles and work limits are documented in the
[encrypted-block specification](../block/specification/encrypted.md).

## Filesystem status

CachyOS offers Btrfs, XFS, ext4, F2FS, and ZFS. Its default Btrfs layout
uses multiple subvolumes and Zstd compression. NARF's most supported and
recommended root filesystem for current installation experiments is
**ext4**.

| Filesystem | NARF status | CachyOS testing guidance |
| --- | --- | --- |
| ext4 | Read/write; the default and most exercised NARF partitioned-install path | Recommended for a disposable NARF root. Unsupported features, a dirty journal, or damaged metadata can still force read-only operation or rejection. |
| ext2/ext3 | Supported by the shared ext-family driver, with feature-dependent write limits | Useful for fixtures and simple images; prefer ext4 for a new test root. |
| Btrfs | Broad read/write, compression, subvolume, snapshot, multi-device, and checksum support exists | Do not point NARF at the production CachyOS root yet. The CachyOS `@` layout, fstab, boot orchestration, and distro-PID1 path lack an end-to-end acceptance gate. |
| FAT12/16/32 | Read/write | Suitable for EFI/removable-media data, not a CachyOS root filesystem. |
| exFAT | Mount, directory walk, and reads work; full VFS mutation is incomplete | Treat as read-mostly removable media, not a root filesystem. |
| SquashFS, ISO 9660, UDF, MINIX | Read-only implementations, with format-specific limits | Suitable only for supported image or media use cases. |
| XFS, F2FS, ZFS | No NARF filesystem driver | Unsupported. CachyOS's Linux ZFS module cannot be loaded by NARF. |

Filesystem support is not permission to experiment on the only copy of a
volume. Use a clone or a disposable image until the exact NARF driver,
mount options, userspace, and shutdown path have passed an end-to-end
test.

## Hardware examples

Examples by hardware class, grounded in what the tree's drivers support.
Match the exact device the machine has; a driver in the tree is not a
guarantee for a specific revision or laptop wiring. Keep a USB keyboard
and a wired Ethernet adapter attached for first boots, and capture the
serial console when the platform exposes one.

### One-shot graphical boot

One EFI image for a desktop with a LUKS-encrypted root and a Plasma
session, booted once — nothing is installed. The pattern is the same
for any GPU: import that GPU's firmware, build the image with its
firmware globs and `systemd.unit=graphical.target`, then boot the EFI
file. The command line is baked in at build time; a different one
means rebuilding the image. For a permanent install rather than a
one-shot boot, see [Native package](#native-package). For a first
trial, use `systemd.unit=multi-user.target` instead of
`graphical.target` and confirm the console login before the desktop.
Which firmware a GPU needs is listed in the tree, per driver — see
[Finding your GPU's firmware](#finding-your-gpus-firmware).

#### HawkPoint (AMD Phoenix/HawkPoint-class iGPU)

An AMD Phoenix/HawkPoint-class integrated GPU (GC 11.0.1, DCN 3.1.4,
PSP 13.0.4, SDMA 6.0.1, VCN 4.0.2). Native display is on by default
for Phoenix/HawkPoint (validated on a physical Radeon 780M,
2026-12-04). `amdgpu.phoenix_native_display=0` opts out: the boot
framebuffer keeps the display and the driver only attaches to the
display firmware the platform already runs.

```sh
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor amdgpu
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor ath11k
cargo narf build efi-image --arch=x86_64 \
  --output target/narf-desktop.efi \
  --initramfs-firmware 'amdgpu/psp_13_0_4_*' \
  --initramfs-firmware 'amdgpu/gc_11_0_1_*' \
  --initramfs-firmware 'amdgpu/sdma_6_0_1.bin' \
  --initramfs-firmware 'amdgpu/vcn_4_0_2.bin' \
  --initramfs-firmware 'amdgpu/dcn_3_1_4_dmcub.bin' \
  --initramfs-firmware 'ath11k/WCN6855/hw2.1/*' \
  --cmdline "narf.disks=root-rw root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 \
amdgpu.rdna2_accel=1 systemd.unit=graphical.target"
```

The five firmware patterns select the 13 files the driver lists for
this family (`PHOENIX_FW` in `drivers/gpu/src/amdgpu.rs`). The ath11k
pattern adds the four WCN6855 blobs; without it the card probes but
`amss.bin` is never ready, MHI bring-up fails, and no wifi interface
appears. With
acceleration enabled (the default), the handoff prepares the complete
set before uploading; `amdgpu.rdna2_accel=0` selects display-only
startup with TOC/DMCUB. A software renderer
(llvmpipe, softpipe or lavapipe) fails the desktop test: the
compositor must be using AMD/radeonsi with GPU jobs completing. See
[the GPU contract](../drivers/gpu/specification/spec.md#phoenix--hawkpoint-graphics-firmware).
The native desktop checkpoint (2026-12-04) requires the same.

To check graphics bring-up alone first, build a console-only image
with native display on (the default) and no desktop:

```sh
cargo narf build efi-image --arch=x86_64 \
  --output target/narf-gpu-test.efi \
  --cmdline 'console=tty0 narf.disks=boot-only amdgpu.rdna2_accel=1 narf.bootlog=<token> log_buf_len=8M' \
  --initramfs-firmware 'amdgpu/psp_13_0_4_*' \
  --initramfs-firmware 'amdgpu/gc_11_0_1_*' \
  --initramfs-firmware 'amdgpu/sdma_6_0_1.bin' \
  --initramfs-firmware 'amdgpu/vcn_4_0_2.bin' \
  --initramfs-firmware 'amdgpu/dcn_3_1_4_dmcub.bin'
```

`console=tty0` selects the framebuffer/keyboard for the login console.
With no `console=` option, `/dev/console` prefers serial `ttyS0`.
Persistent capture needs a connected FAT USB mass-storage volume with
`NARFLOG.ID` in its root containing exactly `<token>` (no newline).
Capture the `amdgpu: phoenix` stage lines through
`ReadTopology: complete` and its ready report. A failed stage or
timeout must be resolved before desktop tests; fixture passes do not
establish engine startup on silicon.

#### Tiger Lake (Intel Gen12)

An Intel Gen12 integrated GPU (Tiger Lake class). The driver takes
over the firmware-lit display on its own: unlike the AMD path, no
GPU-specific flag is needed on the command line, only
`systemd.unit=graphical.target`.

```sh
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor i915
cargo narf build efi-image --arch=x86_64 \
  --output target/narf-desktop-intel.efi \
  --initramfs-firmware 'i915/tgl_guc_70.bin' \
  --initramfs-firmware 'i915/tgl_dmc_ver2_12.bin' \
  --cmdline "narf.disks=root-rw root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 \
systemd.unit=graphical.target"
```

The two firmware files are the set the driver loads for a Gen12
desktop: the GuC (`i915/tgl_guc_70.bin`, command submission) and the
DMC (`i915/tgl_dmc_ver2_12.bin`, display). Media decode is a separate
opt-in: the HuC (`i915/tgl_huc.bin`) loads only with
`narf.intel.huc=1`, and only on exact Tiger Lake — Alder Lake and
later gain no HuC profile.

Other Gen12 classes take the same shape with different firmware names
(`GuCProfile::guc()` in `drivers/gpu/src/intel_gpu_gt.rs`,
`dmc_firmware_names()` in
`drivers/gpu/src/intel_gpu_gen12_dmc.rs`):

| Class | GuC | DMC |
| --- | --- | --- |
| Alder Lake-S | `i915/tgl_guc_70.bin` | `i915/adls_dmc_ver2_01.bin` |
| Alder Lake-P | `i915/adlp_guc_70.bin` | `i915/adlp_dmc.bin` (fallback `i915/adlp_dmc_ver2_16.bin`) |
| Rocket Lake | `i915/tgl_guc_70.bin` | `i915/rkl_dmc_ver2_03.bin` |

Gen12 has booted to a desktop — one demonstrated example of this path
working, not a qualification of Intel graphics generally; broader
Intel/Mesa acceptance remains open.

### Laptop with ath11k Wi-Fi (QCNFA765 / WCN6855 class)

Import only the ath11k firmware, include its HW2.1 subtree in the
initramfs, and request a scan during a normal boot (not a `kernel-test`
boot):

```sh
cargo narf firmware import-firmware \
  --source /usr/lib/firmware \
  --vendor ath11k \
  --skip-existing
cargo narf disk usb-image --arch=x86_64 \
  --initramfs-firmware "ath11k/WCN6855/hw2.1/*" \
  --cmdline "ath11k.scan=1"
```

The pass is successful only after the console shows the WCN6855 HW2.1
probe, firmware/MHI bring-up, a registered `wlan*` data path, and scan
results. The kernel-test PCI smoke intentionally stops before those
asynchronous stages; it validates the bound device, revision, firmware
directory, and MSI layout only.

To run the same driver as a loadable module (`ath11k.ko`, built from
the same source; see `drivers/wireless/specification/spec.md` §4.2),
stage the module, step the built-in PCI claim aside, and pass the
parameters on the kernel command line:

```sh
cargo narf disk usb-image --arch=x86_64 \
  --module-crate drivers/wireless/ath11k --allow-unsigned-modules \
  --features narf-drivers-wireless/ath11k-module-only \
  --initramfs-firmware "ath11k/WCN6855/hw2.1/*" \
  --cmdline "ath11k.ssid=<ssid> ath11k.passphrase=<passphrase>"
```

`ath11k.scan=1` alone scans and prints the results. The boot log shows
these lines in order:

1. `modules: autoloaded ath11k from lib/modules/narf_drivers_wireless_ath11k.ko`;
2. the WCN6855 probe;
3. MHI mission mode;
4. `qmi: FW_READY`;
5. `wlan… registered`;
6. the scan list;
7. the association.

The module build carries the station path. It has firmware crash
recovery, suspend/resume, and userspace-supplicant support
(WPA2/WPA3-Enterprise). It has no AP, P2P or monitor mode, and no
WoWLAN. Keep Ethernet attached for logs. Wi-Fi download throughput on
ath11k is under investigation (issue #2900); do not depend on Wi-Fi for
the first boot.

The `hw2.1` files are symlinks into `hw2.0`. The import follows them;
the `nfa765/` subdirectory is a Devicetree-only variant and is not used
on x86_64.

### Wired Ethernet

QEMU e1000 is the best-tested path; its live acceptance test covers
TCP, UDP, and DNS, including the loadable-module path. On hardware,
e1000/e1000e, igc, Realtek, ixgbe, mlx5, and other drivers have
different maturity levels. Match the exact PCI ID; use QEMU e1000 or a
known supported wired adapter when the onboard NIC is not ready. Prefer
a wired adapter over Wi-Fi for bare-metal bring-up.

### Storage

NVMe, AHCI, virtio-blk and USB mass-storage transports are in-tree, but
machine-specific silicon coverage varies. Do not continue toward a root
mount if the controller or disk did not bind cleanly. ext4 is the most
exercised persistent-root path for disposable test roots; btrfs
installed roots go through `cachyos-gate` first.

### Input, audio, power, and suspend

xHCI, USB keyboard/mouse, i8042, and I2C-HID foundations exist, but
laptop touchpads and platform wiring still need machine-specific
validation. Keep a USB keyboard and serial fallback. Audio, power,
suspend, and thermal are not first-boot acceptance criteria. Avoid
suspend/resume during initial hardware testing.

## Firmware

CachyOS normally stores device firmware under `/usr/lib/firmware`
(with `/lib/firmware` resolving to the same hierarchy). NARF's importer
can copy a single vendor subtree into the ignored `target/firmware`
staging area, decompress Arch-style `.zst` entries, and wrap each blob
in the NARF firmware format:

```sh
cargo narf firmware import-firmware \
  --source /usr/lib/firmware \
  --vendor iwlwifi \
  --skip-existing
cargo narf build image --arch=x86_64
```

With a partitioned root, firmware not selected for the initramfs is
staged at `/lib/firmware` on that root. Firmware needed before the root
can mount must be selected explicitly, for example with
`--initramfs-firmware "vendor/*"` on the `image` command. Import only
the vendor required for the test; a complete host firmware tree can
make the image unnecessarily large.

### Finding your GPU's firmware

Which blobs a GPU needs is listed in the tree, per driver — do not
guess filenames from the distro tree. AMD lists its set as
`PHOENIX_FW` in `drivers/gpu/src/amdgpu.rs`; Intel lists GuC names in
`GuCProfile::guc()` (`drivers/gpu/src/intel_gpu_gt.rs`), DMC names in
`dmc_firmware_names()`
(`drivers/gpu/src/intel_gpu_gen12_dmc.rs`), and HuC names in
`firmware_name()` (`drivers/gpu/src/intel_gpu_huc.rs`).

The flow is: import, then select. `cargo narf firmware
import-firmware --source /usr/lib/firmware` (the Arch/CachyOS
firmware directory; the default `--source` is `/lib/firmware`) copies
blobs into the ignored `target/firmware/` staging area, keeping each
blob's path relative to the source. `--vendor` is a path-component
prefix filter (`amdgpu`, `i915`, `iwlwifi`): it imports only files
under that subdirectory. `--initramfs-firmware '<glob>'` on the
`build efi-image` (or `build image`) command then selects which staged
blobs go into the image: a glob matches against the path under
`target/firmware/`, with `*` matching within one path component only
(no `**` — use `vendor/*` for a whole subdirectory). Selected blobs
are packed into the image's archive as `firmware/<rel>` and registered
by the `firmware-scan-initramfs` initcall before the root mounts.

At boot, a driver asking for a blob looks first in the mounted root's
`/lib/firmware` (`<name>`, then `<name>.zst`, under `updates/` first),
then in the initramfs registry. Priority is HotInstall, then Rootfs,
then Initramfs, then InTree — so a blob packed into the image is found
even when the root's firmware tree does not supply it.

The normal development image enables the explicit unsigned-firmware
bring-up policy and logs each unsigned handout. A distribution build
must instead sign the wrapped payloads and embed the authorized public
keys as described in the
[firmware specification](../firmware/specification/spec.md). Never treat
a blob's presence in CachyOS as proof that the matching NARF driver is
complete.

The mounted root's own firmware is also used. When a driver requests a
blob that no earlier source supplied, the kernel looks it up in the
root's `/lib/firmware` as Linux's `request_firmware` does: `<name>`,
then `<name>.zst`, under `updates/` first, following CachyOS's
`/lib -> usr/lib` link and linux-firmware's per-file aliases. It
decompresses `.zst` files itself (bounded to 128 MiB; malformed,
truncated or checksum-failing files are refused). `.xz` files are not
supported. A file installed by linux-firmware is not signed for NARF,
so it is used only by a build with the unsigned-firmware bring-up
policy, and each hand-out is logged. A production (signed-only) build
refuses it and falls back to the initramfs copy, if there is one.

NARF includes the standard upstream `wireless-regdb` database and
verifies its `regulatory.db.p7s` signature during the build against the
public certificates shipped by Linux. Boot starts with the database's
world (`00`) rules; `iw reg get` reports the active shared policy. To
use an updated upstream-signed database from the installed Linux
package, set the directory when building:

```sh
NARF_WIRELESS_REGDB=/usr/lib/firmware \
  cargo narf build image --arch=x86_64
```

The directory must contain both `regulatory.db` and
`regulatory.db.p7s`; a missing or invalid signature fails the build.
Rebuild to incorporate database updates; runtime loading of replacement
Linux databases is not implemented. See
[asset provenance and update rules](../firmware/regdb/README.md).

## CPU and isolation status

NARF selects its x86_64 domain backend at boot. It uses PKS when
exposed by the CPU and otherwise attempts the PCID page-table backend.
The selected backend is printed in the boot log. If neither PKS nor
PCID is available, boot can continue without a domain enforcer. Such a
boot may still help driver bring-up, but it must not be reported as
proving NARF's cross-domain security properties. See
[Domain backends](DOMAIN_BACKENDS.md) for the exact boundary.

## Known limitations

- **Command line is build-time.** EFI load options and boot-manager
  `options` lines do not override the embedded command line. Rebuild
  and replace the EFI file to change it.
- **No release packages or release modules to download yet.** No NARF
  release has been tagged or published, so there is still nothing to
  download. From v7.0.0 the release ships packages and an 18-module
  `.ko` set; until then, build packages locally, and build modules
  with `cargo narf build build-module`.
- **Wi-Fi download throughput on ath11k is under investigation**
  (issue #2900). Use wired Ethernet for first boots.
- **Native AMDGPU display is on by default** for Phoenix/HawkPoint
  (`amdgpu.phoenix_native_display=0` opts out); broader desktop
  qualification is still open. The QEMU simpledrm greeter uses llvmpipe
  and does not qualify native rendering.
- **Suspend/resume is not a first-boot test.** Avoid it during initial
  hardware testing. It is off unless the kernel command line has
  `S2IDLE_VALIDATED` (suspend-to-idle) or `S3_VALIDATED` (suspend to
  RAM): without them `/sys/power/state` offers neither `freeze` nor
  `mem`, and the desktop's automatic suspend finds nothing to use.
- **A driver in the tree is not a validated device.** Match the exact
  PCI ID and firmware revision; laptop touchpads and platform wiring
  still need machine-specific validation.

## If something is not supported

Do not try to make NARF the default kernel or repair the production
installation from the failed NARF boot. Reboot the existing
`linux-cachyos` entry, then choose the narrow fallback for the missing
layer:

1. If `narf-uefi status` fails, mount the ESP and rerun `narf-uefi install`
   with an explicit `--esp`. If the active manager still has no NARF
   entry, use QEMU or the standalone NARF ISO/USB image and report the
   manager and ESP layout.
2. If the root is encrypted, keep it locked and use a disposable
   unencrypted ext4 test image. The measured-initramfs keyfile flow is
   for intentionally constructed test images, not an automatic CachyOS
   unlock replacement.
3. If the filesystem is XFS, F2FS, or ZFS, do not mount it through NARF.
   Clone the workload onto a disposable ext4 image instead. Treat an
   existing Btrfs CachyOS root the same way until its full boot layout
   has an acceptance test.
4. If storage does not bind, stop before mounting or writing. Reproduce
   with a QEMU virtio-blk or NVMe device and report the physical
   controller's PCI ID.
5. If networking is missing, collect logs offline and reproduce with
   QEMU e1000. Prefer a known supported wired device over Wi-Fi for
   bare-metal bring-up.
6. If graphics or input fails, use serial output, the boot framebuffer,
   and a USB keyboard. A graphical desktop is not the first proof of a
   sound boot.
7. If implementing the missing support, keep it in an external crate and
   add it through a composition first. Record the exact PCI/USB/ACPI
   identity and firmware requirements before choosing built-in versus
   runtime-module form.

From CachyOS, collect read-only inventory before filing a report:

```sh
uname -a
lspci -nnk
lsusb
lsblk -f
findmnt -no SOURCE,FSTYPE,OPTIONS /
findmnt /boot /boot/efi
```

Include that inventory, the exact NARF commit, how the image was built,
the boot method, kernel arguments, and the complete serial log. If the
failure is device-specific, identify the vendor/device ID and firmware
revision rather than only the product name.

For the authoritative implementation status, see [STATUS.md](../STATUS.md),
the [release-packaging guide](../packaging/README.md), and
[NATIVE_UEFI.md](NATIVE_UEFI.md).
