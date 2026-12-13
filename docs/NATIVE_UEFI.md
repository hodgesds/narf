# Build, run, and install a self-contained NARF EFI image

The x86_64 source-build path produces `target/narf-x86_64.efi`: one PE/COFF
application containing NARF's EFI entry code, kernel ELF, uncompressed CPIO
initramfs, and kernel command line. UEFI firmware can execute this file
directly. No Limine executable, configuration, kernel sidecar, or initramfs
sidecar is needed on the EFI System Partition (ESP).

Native x86 distribution packages and `cargo narf pkg install` use this path by
default. `image`, `iso-boot`, `grub-image`, and `usb-image` retain their existing
media layouts. `--limine-efi` explicitly selects legacy x86 packages. aarch64 continues to use
`cargo narf build image --arch=aarch64` and its kernel-bound EFI loader.

## Prerequisites

Use the nightly toolchain pinned in `rust-toolchain.toml`, with `rust-src`
and `llvm-tools` installed. Run Cargo through rustup so the pinned toolchain
is selected. Initial builds need access to crates.io.

For QEMU, install `qemu-system-x86_64` and OVMF. Set `OVMF_CODE` to the
firmware CODE image if it is not in one of cargo narf's standard locations.
The new run path uses QEMU's read-only virtual FAT backend and needs neither
Limine, xorriso, nor mtools.

## Build and run

From the repository root:

```sh
# Build the self-contained application, init/shell, and coreutils.
cargo narf build efi-image

# Build and boot it through OVMF; serial input/output uses this terminal.
cargo narf build efi-image --run

# Use the graphical QEMU window for login; retain serial boot diagnostics.
cargo narf build efi-image --run --display=gtk \
  --cmdline 'narf.disks=boot-only console=ttyS0 console=tty0'

# Build a separate smoke image, require the clean-exit marker and ACPI S5.
cargo narf build efi-image --smoke
```

The default build enables `boot-init`. It embeds the in-tree init, shell,
and `echo`, `pwd`, `cat`, `ls`, and `ps` executables in a CPIO archive.
The existing kernel boot path mounts that archive. The smoke image enables
`boot-smoke` and shuts down automatically; it is written separately as
`target/narf-x86_64-smoke.efi`.

The in-tree getty uses login `root` and password `narf` for development. At
the `narf>` prompt, try `echo hello world`. These are the existing development
credentials described in [Running on Linux](RUNNING_ON_LINUX.md#3-boot-it--log-in).

`XTASK_MEM` (default `4096M`), `XTASK_SMP` (default `2`), `XTASK_CPU`, and
`XTASK_QEMU_ACCEL` configure QEMU. `XTASK_BOOT_SMOKE_TIMEOUT_SECS` sets the
smoke timeout (default 180). OVMF loads the complete EFI application before
the loader copies the kernel and initramfs, so allow memory for both copies.

The ESP staging directory is
`target/native-uefi-x86_64/esp/EFI/BOOT/BOOTX64.EFI` (with a separate
`native-uefi-x86_64-smoke` directory for smoke boots). Only the EFI file is
inside the staged ESP. QEMU's virtual FAT backend has its own size limits;
large firmware bundles may require a real FAT image for manual QEMU testing.

To reuse an exact kernel or supply a complete archive:

```sh
cargo narf build efi-image --prebuilt /absolute/path/narf-frame \
  --initramfs /absolute/path/initramfs.cpio --output target/my-narf.efi
```

`--prebuilt` reports the selected kernel path and SHA-256 and does not rebuild
it or add Cargo features to it. A prebuilt kernel used with `--smoke` must
already contain `boot-smoke`; an interactive kernel needs `boot-init`.
The supplied archive must be uncompressed CPIO `newc` (`070701`), containing
the files your kernel needs. Supplying `--initramfs` replaces the complete
generated archive; it cannot be combined with firmware globs or composed
modules. The canonical ELF remains available for debugging; the embedded
copy has non-loadable symbol/debug sections stripped.

## Release kernel modules

From v7.0.0, the release EFI image (x86_64) carries a loadable-module
set in its initramfs and autoloads it at boot. The set is 18 drivers
with real in-module datapaths: wireless ath9k, ath10k, ath11k, iwlwifi,
mt76, brcm, rtw, rtl; wired e1000, igc, aqc1xx, mlx4, realtek; NVMe;
USB ftdi and usb-storage; platform thinkpad-led and audio-micmute. GPU
drivers have no loadable form yet.

Once PR #3134 lands, the x86_64 release image is built from
`configs/release.toml`: six of the 18 — wired e1000, igc, aqc1xx, mlx4,
realtek, and NVMe — are `"m"` there, so they ship as modules only and
are no longer built into the x86_64 kernel. Their `.ko` files are built
by the image build itself, ABI-stamped for the release kernel, staged
into the initramfs, and autoloaded via `modules_load=`. The other 12
have no config keys yet, so they stay built in and their `.ko` files
keep coming from a standalone `build-module` step. A `"m"` key in a
`--config` file is the same mechanism for local/dev builds: it builds
that driver's `.ko` in the same invocation, ABI-stamped for the kernel
being built, and stages it for autoload. See the
[administrator guide](ADMINISTRATOR_GUIDE.md#m-build-a-driver-as-a-loadable-module).

The modules are unsigned — the release image is built with
`--allow-unsigned-modules` — and the initramfs copies are ABI-stamped
for the release kernel. The embedded command line gains a
`modules_load=` list, so the drivers load before PCI probing; mounting
root from NVMe depends on the nvme module autoloading before root
mount. aarch64 release images carry no initramfs and autoload no
modules; the aarch64 release image is not config-driven, so its kernel
stays all built in and the aarch64 set (those 18 plus forcedeth,
i40e, igb, ixgbe, rtl8139 and vmxnet3) ships in the packages and
the release assets only.

The same `.ko` files are published as flat per-architecture files with
the release assets (named `<stem>-<arch>.ko`, for example
`narf_drivers_nvme-x86_64.ko`), and installed packages stage them under
`/usr/lib/narf/modules/<version>/`. Of those packaged and asset copies,
the 6 config-driven ones are ABI-stamped (copied from the image build);
the 12 from the standalone step on x86_64 — and all 24 on aarch64 — are
built without a `--kernel-abi` stamp, so whether the loader accepts
those against the release kernel is first-tag verification, not yet
proven.

## Boot configuration and firmware

The default embedded command line is `narf.disks=all`: normal boots use
read/write disks. Select an installed root and its init when building the image:

```sh
cargo narf build efi-image --output target/narf-installed.efi \
  --cmdline 'root=UUID=YOUR-FILESYSTEM-UUID init=/usr/lib/systemd/systemd'
```

For Gentoo with SysVinit and OpenRC services, select `init=/sbin/init`.
SysVinit reads the installed `/etc/inittab`, starts the configured OpenRC
runlevels and listens on `/run/initctl` for the distribution's `reboot` and
`shutdown` commands. On installations using OpenRC's own PID 1, select
`init=/sbin/openrc-init` and reboot with `openrc-shutdown -r now`.
When building an installed-root kernel for OpenRC or systemd, `efi-image`
includes cgroup v2 and namespace support. If using `--prebuilt`, compile the
kernel with `boot-init,cgroup-all,container` so elogind can attach login
sessions to their cgroups.
On a desktop installation, the default runlevel typically includes
`display-manager`. To boot the installed root read/write, use

```sh
cargo narf build efi-image --output target/narf-openrc.efi \
  --cmdline 'root=UUID=YOUR-FILESYSTEM-UUID init=/sbin/init console=ttyS0 console=tty0'
```

Writable ext4 and Btrfs roots save boot logs automatically. When the kernel
mounts the selected root it creates and syncs `/var/log/narf-boot-0001.log`, choosing the
next unused number on subsequent boots. Once the scheduler runs, the kernel
appends and syncs new messages once per second. After rebooting into Linux,
read the newest numbered file on the same root. Gentoo's `syslogd` can also
save its usual `/var/log/kern.log` after OpenRC starts.

Use `narf.rootlog=off` to disable the kernel's persistent boot log. Use `ro`
for a read-only root, or `narf.disks=root-ro` for a read-only root with a
RAM-backed writable session. Neither read-only mode saves a root boot log.
`narf.disks=root-rw` remains available to restrict disk writes to the selected
root and its verified ESP.

To capture OpenRC startup on the same writable root, install the optional
trace configuration in the Gentoo root before booting with either Gentoo init selection and
`narf.rootlog`.

```sh
sudo install -D -m 0644 packaging/narf-boot-trace.conf /etc/rc.conf.d/narf-boot-trace.conf
```

Each boot writes a private `/var/log/narf-openrc-*` file with periodic samples
of service states, process waits, Ethernet carrier and packet counters, and
IPv4 addresses and routes. For roughly the first ten minutes it also samples
SSH sockets every three seconds, recording changes to the TCP state, queues,
timer and retransmission count. The socket records use kernel uptime and
procfs hexadecimal values. For example, state `0A` is listening and `01`
is established. The OpenSSH authentication log records successful logins.

A failure before the root mounts can leave no file. A later panic leaves
the last committed batch on disk. The final panic report bypasses the
kernel log buffer. The optional
`narf.bootlog=<token>` setting selects a separate panic sink on a marked
FAT USB stick.

Use the actual filesystem UUID and a root filesystem supported by NARF. This
preserves the existing installed-root compatibility limits. See
[Booting NARF from CachyOS](BOOTING_ON_CACHYOS.md) for the root policy and
distro-userspace prerequisites. To attach a regular raw disk image in QEMU,
add `--run --root-image /absolute/path/root.img`. The disk uses a disposable
snapshot; writes do not modify the source image. Host block devices are refused.

Configuration is bound at build time. EFI shell arguments, firmware load
options, and boot-manager `options` lines do not override it. Rebuild and
replace the EFI file when changing the command line or initramfs.

To supply firmware before the root mounts, import the desired vendor files
from the build host and select them from `target/firmware/` with repeatable
`--initramfs-firmware` arguments. For example, for Alder Lake-P graphics:

```sh
cargo narf firmware import-firmware --source /lib/firmware --vendor i915
cargo narf build efi-image --initramfs-firmware 'i915/adlp_dmc.bin' \
  --initramfs-firmware 'i915/adlp_guc_70.bin' --initramfs-firmware 'i915/tgl_huc.bin'
```

Only matching blobs are added, under the existing `firmware/` archive prefix;
an unmatched selection is an error. Existing NRFW signature and trusted-key
policy still applies. Importing firmware and qualifying its hardware support
are separate steps. Firmware not selected for the archive is not copied to
an installed root by this command.

After mounting the root, NARF automatically scans its `/lib/firmware` for
files with the NARF firmware trailer. Drivers request them by relative name,
such as `i915/adlp_dmc.bin`. The root search directory is fixed in this build.

## Package installation

```sh
cargo narf pkg package --version 7.0.0 --formats auto
cargo narf pkg install --version 7.0.0 --dry-run
# After installing a distribution package, check the mounted ESP:
sudo narf-uefi status
```

The package helper manages `/EFI/NARF/narf.efi`, its BLS entry, and upgrade
signing. It validates the embedded bundle before publishing the new image.
See [packaging](../packaging/README.md) for custom command lines, signed
packages, and migration of an adopted host Limine menu. The manual workflow
below uses a separate directory so it can coexist with a package installation.

## Install on an existing ESP

On an installed-root boot, `narf.disks=root-rw` makes the root disk's verified
EFI partition writable by default. No additional ESP argument is needed.
The block layer requires one GPT ESP on that disk, FAT, and a nonzero
PARTUUID unique across registered devices. `root-ro` keeps the ESP read-only.
This concerns files on the ESP; it does not enable EFI runtime-variable writes.

### Self-update boots: writing only the ESP

A boot that stages a new NARF image on the machine's own ESP, but must not be
able to write anything else, adds `narf.esp_rw=PARTUUID=<uuid>` to
`narf.disks=boot-only` (or to `narf.disks=root-ro` when an installed root is
mounted read-only). `<uuid>` is the ESP's GPT unique partition GUID, the
`PARTUUID` that `blkid` or `lsblk -o NAME,PARTUUID` prints for it:

```sh
cargo narf build efi-image --cmdline \
  'narf.disks=boot-only narf.esp_rw=PARTUUID=YOUR-ESP-PARTUUID console=ttyS0 console=tty0'
```

NARF then mounts exactly that ESP read-write at `/boot` (and `/mnt/boot`),
and no other ESP. The partition must carry the EFI System Partition type
GUID, hold FAT, and be the only registered device with that PARTUUID; a
missing or refused ESP is reported on the console and nothing is made
writable. The disk holding it, its other partitions, and every other disk
stay read-only, and the grant is withdrawn for the rest of the boot if the
partition goes away or a second device with the same PARTUUID appears. Under
`narf.disks=root-rw` the argument is ignored (the root disk's verified ESP is
already writable) and under `narf.disks=all` every disk is writable anyway.
Write the staged image, then `fsync` it before publishing it.

FAT file and directory sync report device flush errors. FAT still requires
an absent target for rename: an updater using `rename`/`os.replace` over an
existing image must account for that restriction. A rename-away/publish
sequence needs a durable backup and recovery path; it is not crash-atomic.

For a laptop or desktop, select the framebuffer terminal as the preferred
console (`console=tty0` last). The default command line prefers serial for
the headless development workflow. Then copy the image into its own directory
on an already-mounted ESP. These commands are performed by the administrator,
not by `efi-image`:

```sh
cargo narf build efi-image --cmdline 'narf.disks=boot-only console=ttyS0 console=tty0'

ESP=/boot/efi                 # use your mounted ESP's actual path
sudo install -D -m 0644 target/narf-x86_64.efi \
  "$ESP/EFI/NARF-NATIVE/narf.efi"
```

Select that file in the firmware's one-time boot-from-file menu, or execute
`fs0:\EFI\NARF-NATIVE\narf.efi` in a UEFI shell (the ESP may be `fs1:`).
An existing UEFI GRUB installation can chainload it with a custom menu entry:

```grub
menuentry 'NARF native EFI' {
    search --no-floppy --file --set=narf_esp /EFI/NARF-NATIVE/narf.efi
    chainloader ($narf_esp)/EFI/NARF-NATIVE/narf.efi
    boot
}
```

On the NUC with the ESP mounted at `/boot` and the above entry in
`/boot/grub/grub.cfg`, install an image and select it for one boot with
`sudo packaging/install-next-boot.sh path/to/BOOTX64.EFI`. Omit the image
path to use the latest staged native EFI build. The script verifies the
image, replaces `/boot/EFI/NARF-NATIVE/narf.efi`, and sets GRUB's
`next_entry`. GRUB clears this selection before launching NARF and uses
its regular default on the following boot. To cancel before restarting,
run `sudo grub-editenv /boot/grub/grubenv unset next_entry`.

On an installed NARF or Linux system with EFI GRUB, a Btrfs `/boot/grub`
and a separate FAT ESP, run:

```sh
sudo packaging/install-next-boot.sh --esp /boot/efi --dry-run target/narf-x86_64.efi
sudo packaging/install-next-boot.sh --esp /boot/efi target/narf-x86_64.efi
```

GRUB must be the boot manager used on the next restart and its configuration
must source `custom.cfg`. If you have your own `/boot/grub/custom.cfg`, add
`source ${config_directory}/narf-oneshot.cfg` to it. The installer creates
the include when the file is absent. It verifies the image, stages it at
`/boot/grub/narf-next.efi`, then arms a 1 KiB GRUB environment on the ESP.
GRUB clears and reads back that selection before chainloading the image.
The following boot uses the usual default. Firmware variables are not needed.
To cancel before restarting, set the selector back to zero with
`sudo grub-editenv /boot/efi/EFI/NARF-ONCE/once.env set narf_once=0`.

For systemd-boot, create an administrator-managed Type #1 entry on the ESP:

```ini
title NARF native EFI
efi /EFI/NARF-NATIVE/narf.efi
```

For removable media, copy the image to `EFI/BOOT/BOOTX64.EFI` on that medium's
FAT ESP. On each update, rebuild and replace the same EFI file. Remove the
custom boot-manager entry and `EFI/NARF-NATIVE/narf.efi` to uninstall this
manual installation. The existing `narf-uefi` package helper manages its own
package payload, not this separate directory. This workflow does not change
UEFI NVRAM or the host's default boot entry.

## Signing and current limits

All embedded payload bytes are ordinary PE image data. Sign the completed
EFI file after building, using a key trusted by your firmware:

```sh
sbsign --key db.key --cert db.crt --output target/narf-signed.efi \
  target/narf-x86_64.efi
sbverify --cert db.crt target/narf-signed.efi
```

Install the signed output. A later rebuild needs signing again. Secure Boot
firmware enforcement is tested by `packaging/test-secure-boot.sh`; physical
laptop acceptance remains a separate gate. See [Secure Boot](SECURE_BOOT.md) for existing key-management policy.

The loader puts the kernel at the ELF's physical load range when that range
is free. When firmware owns part of it, as on the ThinkPad P14s Gen 5 AMD
(ACPI NVS and tables at 0x179ec000-0x1f46bfff), the loader puts the kernel a
multiple of 2 MiB higher in free memory below 4 GiB and prints the address. It
fails only when no free range fits. `cargo narf build efi-image --smoke
--occupy-link-range` tests that path under OVMF. The loader keeps the loaded EFI image,
initramfs, handoff and EFI boot-services pages reserved for the kernel lifetime;
firmware configuration tables can still refer into the latter. It bounds the
EFI map to 1024 descriptors and the coalesced kernel map to 64 regions; excess
entries fail instead of being dropped. The loader examines each GOP's current
mode and prefers a usable framebuffer on a firmware ConsoleOutDevice handle.
A 32-bit BGRX framebuffer, including its equivalent bitmask mode, passes to
the kernel. Unsupported pixel layouts use serial output.

The EFI entry prints the firmware's `SecureBoot` and `SetupMode` variables
before ExitBootServices. This is the enforcement-state evidence used by the
acceptance test. The kernel's separate Secure Boot variable cache is not yet
populated by this handoff; a later kernel-cache report does not substitute for
firmware authentication or this test.

## Encrypted root and initramfs policy

The EFI loader passes the archive to the kernel and never acquires a
credential or decrypts a disk. At Early init, the initramfs crate installs one
explicit credential policy. Late root mounting unlocks the selected LUKS
container, detects its inner filesystem, and exposes it as the device-mapper
mapping `/dev/mapper/luks-<uuid>` (`/dev/dm-0`; `rd.luks.name=<uuid>=<name>`
names it, as in a systemd initrd) before applying `ro`, `rootflags=`, and the
root overlay policy.

For serial unlock, use the **outer LUKS container UUID** for both selectors:

```sh
cargo narf build efi-image --output target/narf-encrypted.efi \
  --cmdline 'narf.disks=root-ro root=UUID=YOUR-LUKS-UUID rd.luks.uuid=YOUR-LUKS-UUID rd.luks.prompt=serial console=ttyS0'
```

Replace the UUIDs with `cryptsetup luksUUID` output. The prompt accepts up to
512 printable ASCII bytes, never echoes, supports backspace, and cancels on
Ctrl-C/Escape. `rd.luks.tries=3` (1–5) and `rd.luks.timeout=90` (1–300 seconds
per prompt) bound retries and waiting. Wrong passphrases retry; cancellation,
metadata errors, unsupported KDF parameters, or exhausted attempts stop boot.
A required encrypted root never falls back to the development initramfs login.
The prompt consumes raw serial input; USB keyboard and graphical password
entry require a later early-userspace design and are not available here.

`narf.disks=root-ro` preserves all media and can supply the existing RAM-backed
overlay to `init=/sbin/init`, `init=/sbin/openrc-init` or `init=/usr/lib/systemd/systemd`. `root-rw` additionally requires btrfs inside the
container and its existing write-safety gate; the designated container
partition, its decrypted view, and the verified root-disk ESP gain write
permission. Other partitions and the whole-disk device remain read-only.
Removing/replacing the container registration
revokes retained decrypted handles. UUID selection is deliberately the outer
container in these policies, so boot does not ask for credentials on every
unrelated encrypted disk. NARF's existing LUKS algorithm/KDF/resource limits
still apply; this does not add Linux device-mapper, LVM, or multi-device LUKS.

Noninteractive `rd.luks.key=/path` reads exact bytes from a complete supplied
CPIO archive, with optional `rd.luks.uuid=` restriction and a 64-KiB cap.
It cannot be combined with the serial prompt. **An embedded keyfile is readable
on the ESP and remains in the permanently staged archive**; signing provides
integrity, not key confidentiality. Never put a production passphrase in the
command line. TPM-backed unlock, early-userspace root switching, and reclaimable
archive ownership remain separate design work.

## Validation

The native path has booted through OVMF with release and debug kernels and
passed the clean-shutdown gate. A production-init build has also logged in
over serial and executed `echo hello world` from the shell. The diskless QEMU
fixture exposed an existing NVMe AER-supervisor busy loop when its controller
registry was empty; the supervisor now parks between discovery attempts.
Its regression runs with
`cargo narf test test --arch=x86_64 --hw-profile=minimal --subsystem drivers/nvme`.
The encrypted btrfs write fixture also exposed a virtio sync adapter which
rejected multi-sector writes; it now sends every sector and preserves flush
semantics. This matters for both ordinary btrfs metadata and encrypted views.

Run the focused acceptance gates with the pinned toolchain on PATH:

```sh
packaging/test-packaging.sh
packaging/test-secure-boot.sh
# Build a current production boot-init image first (without --smoke):
cargo narf build efi-image
python3 packaging/test-native-luks.py \
  --kernel target/native-uefi-x86_64/kernel.elf \
  --initramfs target/native-uefi-x86_64/initramfs.cpio
```

The LUKS fixture test needs `cryptsetup`, `mke2fs`, `sfdisk`, QEMU/OVMF, and
Python `cryptography`, `cc`, `btrfs`, and `qemu-img`. It constructs/encrypts only
temporary regular files,
uses QEMU snapshots/overlays, and verifies the source-image hashes. Its writable
btrfs case fsyncs a test file, decrypts the resulting overlay, runs
`btrfs check --readonly`, and recovers the file with `btrfs restore` without
mounting it on the host.
Secure Boot tests additionally need `sbsign`, `sbverify`, `virt-fw-vars`,
`openssl`, and `qemu-img`. Generated keys are disposable test keys, never
release keys. See [hardware acceptance](NATIVE_UEFI_HARDWARE.md) before testing
on a physical machine.
