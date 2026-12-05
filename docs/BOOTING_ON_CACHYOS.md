# Booting NARF from CachyOS

This guide covers testing NARF on an x86_64 machine that normally runs
CachyOS. Keep the CachyOS kernel installed and selected by default. NARF is an
additional boot target, not currently a drop-in replacement for
`linux-cachyos`.

## What works today

| Goal | Status |
| --- | --- |
| Build and boot NARF under QEMU on a CachyOS host | Supported |
| Boot the NARF ISO or a NARF USB image on a spare machine | Supported, hardware coverage varies |
| Install the native Arch package on a legacy-BIOS GRUB system | Implemented; GRUB searches for the kernel on either common `/boot` layout |
| Install the native Arch package on a UEFI GRUB system | Implemented through a package-owned Limine EFI payload |
| Boot the installed CachyOS root to a console login under NARF | Experimental: `narf.disks=root-ro` (see [Booting the installed CachyOS root](#booting-the-installed-cachyos-root)); KDE not yet |
| Boot an encrypted CachyOS root | Not yet supported by the native-package workflow |
| Use CachyOS Limine, systemd-boot, or rEFInd | Implemented through native registration, BLS, or EFI discovery |
| Boot a signed native package with Secure Boot enabled | Implemented; the enforced chain and tamper rejection are OVMF-gated, while physical firmware still needs validation |

The distinction matters. NARF can run unmodified musl and glibc programs and
has booted a generated Fedora image with systemd as PID 1 in QEMU. The native
package currently boots NARF's built-in userspace, however; it does not reuse
the CachyOS initramfs, Linux modules, or installed root filesystem.

CachyOS currently offers GRUB, Limine, systemd-boot, and rEFInd. NARF's native
package installs an isolated Limine application, kernel, and configuration
under `/EFI/NARF` on the ESP. UEFI GRUB chainloads it, systemd-boot uses its
Boot Loader Specification entry, rEFInd discovers it, and CachyOS Limine is
registered through `limine-entry-tool`. Legacy-BIOS GRUB continues to load the
Multiboot2 kernel directly. See the CachyOS
[boot-manager overview](https://wiki.cachyos.org/installation/boot_managers/)
before changing an installed machine.

In this guide, **supported** means the exact workflow has a repeatable
end-to-end acceptance test. **Implemented** means the relevant code exists and
has narrower tests; it does not imply that a particular physical machine has
passed. **Experimental** means the path is useful for development but still
has an important integration or hardware-validation gap.

## Safety checklist

Before a bare-metal test:

1. Keep `linux-cachyos` installed and configured as the default entry.
2. Have a CachyOS live USB or another known-good recovery path.
3. Back up important data. Do not use an experimental kernel boot as a backup
   test.
4. For unsigned release media, disable Secure Boot for the NARF attempt. For a
   native package, either do that or sign its bound loader with the machine's
   existing enrolled `sbctl` policy as described below.
5. Start with QEMU, then a dedicated NARF USB, and only then add a native boot
   entry.

Confirm the machine and boot layout without changing anything:

```sh
uname -m
if test -d /sys/firmware/efi; then echo UEFI; else echo "legacy BIOS"; fi
findmnt /boot /boot/efi
test -f /boot/grub/grub.cfg && echo "GRUB configuration found"
sbctl status 2>/dev/null || true
```

The CachyOS native package path uses `x86_64`. It supports the boot
managers above but does not change UEFI NVRAM, replace the active manager, or
make NARF the default. The cross-distribution packager also emits native
aarch64 UEFI packages, but CachyOS itself is an x86_64 distribution.

## Recommended first test: QEMU

Install the build and virtualization prerequisites listed in
[Running on Linux](RUNNING_ON_LINUX.md). On CachyOS these are available through
`pacman`; package names can change, but the required tools include the base
build toolchain, Rustup, QEMU x86_64, `libisoburn`/`xorriso`, `mtools`, OVMF,
and GRUB utilities.

From a NARF checkout:

```sh
cargo narf test host-test
cargo narf run run --arch=x86_64
cargo narf test boot-smoke --arch=x86_64
cargo narf test test --arch=x86_64
```

The first Rust command installs the repository-pinned toolchain through
Rustup when it is not already present. `/dev/kvm` is used automatically when
the current user can access it; otherwise QEMU falls back to slower software
emulation.

Exercise the same x86_64 UEFI/Limine image layout used for release media:

```sh
cargo narf build iso-boot --arch=x86_64
```

This is the most useful first compatibility report because failure leaves the
host boot configuration untouched. When reporting a problem, include the
QEMU command, serial log, CPU model, and the final test summary.

Before testing networking on hardware, run both end-to-end virtual paths:

```sh
cargo narf smoke net-smoke --arch=x86_64
cargo narf smoke e1000-module-net-smoke --arch=x86_64
```

Both require successful host-to-guest TCP and UDP exchanges plus a guest DNS
lookup. The second additionally proves that the e1000 driver was built,
ABI-stamped, loaded before PCI probing, and used as the exclusive owner of the
emulated NIC.

## Standalone ISO or USB test

Build the release image:

```sh
cargo narf build image --arch=x86_64
sha256sum target/narf-x86_64.iso
```

The ISO boots through Limine's removable-media UEFI path and requires Secure
Boot to be disabled. It is independent of the boot manager installed by
CachyOS.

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

`disk-write` is destructive to the selected device and refuses a target that
is not USB-attached. Replace `/dev/sdX` only after checking its model and size.
Do not select the CachyOS system disk.

On first real-hardware attempts, capture the serial console if the platform
exposes one and record the exact CPU, motherboard/laptop, storage controller,
GPU, network adapter, and boot result. Stage 5 silicon validation remains in
progress, so a successful QEMU boot does not imply every physical driver is
ready.

### Disposable partitioned ext4 USB

After the live ISO boots, the next storage test is a dedicated partitioned
USB. This exercises GPT discovery, a FAT32 ESP, root-device selection, and an
ext4 root without touching the CachyOS disk:

```sh
cargo narf build image --arch=x86_64
cargo narf disk disk-write-partitioned \
  --device=/dev/sdX \
  --root-fs=ext4 \
  --root-label=NARF_ROOT
```

The second command displays the target and asks for confirmation before using
`sudo` to repartition it. It destroys every existing partition and byte of
data on the selected USB device. Check its transport, model, and size with
`lsblk` immediately before answering the prompt.

This creates a NARF development root containing the in-tree init and shell; it
does not copy or convert the installed CachyOS system. ext4 is the default
because it is the most exercised persistent-root path. Use this only after the
non-partitioned ISO has established that the machine reaches NARF at all.

## Boot image with persistent logging

A USB image can retain the kernel log for inspection after returning to
CachyOS. Build it with the firmware required by the target machine; see
[Firmware for a hardware-specific test image](#firmware-for-a-hardware-specific-test-image).
No particular CPU, GPU, network adapter or PCI address is required by this
workflow.

```sh
cargo narf disk usb-image
# Add --initramfs-firmware "<device-firmware-pattern>" for each needed family.
```

The output is `target/narf-x86_64-usb.img`. It contains the loader, kernel,
initramfs and `/NARFLOG.ID`. The generated command line includes
`narf.disks=boot-only`, a random `narf.bootlog` token and `log_buf_len=8M`.
The kernel writes its log only to the matching removable log partition.
`--no-bootlog` disables this; `--qemu` rehearses the image with disposable
internal-disk decoys. These checks establish software behavior rather than
physical driver coverage.

Identify a dedicated USB device before writing it:

```sh
lsblk -o NAME,SIZE,MODEL,TRAN,MOUNTPOINTS
cargo narf disk disk-write --iso target/narf-x86_64-usb.img --device /dev/sdX
```

After the attempt, inspect the saved log under CachyOS. Keep boot-specific
logs and hardware inventories outside the general boot instructions.

### Internal-disk safety (`narf.disks=boot-only`)

`cargo narf disk usb-image` puts `narf.disks=boot-only` on the command line
(`--allow-all-disks` leaves it off; never use that on this machine). With it:

- **Every block device is read-only until it is identified as the stick.**
  The block registry wraps each disk and partition (NVMe, SATA, USB, SD) in a
  guard that passes reads and refuses writes with an error. The first refusal
  per device is logged as `disks: refused write to <dev> ...`. The console
  states the policy at boot:
  `disks: narf.disks=boot-only: every disk is read-only until identified as
  the boot medium`.
- **Only the stick becomes writable.** A USB mass-storage FAT volume whose
  `/NARFLOG.ID` matches the `narf.bootlog=` token is identified
  (`disks: usb-msc0p1: identified as the boot medium`). From then on, that
  stick's partitions are writable, and nothing else is. A device that later
  appears under the same name starts read-only again. With
  `narf.bootlog=off`, or a `--no-bootlog` image, nothing is ever identified,
  so every disk stays read-only, the stick included.
- **No automatic mount of anything else.** These boot steps skip every
  unidentified disk and log the skip:
  - `root-mount-auto`, including an explicit `root=`, which is refused with
    `BootOnly` (`/` comes from the initramfs);
  - `efi-system-partition-mount`, which therefore never mounts the CachyOS ESP
    at `/boot`;
  - `mnt-mount-ext2`, which never mounts an internal ext4 data partition
    at `/mnt`.

  The btrfs member discovery skips unidentified disks too. The btrfs disk
  smokes additionally need `narf.btrfs_smoke`, which only cargo narf's own test
  run passes.
- **Read-only mounts do not write.** An ext2/3/4 or btrfs volume on a
  read-only device is mounted read-only without a single write:
  - **ext:** the stale `needs_recovery` superblock repair is skipped. A dirty
    journal is replayed into memory only.
  - **btrfs:** a pending fsync log tree refuses the mount instead of being
    replayed. No commit timer starts.
  - **FAT:** a mount never writes (there is no dirty-bit or FSInfo update at
    mount). Writes happen only through file operations, which the guard
    refuses.
- **The NVMe passthrough is closed.** On every controller node `/dev/nvme<C>`,
  admin and I/O passthrough ioctls (Format, Sanitize, firmware commit, raw
  writes) and writes are refused unless every namespace of that controller is
  the stick. Only the namespace-id query is answered.

Limits. Exactly what this does and does not cover:

- **Scope.** The guarantee covers what NARF does after the kernel starts.
  - The UEFI firmware and Limine run first, and they are outside it. Limine
    only reads.
  - Under QEMU, OVMF without a writable variable store writes `\NvVars` to
    the first ESP it finds. `--qemu` gives it one, so the check measures
    NARF alone.
- **Which writes are guarded.** The guard sees every write that goes through
  the block registry: all filesystems, the `/dev/<disk>` block nodes, the
  boot log and the partition/LUKS layers. A driver writing through a private
  controller handle would bypass it. An audit of the in-tree storage drivers
  found no such write on a non-test boot.
  - NVMe, AHCI, virtio-blk and USB MSC probes only read: IDENTIFY and the
    partition table. Controller setup (queue creation, feature negotiation,
    HBA and link resets) does not change media.
  - Format/Sanitize/firmware/security commands have no in-kernel caller.
  - Test-only writes exist only in `kernel-test` builds, which usb-image does
    not use.
- **Command-line errors.** A misspelled `narf.disks=` value fails closed to
  `boot-only`. Removing the argument (Limine `e` editor) removes the
  guarantee.
- **Reads stay allowed.** The internal disks can still be enumerated,
  partition-scanned and read, including from the root shell.
- **Explicit `ro` on the stick.** A userspace `mount -o ro` of the
  identified stick sets only the VFS read-only flag. ext's mount-time
  superblock repair would still run there. On every other disk the device
  itself is read-only, so this does not arise.
- **Device enumeration.**
  - NVMe controllers are numbered in PCI order. Every active namespace is
    registered as `nvme<C>n<N>` and partition-scanned. Under `boot-only`,
    internal namespaces and partitions remain read-only.
  - **Names are not identity.** A controller that fails to probe, a moved
    drive or a firmware that enumerates differently shifts every later name.
    Identify disks by filesystem UUID or PARTUUID (`/dev/disk/by-uuid`,
    `/dev/disk/by-partuuid`) or by hardware identity (`/dev/disk/by-id/
    nvme-<model>_<serial>`, `nvme-<wwid>`, `/dev/disk/by-path/
    pci-0000:07:00.0-nvme-1`); the boot log prints each namespace's PCI
    address, model, serial and WWID (`nvme: nvme1 (0000:07:00.0, ...)`).
  - SATA: the AHCI driver binds any AHCI-class controller (`01:06:01`), as
    Linux does, so the AMD 600-series controller (`1022:43f6`) and `sda`
    are driven as `sata0`, with any partitions as `sata0p<n>`, all
    read-only. The AMD controller has not been tested: QEMU emulates only
    Intel ICH9.
  - Probing these disks only reads. Controller setup (NVMe queue creation,
    the AHCI HBA reset and SATA link reset) does not change media.
  - On reboot and power-off NARF sends every NVMe controller a Flush (when
    it has a volatile write cache) and then the CC.SHN normal-shutdown
    notification, as Linux does (`nvme: nvme<C>: flushed ... CC.SHN normal
    shutdown: Complete`). Neither carries data or changes media contents.
- **Testing.** This is validated in QEMU (block-layer model tests, a
  two-controller NVMe model and a two-controller QEMU run, ext and btrfs
  read-only mount tests, and the `usb-image --qemu` decoy hashes with two
  NVMe decoys and a SATA decoy). It has
  not been validated on hardware.

### Booting the installed root (`narf.disks=root-ro` / `root-rw`)

Two more policies boot the host's own CachyOS root (systemd as PID 1)
instead of NARF's userspace. Both name the root only by filesystem UUID, never
by a device name:

```sh
# Read-only root, writable tmpfs overlay (nothing on any disk is written):
cargo narf build grub-image --arch=x86_64 \
  --root-policy root-ro --root-uuid <ROOT_UUID> \
  --rootflags subvol=/@ --bootlog-token <token> \
  --cmdline-extra "systemd.unit=multi-user.target fsck.mode=skip"
# Real read-write to the btrfs root ONLY: the same, with --root-policy root-rw.
```

Each command emits `narf.disks=<mode> root=UUID=<uuid> rootflags=subvol=/@
init=/usr/lib/systemd/systemd systemd.zram=0` (`--rootflags` changes the subvolume;
`systemd.zram=0` keeps zram-generator from creating swap units for a zram
device NARF does not have), then
`narf.bootlog=<token>` and the `--cmdline-extra` arguments. With
`--root-uuid`, omitting `--root-policy` selects `root-rw`. Without either
option, grub-image uses the writable `narf.disks=all` default. Writable
ext4/Btrfs roots save `/var/log/narf-boot-NNNN.log` automatically; no USB
logging is needed.

- `--root-policy` builds the systemd PID 1 kernel by itself: it adds the
  features `boot-init` (honours `init=`), `cgroup-all` (a real
  cgroup2 `/sys/fs/cgroup`, which systemd requires), `container` (namespaces
  for unit sandboxing) and `firmware-allow-unsigned`, the same set
  `systemd-pid1`, `cachyos-root-smoke` and `cachyos-gate` use. A bundle built
  without them boots NARF's own userspace and ignores `init=`. Passing
  them explicitly with `--features boot-init,cgroup-all,container,firmware-allow-unsigned`
  is equivalent.
- Add `--initramfs-firmware "<device-firmware-pattern>"` when an installed
  device needs firmware before the root mounts. Repeat it for other devices;
  the boot procedure does not require a particular GPU or network adapter.
- `--bootlog-token <token>` adds `narf.bootlog=<token>` (8-64 characters of
  `[A-Za-z0-9_-]`) for the persistent boot log described below.
- `--cmdline-extra` (repeatable) appends arguments. For the first trials use
  `systemd.unit=multi-user.target` (the host defaults to `graphical.target`)
  and `fsck.mode=skip`. Arguments that grub-image has its own option for
  (`narf.disks=`, `root=`, `rootflags=`, `narf.bootlog=`) are refused there.

- **Nothing is writable until the root is designated.** Root mounting
  matches `root=UUID=` and calls `designate_root` before the filesystem is
  built. The designation re-reads the UUID from the partition's own
  superblock and requires exactly one `root=` on the command line. It is
  refused for a UUID carried by two devices (a cloned disk, a multi-device
  btrfs), a whole disk, an ESP or vfat partition and, under `root-rw`,
  anything that is not btrfs. It can happen once per boot. If the root device
  is removed or re-registered, or a second device with its UUID appears, the
  designation is revoked and every disk stays read-only for the rest of the
  boot.
- **Banners.** At policy resolution:
  `disks: POLICY narf.disks=root-rw: ONLY the partition whose filesystem UUID
  matches root=UUID=... and its verified EFI partition will be WRITABLE;
  every other disk and partition is read-only`. Designation prints
  `disks: WRITABLE ROOT: <dev> ...` and, after verification,
  `disks: WRITABLE ESP: <dev> (PARTUUID ...) ...`.
  Under `root-ro` the second banner says `designated READ-ONLY ... NOTHING is
  writable`.
- **`root-rw` writes the root and its verified ESP.** The root's physical
  disk must contain exactly one GPT EFI System Partition, with FAT and a
  nonzero PARTUUID unique across registered devices. That partition is
  writable by default, with no extra kernel argument. Unverified or
  ambiguous ESPs remain read-only. The whole-disk device, other partitions,
  other data disks, and `/dev/nvme<C>` passthrough nodes remain protected.
  `root-ro` keeps all ESPs read-only. Removal/replacement, duplicate identity,
  or a second ESP on the root disk revokes ESP writes until reboot.
- **The boot-log stick is the one exception, under both policies.** With
  `narf.bootlog=<token>`, the USB mass-storage FAT partition whose
  `/NARFLOG.ID` first line is the token becomes writable, and nothing else on
  that stick or any other disk does. A stick on the root's own disk is never
  accepted. The console then prints `disks: WRITABLE (log stick):
  usb-msc0p1 ...`. A failed root-ro/root-rw boot still leaves its log. Under
  the root policies the log probes the stick only after root mounting has
  finished, so the stick's I/O never delays the root. Lines from before then
  are saved retroactively.
- **The boot stops visibly, never degrades.** A failed `root=` mount under
  either root policy prints `root-mount: narf.disks=... ROOT MOUNT FAILED:
  <reason>; NOT falling back` plus the btrfs refusal line. It does not fall
  back to the initramfs or another disk.
- **btrfs write-safety gate.** This mirrors Linux `open_ctree` /
  `btrfs_check_features`. Before anything can write (log replay included),
  a read-write btrfs mount is refused and logged as
  `btrfs <uuid>: REFUSING read-write mount: <reason>` when any of these hold:
  - an incompat or compat_ro bit outside what the writer maintains;
  - a free-space tree without its valid bit (or BGT without FST);
  - no free-space tree on non-mixed block groups;
  - `BTRFS_SUPER_FLAG_ERROR` or any superblock flag besides `WRITTEN`
    (seeding, metadump, fsid or csum change in progress);
  - generation 0;
  - a balance item, reloc roots, or a started or suspended device replace.

  Under `root-rw` the gate also requires one device, CRC32C or xxHash64 checksums, 4 KiB sectors,
  a power-of-two nodesize of 4–64 KiB, a valid free-space tree and an empty
  log tree (`log_root == 0`; mount once on Linux to replay a dirty log). Its
  incompat set is limited to `MIXED_BACKREF DEFAULT_SUBVOL COMPRESS_LZO
  COMPRESS_ZSTD BIG_METADATA EXTENDED_IREF SKINNY_METADATA NO_HOLES` and its
  compat_ro set to `FREE_SPACE_TREE FREE_SPACE_TREE_VALID BLOCK_GROUP_TREE`.
- **One writer per filesystem.** Every btrfs mount of an fsid is a view of
  one shared core: one transaction, one allocator, one superblock commit. So
  under `root-rw` all seven fstab subvolumes (`/`, `/home`, `/root`, `/srv`,
  `/var/cache`, `/var/tmp`, `/var/log`) are writable together. The gate
  runs once per core. A read-write mount of a refused core fails with `EROFS`,
  which `mount(8)` retries read-only. Every other fsid and device stays
  read-only at the block layer.
- **Status on this host.** The CachyOS root has compat_ro `0xb`
  (`FREE_SPACE_TREE FREE_SPACE_TREE_VALID BLOCK_GROUP_TREE`) and incompat
  `0x371`, and the writer maintains all of it, block-group tree included, so
  `root-rw` writes it. The gate refuses only if the superblock read at boot
  shows a pending log tree (an unclean Linux shutdown), an error flag, or a
  running balance or replace. Compare with the real superblock using `sudo
  btrfs inspect-internal dump-super
  /dev/disk/by-uuid/<ROOT_UUID>`.
- **What the writer does to a CachyOS volume.**
  - New data is written uncompressed, which is valid under
    `compress=zstd:1`.
  - Touched zstd/LZO extents are rewritten uncompressed.
  - `chattr +C` journals (`NODATASUM`) get no checksums.
  - Freed extents' checksums are removed from Linux's merged csum items.
  - Data goes to DATA block groups and tree blocks to METADATA ones.
  - The free-space tree is maintained.
  - The v1 space cache is invalidated by the generation bump.
  - `discard=async` is accepted and ignored (NARF never discards).
  - Options that would change unmaintained state (`clear_cache`,
    `space_cache=v1`, `nodatasum`, `rescue=`, `degraded`, `device=`) are
    refused.
- **Interop test.** `cargo narf smoke btrfs-rootrw-interop` builds a CachyOS-shaped
  image unprivileged and boots it under `root-rw`. The image has GPT, an ESP,
  btrfs with nodesize 16K, crc32c, FST, no-holes, `--compress zstd:1`, the
  seven `@` subvolumes and `+C` journals. It is built twice, with the host's
  exact flags (block-group tree) and without them. Each image gets four
  boots:
  - `@`: pacman db add and remove, `/etc/hostname` replace, a zstd-file
    overwrite, an unlink;
  - `@home`;
  - `@log`: journal append, rotate and vacuum;
  - `fstab`: all six other subvolumes mounted rw through the shared core and
    written.

  After each boot the test requires host `btrfs check --readonly
  --check-data-csum` to be clean and the GPT and ESP to be byte-identical. At
  the end, `btrfs restore` content must match in all seven subvolumes.
  `--bgt=refused` checks the opposite case (a writer without BGT support).
  `cargo narf smoke btrfs-crash-smoke [--bgt]` checks fsync durability across a
  SIGKILL. A host `mount -o loop,ro` runs only with passwordless sudo.
- **Before a real `root-rw` boot**, take a read-only snapshot on CachyOS
  (`sudo btrfs subvolume snapshot -r / /.snapshots/pre-narf`) and keep a
  backup of `/home`. Shut NARF down cleanly (`sync`, then power off). Back on
  CachyOS, run `sudo btrfs scrub start -B /` and check `dmesg` for btrfs
  errors.

## Storage encryption and LUKS

NARF has a real encrypted-block implementation, but that does not yet make an
ordinary encrypted CachyOS installation bootable through the native package.

| Capability | Current status |
| --- | --- |
| Open common LUKS1 volumes | Implemented for AES-XTS/`plain64` with bounded PBKDF2 profiles |
| Open common LUKS2 volumes | Implemented for one normal AES-XTS/`plain64` crypt segment with bounded PBKDF2 or Argon2i/Argon2id keyslots |
| Read and write the unlocked payload | Implemented; LUKS metadata itself is opened read-only |
| Supply a key from a measured NARF initramfs | Implemented with `rd.luks.key=/path` and optional `rd.luks.uuid=<uuid>` |
| Prompt interactively for a passphrase during boot | Implemented: `rd.luks.prompt=console` (built-in keyboard, US layout; serial too) or `rd.luks.prompt=serial`, with `rd.luks.uuid=<container-uuid>` |
| Format LUKS, edit keyslots, repair metadata, use integrity profiles, or resume reencryption | Not implemented |
| Unlock an installed CachyOS root from the current Arch package entry | Not integrated; use a native `efi-image` with the prompt (below) |

The keyfile path names a file *inside the staged NARF initramfs*, not a path on
the still-locked root filesystem. The current Arch package boots built-in
userspace and does not add the kernel arguments below.

An installed encrypted root is unlocked with the passphrase prompt. Never use a
keyfile for it: the image sits unencrypted on the ESP, so a key inside it
unlocks the disk for anyone who can read the ESP. Never copy a production
passphrase into a development image, and do not remove encryption from the
CachyOS installation to test NARF.

The prompt runs in the kernel while the root mounts, before PID 1. It prints
`LUKS <uuid> passphrase (no echo): ` and reads the built-in keyboard (and the
serial console, if there is one). Each keystroke goes only to the prompt: not to
the console, not to any `/dev/input/event*` node. Enter submits, Backspace
deletes a character, Ctrl-U clears the line, and Escape or Ctrl-C gives up. A
wrong passphrase prints `No key available with this passphrase.` and asks again,
up to `rd.luks.tries=` times (default 3). Each attempt waits at most
`rd.luks.timeout=` seconds (default 90, at most 300). USB keyboards are
best-effort at this stage of boot; use the built-in one.

A read-only trial of a LUKS root (nothing on the disk is written; systemd runs on
a tmpfs overlay), chainloaded from GRUB like any native image. Here
`<LUKS_UUID>` is the container's own UUID, the one `lsblk -f` shows for the
`crypto_LUKS` partition. Under `root-ro` and `root-rw`, `root=UUID=` names the
container too, not the filesystem inside it: the disk policy designates the
partition by its own identity
([block spec](../block/specification/spec.md)).

```sh
cargo narf build efi-image --output target/narf-root-ro.efi \
  --cmdline "narf.disks=root-ro root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 systemd.unit=multi-user.target"
```

`init=/usr/lib/systemd/systemd` on the command line selects the systemd PID 1 kernel build, as
`--root-policy` does for `grub-image`.

The unlocked root is what the CachyOS initrd would have left behind: the
device-mapper mapping `luks-<LUKS_UUID>` (`/dev/dm-0`, DM UUID
`CRYPT-LUKS1-…` or `CRYPT-LUKS2-…`), and `/` is mounted from
`/dev/mapper/luks-<LUKS_UUID>`. `rd.luks.name=<LUKS_UUID>=<name>` gives it
another name, as it does for a systemd initrd; the name must be the one the
installed `/etc/crypttab` uses (the installer writes `luks-<LUKS_UUID>`). The
installed system's `systemd-cryptsetup@luks-<LUKS_UUID>.service` then reports
`Volume luks-<LUKS_UUID> already active.` and succeeds, udev creates
`/dev/mapper/luks-<LUKS_UUID>`, and the `dev-mapper-luks…` device unit the
fstab root entry names becomes active. NARF never removes the mapping while the
root is mounted: `cryptsetup close`, `dmsetup remove` and `dmsetup suspend` on
it fail with "Device or resource busy". The crypttab keyfile is not used: the
volume is already open.

#### An ext4 root, read-write

`narf.disks=root-rw` takes an ext4 root as well as a btrfs one, the
LUKS-unlocked root above included:

```sh
cargo narf build efi-image --output target/narf-root-rw.efi \
  --cmdline "narf.disks=root-rw root=UUID=<LUKS_UUID> rd.luks.uuid=<LUKS_UUID> \
rd.luks.prompt=console init=/usr/lib/systemd/systemd systemd.zram=0 systemd.unit=multi-user.target"
```

- **Journaled, as Linux.** On a root with a journal (the CachyOS default),
  NARF writes metadata through it: each operation's changes commit
  together, every few seconds and at every `fsync`, and file data reaches
  the disk before the commit that references it (`data=ordered`).
  - While NARF has the root read-write, `dumpe2fs -h` shows
    `Filesystem state: clean` with `needs_recovery`, as under Linux.
  - A remount read-only or an unmount empties the journal and clears
    `needs_recovery`.
  - After a NARF crash, the next mount, NARF's or CachyOS's, replays the
    journal: the root comes back as of the last commit, with no full
    e2fsck.
- **Without a journal** (`^has_journal`), NARF writes metadata in place in an
  order where a crash leaves only what e2fsck repairs: a leaked block, a
  directory entry reachable twice, a link count one too high. A read-write
  mount then clears the clean bit, as Linux does without a journal, and
  after a crash the next fsck runs a full check.
- **The gate.** The root mounts read-only instead, with the reason on the
  boot banner, when the filesystem:
  - has recorded errors or was not cleanly unmounted (run e2fsck);
  - has features NARF cannot write: quota, project, bigalloc, verity,
    legacy `gdt_csum`;
  - has a default directory hash other than legacy, half-MD4 or TEA.

  A journal needing recovery is replayed at mount, and files a crash left
  deleted-but-open (the orphan file) are released then, as CachyOS does at
  its next mount.

  A root with an incompat feature NARF cannot read (`meta_bg`,
  `inline_data`, `encrypt`, `casefold`, `largedir`, `ea_inode`, `mmp`) does
  not mount at all. A mkfs.ext4 default root (metadata_csum, 64bit,
  flex_bg, orphan_file, dir_nlink, huge_file) passes.
- **Before the first `root-rw` boot**, back up the root. Then boot the
  `root-ro` image above once, to prove the unlock and the mount with nothing
  written. Shut NARF down cleanly (`systemctl poweroff`). Back in CachyOS,
  `sudo dumpe2fs -h "$(findmnt -no SOURCE /)" | grep -i state` must say
  `clean`.
- **Testing.** The writer runs against real `mkfs.ext4` images on the host
  (`cargo narf smoke ext4-host-rw`, judged by `e2fsck -fn`, debugfs and a NARF
  remount) and in QEMU. It has not been validated on hardware.

The exact accepted profiles and work limits are documented in the
[encrypted-block specification](../block/specification/encrypted.md).

## Filesystem status

CachyOS offers Btrfs, XFS, ext4, F2FS, and ZFS. Its default Btrfs layout uses
multiple subvolumes and Zstd compression. NARF's most supported and recommended
root filesystem for current installation experiments is **ext4**.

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
volume. Use a clone or a disposable image until the exact NARF driver, mount
options, userspace, and shutdown path have passed an end-to-end test.

## Driver readiness

A driver being present in the source tree does not mean every device ID,
firmware revision, interrupt topology, and laptop wiring has passed on real
hardware. Start from the proven QEMU devices and treat physical hardware as a
bring-up target.

| Area | Best-tested path | Current physical-hardware caveat |
| --- | --- | --- |
| Storage | QEMU virtio-blk and NVMe | NVMe, AHCI, USB mass-storage, and other transports are in-tree, but machine-specific silicon coverage varies. Do not continue toward a root mount if the controller or disk did not bind cleanly. |
| Wired networking | QEMU e1000; its live acceptance test covers TCP, UDP, and DNS, including the loadable-module path | e1000/e1000e, igc, Realtek, ixgbe, mlx5, and other drivers have different maturity levels. Match the exact PCI ID; use QEMU e1000 or a known supported wired adapter when the onboard NIC is not ready. |
| Wi-Fi | Software and protocol tests; ath11k has a PCI/power-up smoke for QCNFA765/WCN6855 (`17cb:1103`) | iwlwifi's AX210+/Sc/BE211 path still needs silicon validation and real-supplicant acceptance. For QCNFA765, run the normal-boot ath11k scan pass below to qualify MHI, firmware, and the radio; do not depend on Wi-Fi for the first boot. |
| Graphics | QEMU Bochs, virtio-gpu and firmware-framebuffer simpledrm paths | Phoenix/HawkPoint native rendering is opt-in with `amdgpu.phoenix_native_display=1 amdgpu.rdna2_accel=1`. Its late native KMS removes the overlapping simpledrm card after inherited-mode admission. Native client submission and display are locally tested; silicon desktop acceptance remains pending. The QEMU simpledrm greeter uses llvmpipe and does not qualify native rendering. |
| Input and USB | QEMU input plus xHCI USB HID paths | xHCI, USB keyboard/mouse, i8042, and I2C-HID foundations exist, but laptop touchpads and platform wiring still need machine-specific validation. Keep a USB keyboard and serial fallback. |
| Audio, power, suspend, and thermal | QEMU or software tests for individual pieces | Not first-boot acceptance criteria. Avoid suspend/resume during initial hardware testing. |

Devices that require firmware must use firmware staged and authorized for
NARF. Installed Linux modules, DKMS output, and a Linux driver's private
firmware-loading path are not interchangeable with a NARF module or driver.
Distribution maintainers can package an out-of-tree NARF driver as a built-in
or runtime module without editing this repository; see
[external kernel composition](extending/composition.md) and the
[runtime-module guide](extending/modules.md).

### Firmware for a hardware-specific test image

CachyOS normally stores device firmware under `/usr/lib/firmware` (with
`/lib/firmware` resolving to the same hierarchy). NARF's importer can copy a
single vendor subtree into the ignored `target/firmware` staging area,
decompress Arch-style `.zst` entries, and wrap each blob in the NARF firmware
format:

```sh
cargo narf firmware import-firmware \
  --source /usr/lib/firmware \
  --vendor iwlwifi \
  --skip-existing
cargo narf build image --arch=x86_64
```

With a partitioned root, firmware not selected for the initramfs is staged at
`/lib/firmware` on that root. Firmware needed before the root can mount must be
selected explicitly, for example with `--initramfs-firmware "vendor/*"` on
the `image` command. Import only the vendor required for the test; a complete
host firmware tree can make the image unnecessarily large.

The normal development image enables the explicit unsigned-firmware bring-up
policy and logs each unsigned handout. A distribution build must instead sign
the wrapped payloads and embed the authorized public keys as described in the
[firmware specification](../firmware/specification/spec.md). Never treat a
blob's presence in CachyOS as proof that the matching NARF driver is complete.

The mounted root's own firmware is also used. When a driver requests a blob
that no earlier source supplied, the kernel looks it up in the root's
`/lib/firmware` as Linux's `request_firmware` does: `<name>`, then
`<name>.zst`, under `updates/` first, following CachyOS's `/lib -> usr/lib`
link and linux-firmware's per-file aliases. It decompresses `.zst` files itself
(bounded to 128 MiB; malformed, truncated or checksum-failing files are
refused). `.xz` files are not supported. A file installed by linux-firmware is
not signed for NARF, so it is used only by a build with the unsigned-firmware
bring-up policy, and each hand-out is logged. A production (signed-only) build
refuses it and falls back to the initramfs copy, if there is one.

#### AMD Phoenix / HawkPoint firmware

This is the iGPU of the ThinkPad P14s Gen 5 AMD (HawkPoint1, `1002:1900`) and
other Phoenix machines (`1002:15bf`, `1002:15c8`): GC 11.0.1, DCN 3.1.4,
PSP 13.0.4, SDMA 6.0.1, VCN 4.0.2.

NARF's native display handoff for this family has not run on the silicon, so
it is **off by default**. Without `amdgpu.phoenix_native_display` on the
kernel command line, the handoff is refused before any firmware is opened,
the boot framebuffer keeps the display, and the driver only attaches to the
display firmware the platform already runs (for USB-C DisplayPort). Staging
the firmware below does not change that. To opt in, add
`amdgpu.phoenix_native_display=1` (or the bare flag) to the command line. With
it on, the handoff uses the firmware from the initramfs if it is there.
Otherwise it waits until the root filesystem is mounted and requests the
PSP TOC, DMCUB and enabled graphics assets from it as above. Missing or
invalid assets refuse startup before any graphics payload is uploaded.

The Phoenix set is the 13 names the driver lists for this family
(`PHOENIX_FW` in `drivers/gpu/src/amdgpu.rs`). They match Linux's
`MODULE_FIRMWARE` entries for these IP versions (`psp_v13_0_4.c`,
`gfx_v11_0.c`, `imu_v11_0.c`, `mes_v11_0.c`, `sdma_v6_0.c`, `amdgpu_vcn.c`,
`amdgpu_dm.c`):

| Blob | IP |
| --- | --- |
| `amdgpu/psp_13_0_4_toc.bin`, `amdgpu/psp_13_0_4_ta.bin` | PSP 13.0.4 (linux-firmware aliases of `psp_13_0_11_*`) |
| `amdgpu/gc_11_0_1_pfp.bin`, `_me`, `_mec`, `_rlc` | GC 11.0.1 command processor and RLC |
| `amdgpu/gc_11_0_1_imu.bin` | GC 11.0.1 IMU |
| `amdgpu/gc_11_0_1_mes.bin`, `_mes_2`, `_mes1` | GC 11.0.1 MES |
| `amdgpu/sdma_6_0_1.bin` | SDMA 6.0.1 |
| `amdgpu/vcn_4_0_2.bin` | VCN 4.0.2 (linux-firmware alias of `vcn_4_0_0`) |
| `amdgpu/dcn_3_1_4_dmcub.bin` | DCN 3.1.4 DMCUB |

With acceleration enabled (the default), handoff prepares the complete set
before uploading. `amdgpu.rdna2_accel=0` selects display-only startup with
TOC/DMCUB. To stage the whole set in the initramfs of an EFI test image
(the importer writes only under the ignored `target/firmware`):

```sh
cargo narf firmware import-firmware --source /usr/lib/firmware --vendor amdgpu
cargo narf build efi-image \
  --initramfs-firmware 'amdgpu/psp_13_0_4_*' \
  --initramfs-firmware 'amdgpu/gc_11_0_1_*' \
  --initramfs-firmware 'amdgpu/sdma_6_0_1.bin' \
  --initramfs-firmware 'amdgpu/vcn_4_0_2.bin' \
  --initramfs-firmware 'amdgpu/dcn_3_1_4_dmcub.bin'
```

Against a current linux-firmware these five patterns select exactly those 13
files. The same list is `INITRAMFS_GLOBS` in
`drivers/gpu/src/amdgpu_phoenix_handoff.rs`, and a kernel test checks it
against `PHOENIX_FW`. Each blob is wrapped with the importer's unsigned
trailer, so it is used only by a build with the unsigned-firmware bring-up
policy (the default for `efi-image`).

The opt-in now prepares the complete GC11 F32 graphics set before PSP upload,
including separate scheduler/KIQ MES images, and waits for Phoenix's RLC
autoload proof before starting the kernel engine coordinator. With rootfs
firmware, startup also waits for graphics assets when acceleration is enabled;
TOC and DMCUB alone are insufficient. Scheduler MES tries `_mes_2.bin`, then
the legacy `_mes.bin` only when missing. Partial or cancelled uploads retain
their TMR and cannot restart through the normal path.

The Phoenix native client path now transfers the tested GFX/compute queues,
proves the common production submission frames and publishes accelerated
DRM/INFO only after those proofs. A separate fixed-mode KMS owner can adopt
the verified inherited panel and page-flip pinned GPU buffers directly.
These paths still require Phoenix silicon validation.
An AMDGPU desktop test must show the compositor using AMD/radeonsi and GPU
jobs completing, then verify writes across reboot and clean shutdown. A
software renderer (llvmpipe, softpipe or lavapipe) fails that test. The older
RX 6750 XT/Navi22 passthrough evidence covers a different ASIC; it does not
qualify HawkPoint. See [the GPU contract](../drivers/gpu/specification/spec.md#phoenix--hawkpoint-graphics-firmware).

For a firmware/engine startup image without the Mesa payload, build a separate artifact
with the opt-in embedded. This image enters NARF's console environment;
it does not start a software-rendered desktop:

```sh
cargo narf build efi-image --arch=x86_64 \
  --output target/narf-phoenix-startup-logged-x86_64.efi \
  --cmdline 'console=tty0 narf.disks=boot-only amdgpu.phoenix_native_display=1 amdgpu.rdna2_accel=1 narf.bootlog=phx-20261203 log_buf_len=8M' \
  --initramfs-firmware 'amdgpu/psp_13_0_4_*' \
  --initramfs-firmware 'amdgpu/gc_11_0_1_*' \
  --initramfs-firmware 'amdgpu/sdma_6_0_1.bin' \
  --initramfs-firmware 'amdgpu/vcn_4_0_2.bin' \
  --initramfs-firmware 'amdgpu/dcn_3_1_4_dmcub.bin'
```

`console=tty0` selects the laptop's framebuffer/keyboard for the login
console. With no `console=` option, `/dev/console` prefers serial `ttyS0`;
kernel boot text can still appear on the screen while getty's prompt goes
only to the UART.

Persistent capture needs a connected FAT USB mass-storage volume with
`NARFLOG.ID` in its root containing exactly `phx-20261203` (no newline).
The logger writes `narf-boot-<n>.log` only to that matched USB volume.
The internal ESP is not a logging target, and boot-only does not mount a
writable installed root. Without the USB volume, these arguments do not
provide persistent capture. The logger starts after the executor/USB
supervisor; a stall before that point still needs the last visible screen
or external serial capture.

Capture the `amdgpu: phoenix` stage lines through `ReadTopology: complete`
and its ready report. A failed stage or timeout must be resolved before
Mesa client tests; fixture passes do not establish engine startup on silicon.
New MES11 firmware (scheduler revision >=0x52) must also complete its second
resource command. The owned cleaner-fence page stays quarantined on failure.
HawkPoint's NBIO7.7 revision reader uses strap dword0x15, not the older
7.x default0x11. This build does not install a boot entry or write a disk.

#### Native Phoenix client rendering checkpoint

The current local checkpoint is `target/narf-phoenix-render-x86_64.efi`.
It contains the current native GPU kernel, the thirteen firmware entries
and a self-contained Mesa26.2.4-arch3.1 rendering payload. The older
`narf-phoenix-startup*.efi` files predate native client submission and are
not the rendering checkpoint. This build does not install an EFI file,
change BootNext or boot the laptop.

After logging in with the public bring-up fixture `root` / `narf`, run:

```sh
busybox sh /gpu/launch.sh
```

This uses the existing static BusyBox to mount the payload's device/runtime
views and execute its normal dynamic binaries. It requires AMD GBM/EGL
contexts, correct rendered triangle readback and an AMD RADV device.
`MESA-AMD-OK` / `PHOENIX-RENDER-EXIT=0` is the rendering gate; a missing GPU,
software fallback, wrong pixels or probe failure yields `MESA-AMD-FAIL` and
nonzero exit. Explicit software-renderer exercises and video workload
probes are disabled. Detailed per-step logs remain in the payload's tmpfs
at `/gpu/tmp/mesa-amd`. `busybox sh /gpu/launch-serial.sh` sends the same
run to ttyS0 for a serial fixture.

The checkpoint embeds `console=tty0`, `narf.disks=boot-only`, native
Phoenix/acceleration opt-ins, `amdgpu.gpu_recovery=0`, the marked USB bootlog
token above and `log_buf_len=8M`. Automatic recovery is disabled for the
first hardware fault transcript. Internal disks are not a writable root.
The kernel USB logger still needs its marked FAT volume and begins after
the executor/USB supervisor; the tmpfs probe logs are not persistent.

The cached CachyOS libraries contain AVX-512 instructions. The local VM
payload check therefore uses KVM with host CPU features and PS/2 input,
with host serial capture and no GPU passthrough. With no AMD device attached,
that check requires the hardware gate to fail. A separate Linux-host run
passes AMD GBM/EGL readback on the Radeon780M. Neither result proves
NARF's Phoenix hardware path. The native GPU still needs that silicon
rendering gate, followed by visible KWin output and the writable desktop.
Payload/source hashes, reproduction scripts and validation transcripts are
recorded in the amdgpu-fw resume report; generated libraries/firmware are
not committed.

#### Linux wireless regulatory database

NARF includes the standard upstream `wireless-regdb` database and verifies
its `regulatory.db.p7s` signature during the build against the public
certificates shipped by Linux. Install the OpenSSL CLI on the build host.
No private key, separate NARF policy signing setup or extra initramfs
firmware selection is needed for the default database.

Boot starts with the database's world (`00`) rules. `iw reg get` reports the
active shared policy. A privileged `iw reg set CC` selects an actual country
from the authenticated database; use the country where the device operates.
The driver still applies its hardware, calibration, power and channel limits.
Policy changes may require a driver restart under its existing safety rules.
Unsupported rule features are conservatively excluded or rejected; this
does not establish complete Linux radio compatibility.

To use an updated upstream-signed database from the installed Linux package,
set the directory when building:

```sh
NARF_WIRELESS_REGDB=/usr/lib/firmware \
  cargo narf build image --arch=x86_64
```

Keep the device's required vendor-firmware selections. The directory must
contain both `regulatory.db` and `regulatory.db.p7s`; a missing or invalid
signature fails the build. Trust comes from the fixed upstream public
certificates, never a certificate supplied inside the signature. Rebuild
to incorporate database updates; runtime loading of replacement Linux
databases is not implemented. See [asset provenance and update rules](../firmware/regdb/README.md).

An explicit signed deployment policy can still override the Linux default.
Its country and channel/power rules use [NRGD format](../wireless/specification/spec.md#35-deployment-regulatory-policy),
with a detached Ed25519 signature over `BLAKE3(payload)` (64 raw bytes) and
a raw 32-byte public key. Package that policy using:

```sh
cargo narf firmware pack-firmware \
  --name wireless-regulatory.bin \
  --payload /absolute/path/deployment/policy.nrgd \
  --signature /absolute/path/deployment/policy.sig \
  --public-key /absolute/path/deployment/signer.pub
```

For this optional override, the kernel must also trust that public key. Set
`NARF_FIRMWARE_TRUSTED_KEYS` to an absolute path to a text file containing
one 64-digit hexadecimal Ed25519 public key per line; this is separate from
the raw public-key file used by `pack-firmware`. An unconfigured build trusts
no firmware signers. Include the policy in the early firmware selection:

```sh
NARF_FIRMWARE_TRUSTED_KEYS=/absolute/path/deployment/trusted-keys.txt \
  cargo narf build image --arch=x86_64 \
  --initramfs-firmware wireless-regulatory.bin
```

Signing is external to the image builder; it does not need the private key.
The unsigned vendor-firmware allowance does not permit an unsigned deployment
override. A rejected explicit policy prevents boot fallback to the world
domain; a country hint cannot relax an active deployment override. Runtime
policy staging does not revoke an already active snapshot: its trusted owner
must clear or replace the shared installation under the driver's existing
policy-change rules.

#### QCNFA765 / WCN6855 (`17cb:1103`) first radio pass

The Qualcomm QCNFA765 enumerates as a WCN6855 HW2.1 PCI function. Import only
the ath11k firmware, include its HW2.1 subtree in the initramfs, and request a
scan during a normal boot (not a `kernel-test` boot):

```sh
cargo narf firmware import-firmware \
  --source /usr/lib/firmware \
  --vendor ath11k \
  --skip-existing
cargo narf disk usb-image --arch=x86_64 \
  --initramfs-firmware "ath11k/WCN6855/hw2.1/*" \
  --cmdline "ath11k.scan=1"
```

The pass is successful only after the console shows the WCN6855 HW2.1 probe,
firmware/MHI bring-up, a registered `wlan*` data path, and scan results. The
kernel-test PCI smoke intentionally stops before those asynchronous stages; it
validates the bound device, revision, firmware directory, and MSI layout only.

To run the same driver as a loadable module (`ath11k.ko`, built from the same
source; see `drivers/wireless/specification/spec.md` §4.2), stage the module,
step the built-in PCI claim aside, and pass the parameters on the kernel
command line:

```sh
cargo narf disk usb-image --arch=x86_64 \
  --module-crate drivers/wireless/ath11k --allow-unsigned-modules \
  --features narf-drivers-wireless/ath11k-module-only \
  --initramfs-firmware "ath11k/WCN6855/hw2.1/*" \
  --cmdline "ath11k.ssid=<ssid> ath11k.passphrase=<passphrase>"
```

`ath11k.scan=1` alone scans and prints the results. The boot log shows these
lines in order:

1. `modules: autoloaded ath11k from lib/modules/narf_drivers_wireless_ath11k.ko`;
2. the WCN6855 probe;
3. MHI mission mode;
4. `qmi: FW_READY`;
5. `wlan… registered`;
6. the scan list;
7. the association.

The module build carries the station path. It has firmware crash recovery,
suspend/resume, and userspace-supplicant support (WPA2/WPA3-Enterprise). It
has no AP, P2P or monitor mode, and no WoWLAN. Keep Ethernet (`r8169`)
attached for logs.

The `hw2.1` files are symlinks into `hw2.0`. The import follows them; the
`nfa765/` subdirectory is a Devicetree-only variant and is not used on this
laptop.

## CPU and isolation status

NARF selects its x86_64 domain backend at boot. It uses PKS when exposed by
the CPU and otherwise attempts the PCID page-table backend used by current AMD
laptops and many older Intel machines. The selected backend is printed in the
boot log.

PKS has suitable QEMU fault coverage. The PCID policy has structural tests,
but the enforcement path has not yet executed on the project's available
hardware runners. If neither PKS nor PCID is available, boot can continue
without a domain enforcer. Such a boot may still help driver bring-up, but it
must not be reported as proving NARF's cross-domain security properties. See
[Domain backends](DOMAIN_BACKENDS.md) for the exact boundary.

## Native Arch package on UEFI or legacy BIOS

A release may provide an Arch package named like:

```text
narf-kernel-<version>-1-x86_64.pkg.tar.zst
```

Inspect it before installation:

```sh
pacman -Qip ./narf-kernel-<version>-1-x86_64.pkg.tar.zst
pacman -Qlp ./narf-kernel-<version>-1-x86_64.pkg.tar.zst
```

Install it as an additional kernel target:

```sh
sudo pacman -U ./narf-kernel-<version>-1-x86_64.pkg.tar.zst
```

Developers can build the same package locally:

```sh
cargo install --path build/cargo-narf
cargo narf pkg detect
cargo narf pkg install --version 0.5.0 \
  --limine-efi /usr/share/limine/BOOTX64.EFI \
  --dry-run
cargo narf pkg install --version 0.5.0 \
  --limine-efi /usr/share/limine/BOOTX64.EFI
```

Use the path from CachyOS's `limine` package. If the machine does not use
Limine as its primary manager, installing that package supplies build input;
it does not by itself change the active boot manager or firmware default.

The package installs `/boot/narf-kernel-<version>`, the package-owned UEFI
source payload under `/usr/lib/narf/uefi`, the `narf-uefi` administrator tool,
and `/etc/grub.d/42_narf`. When a FAT ESP is mounted at `/efi`, `/boot`, or
`/boot/efi`, its package hook also installs:

```text
/EFI/NARF/narf.efi
/EFI/NARF/narf-frame
/EFI/NARF/limine.conf
/boot/limine/limine.conf
/loader/entries/narf.conf
```

These are ESP-relative paths. For example, when the ESP itself is mounted at
`/boot`, its ESP-relative `/boot/limine/limine.conf` appears on the host as
`/boot/boot/limine/limine.conf`.

The `/boot/limine/limine.conf` copy is a marked GRUB-chainload fallback. The
installer does not overwrite an unrelated file at that path. It also skips
that fallback when another Limine EFI application is already present, then
reports a warning so that installation's existing Limine policy can remain in
control.

It does not replace or remove any CachyOS kernel, write UEFI NVRAM variables,
or change the default entry.

Before rebooting, verify the package and ESP payload:

```sh
pacman -Ql narf-kernel
grub-file --is-x86-multiboot2 /boot/narf-kernel-<version>
sudo narf-uefi status
```

If CachyOS already manages an enrolled Secure Boot policy with `sbctl`, sign
the NARF loader after package installation. This explicit choice persists and
future package upgrades re-sign the replacement loader:

```sh
sudo sbctl status
sudo narf-uefi install --sign-with-sbctl
sudo narf-uefi status
sudo sbctl verify /boot/EFI/NARF/narf.efi
```

Adjust the final path to the actual ESP mount point. Do not create or enroll
keys solely for this test without first accounting for CachyOS, Windows,
firmware updates, and option ROM trust. NARF never changes PK, KEK, `db`, MOK,
or the firmware Secure Boot setting. See
[UEFI Secure Boot](SECURE_BOOT.md) for the trust-chain and recovery model.

If `status` says no ESP is mounted, identify and mount the actual ESP, then
install explicitly. Do not substitute the root or data partition:

```sh
findmnt -t vfat
sudo narf-uefi install --esp /boot
sudo narf-uefi status --esp /boot
```

Replace `/boot` with the mount point reported on the machine. On UEFI GRUB,
the generated entry searches for the recorded ESP filesystem UUID, so another
disk or USB with an older `/EFI/NARF/narf.efi` cannot take precedence.
Regenerate `/boot/grub/grub.cfg` after a manual install and verify that the
NARF entry contains `chainloader`:

```sh
sudo grub-mkconfig -o /boot/grub/grub.cfg
grep -n -A12 -B1 "NARF <version>" /boot/grub/grub.cfg
```

On legacy BIOS the same generator searches first for
`/narf-kernel-<version>` and then `/boot/narf-kernel-<version>`, selecting the
filesystem that actually owns the file before issuing `multiboot2`.

No manual menu edit is needed for systemd-boot: it reads
`/loader/entries/narf.conf`. rEFInd discovers `/EFI/NARF/narf.efi`. On a
CachyOS Limine installation, the hook asks `limine-entry-tool` to register the
same EFI application; if the tool reports a warning, reinstall it explicitly
with `narf-uefi install` after confirming the ESP and active manager.

For an existing hardware-test Limine menu that directly loads
`boot():/boot/narf-frame`, adopt that config so the package also updates the
kernel the menu actually selects:

```sh
sudo narf-uefi install --esp /boot/efi \
  --limine-config /boot/efi/boot/limine/limine.conf
sudo narf-uefi status --esp /boot/efi
```

Use the actual ESP and config path. The config must contain exactly one NARF
Multiboot2 entry. Its command line, writable-root policy, graphical target,
and firmware modules remain intact. The selected kernel must report
`host Limine kernel matches package: yes` before rebooting; checking only
`/EFI/NARF/narf-frame` does not verify the old `/boot/narf-frame` target.
The adopted config is remembered for future package upgrades.

When building a package for this installed-root Plasma test, first build the
production systemd kernel, then package that exact artifact with
`--skip-build`:

```sh
cargo narf build build --arch=x86_64 \
  --features boot-init,cgroup-all,container,firmware-allow-unsigned
cargo narf pkg package --version 0.5.0 --skip-build \
  --limine-efi /usr/share/limine/BOOTX64.EFI
```

`boot-init` enables `init=`; the cgroup and namespace features support
the distro's systemd services. Do not package the canonical artifact left
by a kernel-test run. The normal package build serves NARF's built-in
userspace and does not enable these installed-root features automatically.

Installing a newer `narf-kernel` package upgrades the same package name,
removes the previous package-owned NARF image, and regenerates GRUB. It does
not retain an automatic older-NARF rollback entry. The separately installed
`linux-cachyos` package remains the recovery path and should stay the default.

At the GRUB menu, leave CachyOS as the default and select the NARF entry only
for the test. The current entry boots NARF's built-in userspace and does not
need a CachyOS-generated initramfs.

To remove the package and regenerate GRUB entries:

```sh
sudo pacman -R narf-kernel
```

Package removal invokes `narf-uefi remove` and regenerates GRUB when present.
The ESP must be mounted during removal. If it is currently unmounted, mount it
and run `sudo narf-uefi remove --esp <mount-point>` *before* `pacman -R`; the
package cannot clean an unmounted filesystem after its helper has been removed.

## Pre-hardware validation gate

Run `cargo narf smoke cachyos-gate` before booting the installed CachyOS root
under NARF on the real machine, and again after every change to storage,
btrfs, the disk policy or the systemd path. It boots the same
`cargo narf build grub-image` bundle that goes on the host's ESP, against disk
images that have the host's shape, and prints one PASS/FAIL row per check.
It exits nonzero if any row fails. It never opens a host block device.
Everything it writes is a regular file under `target/cachyos-gate/` (or
`--work-dir`).

```sh
cargo narf smoke cachyos-gate                       # full matrix (Gates A/B)
cargo narf smoke cachyos-gate --cases ro,rw         # a subset, in matrix order
cargo narf smoke cachyos-gate --crash-runs 3 --cycles 3 --seed 42
cargo narf smoke cachyos-gate --skip-build --cases linux   # reuse the staged bundles
cargo narf smoke cachyos-gate --real-root /mnt/sabrent/narf-gatec/cachyos-root-copy.img \
  --work-dir /mnt/sabrent/narf-gatec/work      # Gate C (see below)
```


### What it boots

| Piece | Gate | Host |
| --- | --- | --- |
| Machine | QEMU q35, OVMF (split CODE + a private VARS copy, so OVMF never writes `\NvVars` to an ESP), 4 vCPUs, 4 GiB, KVM when `/dev/kvm` is usable | A supported UEFI machine |
| NVMe controller 1 (`00:04.0`) | Decoy GPT disk: vfat p1 (1 MiB) + ext4 p2 (64 MiB, one file), separate from the root | An additional data disk |
| NVMe controller 2 (`00:07.0`) | Root disk: GPT vfat ESP p1 + btrfs p2, `boot` device | The selected root disk |
| USB stick | MBR FAT32 with `/NARFLOG.ID` for `narf.bootlog=` | The bring-up stick |
| Boot chain | OVMF -> GRUB -> the bundle's `grub.cfg` stanza -> Limine (`/EFI/NARF/BOOTX64.EFI`) -> NARF | CachyOS GRUB -> the same stanza |

The root disk is the `cachyos-root-smoke` image
(`verification/data/cachyos-root/REGEN_cachyos_root_image.sh`, built
unprivileged on first use): the real CachyOS `base` userspace, `mkfs.btrfs -O
block-group-tree,free-space-tree,no-holes`, crc32c, 16 KiB nodes, 4 KiB
sectors, zstd, the subvolumes `@ @home @root @srv @cache @tmp @log`, and the
host's fstab with the image's own UUIDs. Its superblock carries the host's
feature flags exactly (compat_ro 0xb, incompat 0x371). The gate works on a
reflinked copy, `target/cachyos-gate/root.img`.

GRUB is a `grub-mkstandalone` x86_64-efi image placed at
`\EFI\BOOT\BOOTX64.EFI` on the root disk's ESP. Its embedded `grub.cfg` is
`set timeout=0` plus the bundle's own `grub.cfg` stanza, unchanged, so the
`search --file /EFI/NARF/BOOTX64.EFI` + `chainloader` path that runs on the
host is the path tested. The bundle's `esp/` tree is copied onto the same
ESP, as on the host. The gate builds two bundles:

```sh
cargo narf build grub-image --features cgroup-all,container \
  --root-policy root-ro --root-uuid <image fsid>      # and --root-policy root-rw
```

`--root-policy` makes `grub-image` add the systemd PID 1 features
(`boot-init`, `cgroup-all`, `container`, `firmware-allow-unsigned`), the
configuration `systemd-pid1` uses; `--features cgroup-all,container` is
redundant but harmless. Build the hardware bundle the same way (the full
command is under
[Booting the installed root](#booting-the-installed-root-narfdisksroot-ro--root-rw)).
The gate passes `--bootlog-token <token>`. The resulting command line is
printed in the `topology` row, for example:

```
narf.disks=root-rw root=UUID=<fsid> rootflags=subvol=/@ init=/usr/lib/systemd/systemd systemd.zram=0 narf.bootlog=gate...
```

Each boot logs in on the serial console (`root` / `narf`, the image's test
credentials) and drives the guest from a shell. The write workload writes
under `/narf-gate` on `@`:

- 400 small files, 50 of them fsynced one at a time;
- 100 renames and 100 unlinks;
- a 100 MiB file written through a temporary name, fsynced, then renamed;
- a `TAG` file;
- a file in `/home` if `/home` is writable;
- a journald message, then `journalctl --flush`.

It reports `home=rw|ro`, `journal=persistent|volatile` and the mount options
of `/`, `/home` and `/var/log`. All content is deterministic, so the host can
verify it byte for byte.

### The rows

| Row | Passes when |
| --- | --- |
| `topology` | Both bundles built; the root image's fsid and ESP serial differ from every host disk (the constants above plus `findmnt -no UUID` of `/`, `/boot/efi` and `/home`); its `/etc/fstab` (read with `btrfs restore`) names only the image's own btrfs and ESP UUIDs; no log tree. |
| `1 root-ro` | The getty login prompt is reached and the workload runs on the tmpfs overlay. Afterwards the SHA-256 of the whole root disk and of the decoy is unchanged, and so is the btrfs superblock generation. |
| `2 root-rw` | Login is reached with `/` mounted `rw`, and the workload and a clean `systemctl poweroff` complete. On the host, `btrfs check --readonly` and `btrfs check --readonly --check-data-csum` are clean, and `btrfs restore -r <id of @>` (unprivileged, on the extracted partition file) yields exactly the expected files and content. `log_root` is 0. Every byte outside the btrfs partition (GPT, ESP, slack) and the whole decoy are unchanged. |
| `3 crash xN` | N times, QEMU is SIGKILLed at a uniformly random point (5-95%) of the workload, using the duration measured by row 2 (30 s if row 2 did not run). `btrfs check --readonly` must be clean after each kill. The next NARF root-rw boot must either mount `/` read-write (only allowed when `log_root` is 0), or refuse read-write with the `non-empty fsync log tree` reason while leaving the root partition's hash unchanged. A refusal is followed by one Linux boot, which replays the log, and the runs continue. A final boot judges the last kill. |
| `4 cycles xN` | N consecutive root-rw boot -> workload -> poweroff cycles, each followed by the row 2 host checks: check, check-data-csum, restore, outside-bytes and decoy unchanged, `log_root` 0. |
| `5 linux interop` | The host's own kernel (`/boot/vmlinuz-linux-cachyos`, copied) boots the post-NARF image with systemd, mounts `/` rw, reads the files of the last NARF round (SHA-256 of `big.dat`, a small file), and runs the workload. `btrfs scrub start -B /` must find no errors, and the host checks must then be clean. NARF then boots the image root-rw again, reads the Linux-written files, writes a new round and powers off, and the host checks are clean again (round trip). |
| `boot chain` | Summary of every boot. Each NARF boot must show GRUB's `Booting 'NARF'` within 120 s, NARF's first console line within 180 s more, and its `disks: POLICY` line within 240 s after that. A boot that hangs before the kernel runs (firmware, GRUB or Limine) is killed and retried once, and is listed here. A second hang fails the row that was booting. |

The Linux boot needs no initramfs. The CachyOS kernel has btrfs and
virtio-blk built in (NVMe is a module), so the gate attaches both images as
virtio-blk disks and boots `root=PARTUUID=<p2> rootflags=subvol=/@ rw
console=ttyS0`. vfat is a module too, so it adds `systemd.mask=boot-efi.mount`.
The image has no Linux modules, so the ESP cannot be mounted. Add arguments
with `CACHYOS_GATE_LINUX_APPEND`.

### Reading the output

The run ends with a table:

```
cachyos-gate results
row              result  detail
---------------  ------  ----------------------------------------
topology         PASS    q35+OVMF; OVMF -> GRUB (...) -> Limine -> NARF
                         ...
1 root-ro        PASS    login 41s; / rw (overlay); ...; root+decoy sha256 unchanged; gen 9 unchanged; ...
2 root-rw        FAIL    / is not mounted read-write under root-rw: btrfs ...: REFUSING read-write mount: ...
```

- A row's detail starts with the first failure. The last lines of the guest
  console follow, and then the serial log's path, so a FAIL can be read
  without rerunning.
- `target/cachyos-gate/logs/NN-<label>.serial.log` holds the full serial
  console of boot `NN`: firmware, GRUB, Limine, the NARF kernel log, systemd
  and the shell session.
- `target/cachyos-gate/check/<label>.check.log` and `.check-csum.log` hold the
  host `btrfs check` output. `<label>.restore.log` and `restore-<label>/` hold
  what `btrfs restore` extracted.
- `REFUSING read-write mount: <reason>` lines in a detail come from NARF's
  read-write safety gate. Under `root-rw`, the gate turns the volume
  read-only and names the reason, such as an unsupported feature bit or a log
  tree.
- `home=ro` or `journal=volatile` in a PASS row is information, not a
  failure. The workload writes to `@` only. Whether the other fstab
  subvolumes come up writable depends on the btrfs one-writer-per-fsid rule.
- The crash row prints its seed. Rerun it with the same `--seed` to repeat
  the same kill points.
- `bootlog saved|not saved` in row 1 shows whether the kernel log reached the
  USB stick under that policy.

Do not boot the installed root on hardware until every row passes on the
current tree, first against the generated image (Gates A/B) and then against
a real copy of the host root (Gate C).

### Gate C: a real copy of the host root

Gate C runs the same matrix against a byte-level copy of the host's own `@`
(and optionally `@home`). Build the copy once, on a separate ext4 data
partition (`/mnt/sabrent`, about 519 GB free). These are the only commands
in this workflow that need `sudo`. They read the live root through read-only
snapshots and write only the image file through a loop device. The copy gets
a new fsid, a new ESP serial and an fstab that names only those, so it can
never be confused with the host root.

```sh
set -eu
SAB=/mnt/sabrent
DIR=$SAB/narf-gatec
IMG=$DIR/cachyos-root-copy.img
HOST_FSID=<ROOT_UUID>   # live root; never reused
HOST_ESP=<ESP_UUID>
sudo mkdir -p "$DIR" && sudo chown "$USER": "$DIR"

# 1. A sparse GPT disk: 512 MiB ESP + btrfs sized for the root's data + 40 GiB.
USED=$(sudo btrfs filesystem usage -b / | awk '/^ *Used:/ {print $2; exit}')
truncate -s $(( USED / 1024 / 1024 / 1024 + 41 ))G "$IMG"
sfdisk "$IMG" <<'SFDISK'
label: gpt
start=2048, size=1048576, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI system partition"
start=1050624, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="root"
SFDISK

# 2. Filesystems with fresh identities and the host root's mkfs features.
LOOP=$(sudo losetup --find --show --partscan "$IMG")
NEW_FSID=$(uuidgen)
sudo mkfs.fat -F 32 -n EFI "${LOOP}p1"
sudo mkfs.btrfs -U "$NEW_FSID" -L cachyos-gatec --csum crc32c -n 16384 -s 4096 \
  -O block-group-tree,free-space-tree,no-holes "${LOOP}p2"
NEW_ESP=$(sudo blkid -s UUID -o value "${LOOP}p1")
sudo mkdir -p /mnt/narf-gatec /mnt/narf-hosttop
sudo mount -o noatime,compress=zstd:1 "${LOOP}p2" /mnt/narf-gatec

# 3. Read-only snapshots of the live subvolumes, sent into the copy.
sudo mount -o subvolid=5 UUID=$HOST_FSID /mnt/narf-hosttop
sudo btrfs subvolume snapshot -r /mnt/narf-hosttop/@ /mnt/narf-hosttop/@narf-gatec-root
sudo btrfs send /mnt/narf-hosttop/@narf-gatec-root | sudo btrfs receive /mnt/narf-gatec/
# Optional: also copy @home.
sudo btrfs subvolume snapshot -r /mnt/narf-hosttop/@home /mnt/narf-hosttop/@narf-gatec-home
sudo btrfs send /mnt/narf-hosttop/@narf-gatec-home | sudo btrfs receive /mnt/narf-gatec/

# 4. Writable @ (and @home) in the copy, plus the remaining CachyOS subvolumes.
sudo btrfs subvolume snapshot /mnt/narf-gatec/@narf-gatec-root /mnt/narf-gatec/@
sudo btrfs subvolume snapshot /mnt/narf-gatec/@narf-gatec-home /mnt/narf-gatec/@home \
  || sudo btrfs subvolume create /mnt/narf-gatec/@home
for s in @root @srv @cache @tmp @log; do sudo btrfs subvolume create /mnt/narf-gatec/$s; done
sudo btrfs subvolume delete /mnt/narf-gatec/@narf-gatec-root
sudo btrfs subvolume delete /mnt/narf-gatec/@narf-gatec-home 2>/dev/null || true

# 5. Inside the COPY only: fstab names the copy's UUIDs; every other UUID line
#    (other data disks) is commented out. Gate login root/narf.
F=/mnt/narf-gatec/@/etc/fstab
sudo sed -i -e "s/$HOST_FSID/$NEW_FSID/g" -e "s/$HOST_ESP/$NEW_ESP/g" "$F"
sudo awk -v a="UUID=$NEW_FSID" -v b="UUID=$NEW_ESP" \
  '/^[[:space:]]*UUID=/ && $1 != a && $1 != b { print "#narf-gatec# " $0; next } { print }' \
  "$F" | sudo tee "$F.new" >/dev/null && sudo mv "$F.new" "$F"
echo 'root:narf' | sudo chpasswd -R /mnt/narf-gatec/@
grep -v '^#' "$F"                           # review: only $NEW_FSID / $NEW_ESP

# 6. Clean up: the host's temporary snapshots, the mounts, the loop device.
sudo umount /mnt/narf-gatec
sudo btrfs subvolume delete /mnt/narf-hosttop/@narf-gatec-root /mnt/narf-hosttop/@narf-gatec-home
sudo umount /mnt/narf-hosttop
sudo losetup -d "$LOOP"
sudo chown "$USER": "$IMG"
```

Then, unprivileged:

```sh
cargo narf smoke cachyos-gate --real-root /mnt/sabrent/narf-gatec/cachyos-root-copy.img \
  --work-dir /mnt/sabrent/narf-gatec/work
```

The gate refuses an image whose fsid or ESP serial matches a host disk, or
whose fstab names any other UUID. ext4 has no reflinks, so the gate first
makes a full copy of the image in `--work-dir`, and the host checks extract
the btrfs partition to a file again after each boot. Expect a run to take
hours for a large root. Add `--in-place` to boot the given image itself and
skip the first copy; Gate C is then single-use until the copy is rebuilt. The
copy keeps the host's machine-id and enabled units. If the graphical target
gets in the way of the serial login, run `sudo ln -sfn
/usr/lib/systemd/system/multi-user.target
/mnt/narf-gatec/@/etc/systemd/system/default.target` in step 5.

## Booting the installed CachyOS root

NARF can boot a supported installed CachyOS root, selected by its filesystem
UUID, with the installed systemd as PID 1,
mount its fstab, and reach a getty login on `tty1`. GRUB's default entry stays
CachyOS. NARF is a one-shot entry chosen from the boot menu, so rolling back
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
lines (see
[Booting the installed root](#booting-the-installed-root-narfdisksroot-ro--root-rw)
for the full command). Use `systemd.unit=multi-user.target` for the first
trials: the host defaults to `graphical.target` (plasmalogin), and the KDE
session is not part of this recipe. `rootflags=subvol=@` (no slash) and `rootflags=subvolid=256`
are accepted too. `ro` / `rw` on the command line follow Linux: the last one
wins. Under `root-ro` the root is always read-only. Under `root-rw` it is
mounted writable unless the command line says `ro`.

### What happens

- **Root.** `root=UUID=` is matched against the btrfs fsid of every
  partition on both NVMe controllers, by identity and never by position.
  The matched partition is designated (`designate_root`) before the
  filesystem is built. Its `@` subvolume is then mounted through the same
  constructor `mount -t btrfs -o subvol=/@` uses, read-only under
  `root-ro`.
  - `root-ro`: systemd gets a writable tmpfs overlay over the read-only
    root. Everything it writes (journal, `/etc/machine-id`, `/var/lib`)
    lives in RAM and is gone at power-off. No byte reaches any disk.
  - `root-rw`: no overlay. `/` is the real `@` subvolume, written in place.
- **systemd runs in host mode, not container mode**
  (`systemd-detect-virt` prints the hypervisor or `none`), and its fstab
  units do the rest:
  - `/home`, `/root`, `/srv`, `/var/cache`, `/var/tmp` and `/var/log` are
    btrfs subvolume mounts of the same filesystem, with the fstab options
    (`noatime,compress=zstd:1`). Under `root-ro` the kernel answers a
    writable mount of a read-only disk with `EROFS`, so `mount(8)` retries
    read-only, as for a write-protected disk on Linux. Under `root-rw` they
    are writable views of one shared btrfs instance.
  - `/boot/efi`: the ESP (`<ESP_UUID>`) is checked by `fsck.vfat` and
    mounted writable under `root-rw` when verified as above, and read-only
    under `root-ro`.
  - `/tmp` is tmpfs.
- **udev.** udev sees the NVMe partitions, their filesystem UUIDs, input and
  DRM devices. `/dev/btrfs-control` answers udev's btrfs readiness check, so
  `dev-disk-by\x2duuid-…​.device` appears.
- **Logging.** journald logs to `/run/log/journal` under `root-ro`. Under
  `root-rw` it logs persistently to `/var/log/journal` (the `@log`
  subvolume).
- **Login.** getty@tty1 shows `<hostname> login:` on the framebuffer
  console. Log in with your normal user or root password (PAM, from the
  installed `/etc/shadow`). The USB keyboard is the input.

### Capturing a native graphical boot

The maintained collector lives in `verification/data/host-capture/`. It runs
only with `narf.disks=root-rw` and preserves independent kernel, journal,
service, seat, process and network streams under `/narf-diagnostics/plasma-<boot-id>`.
Build its userspace stream helper on the target distribution:

```sh
mkdir -p target/host-capture
cc -O2 -std=c11 -Wall -Wextra -Werror \
  verification/data/host-capture/narf-capture-stream.c \
  -o target/host-capture/narf-capture-stream
python3 verification/data/host-capture/test_batch_stream.py
python3 verification/data/host-capture/test_network_capture.py
bash -n verification/data/host-capture/narf-plasma-capture
bash -n verification/data/host-capture/narf-network-capture
```

For a host that already has `narf-plasma-capture.service` enabled, update
all three files together; `install -b` retains the previous files:

```sh
sudo install -b -m 0755 target/host-capture/narf-capture-stream \
  verification/data/host-capture/narf-plasma-capture \
  verification/data/host-capture/narf-network-capture /usr/local/libexec/
```

For a first installation, also install and enable the service:

```sh
sudo install -m 0644 verification/data/host-capture/narf-plasma-capture.service \
  /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable narf-plasma-capture.service
```

Version `12-network-pci-init-audit` extends the independent `network.log` for the
first few minutes. It records PCI network devices even when driver probe
failed, bridge identity and first-sample PCI configuration/topology, interface counters, packet/UDP socket and routing state,
NetworkManager/WPA logs, and read-only ethtool link, queue, offload,
statistics and register queries. Each query has a timeout and records its
exit status; a stuck network tool cannot block the other capture streams.
The queries use the legacy ethtool ioctl ABI for NARF compatibility. The
register dump contains queue heads/tails for diagnosing a carrier-up NIC
that cannot complete DHCP. It requests no self-tests or configuration
changes. To collect a Linux baseline without starting the boot collector:

```sh
bash verification/data/host-capture/narf-network-capture --once \
  > target/host-capture/network-linux.log 2>&1
```

Version `10-buffered-stream-helper` corrected a diagnostic observer effect.
The previous shell stream reader issued roughly one read per byte, and
shell `printf` split buffered samples into many small writes. The helper
batches both reads and writes in 16 KiB blocks, flushes partial blocks after
two seconds, and preserves accepted partial data on EOF or SIGTERM/SIGINT.
Process-map copies also use bulk reads and writes. Host regressions check
exact bytes, syscall counts, timed partial flush and normal-stop flush.
Disposable NARF/Btrfs boots reproduced the old collector's startup delay;
changing only its reads was insufficient. The corrected collector passed
boot, byte-preservation and stop-flush checks, and its capture survived a
clean guest reboot. These are diagnostic reproductions, not statistical
performance measurements or physical Plasma acceptance.

This collector update does not require a kernel rebuild. Keep the kernel
revision and collector version separately recorded when assessing a boot.
The IGC driver also prints a descriptor snapshot on its first TX watchdog
timeout, before recovery resets the queues. That driver diagnostic requires
the updated kernel. The `[igc]` lines include CPU/DMA ring addresses, the
oldest pending TX descriptor, the next software RX descriptor, hardware
heads/tails, writeback controls and PCIe device control/status. These are
read-only samples of live DMA state, not completion or quiescence proofs.
An abrupt reset can lose the last buffered fragment and unsynced filesystem
data; retained logs alone do not establish exactly when the machine stopped.

#### A sampler for hangs

`verification/data/host-capture/narf-hang-sampler` is separate from the
collector and needs no installation. Run it as the login user for the
session you want covered:

```sh
nohup verification/data/host-capture/narf-hang-sampler &   # every 2 s, eth0
```

It appends a block every two seconds to `~/narf-hang-sampler-<boot id>.log`
and fsyncs the file: `/proc/meminfo`, per-CPU busy time, the interrupt
deltas of the NIC, NVMe and GPU lines, changed `ethtool -S` counters, the
GPU's `mem_info_*` files, process counts by state and the five largest
processes. It reads `/proc` and `/sys` with shell builtins and hands the
write and the fsync to a child, so a hang leaves its last seconds in the
file, and a filesystem that stops accepting writes shows up as `disk:` lines
giving the time since the last write returned instead of as silence.

### Investigating network and permission failures

Use the collected `network.log` and kernel stream to distinguish PCI probe,
interface registration, link, address configuration and packet-delivery
failures. The collector records PCI topology, legacy ethtool status/counters
and NetworkManager state, including endpoints with no published interface.
Firmware readiness and physical carrier alone do not prove packet delivery.

Keep per-boot logs, machine identifiers, image hashes and investigation notes
in local ignored artifacts such as `target/host-narf/`. The boot procedure
uses the current machine's root UUID, ESP and selected device firmware.

For a sudo permission error, collect `stat /usr/bin/sudo` and
`findmnt --target /usr/bin/sudo` under both kernels. Compare the reported
owner/mode and mount policy before changing the installed file: a filesystem
metadata or exec-credential bug can hide an existing setuid bit.

### What fails, and why that is harmless

The QEMU acceptance run (`cargo narf smoke cachyos-root-smoke`, below) boots a
stock CachyOS `base` install. Under `root-ro` it reaches
`systemctl is-system-running` = `running` with no failed units. Expect the
host to add failures from the packages it has on top of `base`:

| Unit | When | Why | Effect |
| --- | --- | --- | --- |
| `systemd-sysusers`, `systemd-random-seed`, `ldconfig`, `systemd-update-done`, `systemd-journal-catalog-update` | `root-rw` only | NARF's btrfs does not yet implement `chmod`/`chown`/`utimensat` on files (`Operation not supported`) | Each is a first-boot or maintenance task. They retry on the next boot. `/etc/ld.so.cache` and the random seed keep their previous contents. |
| `ananicy-cpp.service` | sometimes | it cannot create its cgroups (`Read-only file system`) | No automatic nice/ionice rules. |
| `dev-zram0.swap`, `systemd-zram-setup@zram0` | never generated | NARF has no zram block device (and no `swapon`), so the root-policy command line carries `systemd.zram=0`, zram-generator's opt-out. Without it the swap units wait 90 s for a `/dev/zram0` that never appears (`Timed out waiting for device /dev/zram0`), as on a Linux kernel built without zram. | No compressed swap. |
| `systemd-modules-load` messages | always | Linux `.ko` modules do not load under NARF (`Failed to find module`) | The unit succeeds; each module is skipped. |
| `[FAILED] Failed unmounting /root` at power-off | when a shell still has its cwd in `/root` | the unit-level unmount races the session's processes | systemd-shutdown unmounts it in its final pass, then remounts `/` read-only and syncs. |

Nothing here blocks `multi-user.target`. Under `root-rw` the system reports
`degraded`. KDE, NetworkManager, Wi-Fi, Bluetooth and sound are not part of
this recipe.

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

GRUB's default entry is CachyOS, so a reboot without touching the menu goes
back to Linux. After a `root-ro` boot nothing needs undoing. After a
`root-rw` boot, a `btrfs subvolume snapshot` taken before is the rollback
point for the root filesystem. The verified ESP is also writable; preserve
the previous EFI image when updating it, since a btrfs snapshot does not
cover that FAT partition. Other data disks remain protected.

### QEMU rehearsal (no root needed, no host disk touched)

```sh
cargo narf smoke cachyos-root-smoke          # root-ro, image SHA-256 must be unchanged
cargo narf smoke cachyos-root-smoke --rw     # root-rw on a scratch copy
cargo narf smoke cachyos-gate --cases ro,rw  # the same through OVMF -> GRUB -> Limine
```

`cachyos-root-smoke` builds `target/narf-cachyos-root.img` on first use
(`verification/data/cachyos-root/REGEN_cachyos_root_image.sh`). The script
installs CachyOS `base`, `cachyos-settings` and the CachyOS keyrings and
mirror lists with pacman, inside a user namespace, from the host's own
repositories and package cache. It copies only the host's public keyring
and mirror lists and writes nothing outside `target/`. The image has the
host root's layout: a GPT ESP plus btrfs with nodesize 16K, block-group
tree, free-space tree, no-holes, zstd and the seven `@` subvolumes, and the
host's fstab with image-only UUIDs. It is attached behind a decoy disk as the
second NVMe controller. The smoke then:

1. boots the bare-metal command line;
2. waits for `cachyos-narf login:`;
3. logs in as `root`/`narf` over the console;
4. prints the failed units with their journals, the fstab mounts and
   udev's view of the root;
5. checks the decoy disk (and, under root-ro, the root image) is
   byte-identical.

```sh
cargo narf smoke cachyos-root-smoke --luks   # the 21ME layout, root-ro
```

boots the other installed layout, the 21ME's, from
`target/narf-cachyos-luks.img`: the same userspace on an ext4 root inside a
LUKS1 container (aes-xts-plain64, sha256, the passphrase in slot 0 and
`/crypto_keyfile.bin`, mode 000, in slot 1, with that laptop's iteration
counts), and that installer's crypttab
(`luks-<uuid> UUID=<uuid> /crypto_keyfile.bin luks`) and fstab
(`/dev/mapper/luks-<uuid>` as `/`) with only the UUIDs changed. The image
script builds the filesystems (`CACHYOS_ROOT_LAYOUT=luks-ext4`); cargo narf
encrypts the ext4 itself after `cryptsetup luksFormat` wrote the header, so no
device mapper is needed on the host. The command line is the bare-metal one,
`narf.disks=root-ro root=UUID=<container> rd.luks.uuid=<container>
rd.luks.prompt=console`, and the passphrase is typed on the emulated PS/2
keyboard. A oneshot unit in the image
(`verification/data/cachyos-root/luks_root_report.sh`) prints what systemd,
udev and the device-mapper ABI say about the root to the console. The smoke
passes only if `systemd-cryptsetup@luks-<uuid>.service` is active and its
journal says the volume is already active, udev created
`/dev/mapper/luks-<uuid>` (its relative link to the root's `dm-N`) and
`dev-mapper-luks…device` is active, `/` is mounted from that name, the
mounted mapping refuses `dmsetup remove` with EBUSY, `systemctl --failed`
lists no unit, and the image is unchanged.

### QEMU soak under a desktop-like load

```sh
verification/data/cachyos-soak/run-soak.sh <name> [mem-mib] [load-seconds]
```

boots the same image read-write (`cachyos-root-smoke --rw`, NVMe, the
bare-metal command line plus `watchdog_thresh=2
sysctl.kernel.hung_task_timeout_secs=20 btrfs.fatal_errors=panic`), with the
packages and the `narf` user `verification/data/cachyos-soak/image-hook.sh`
adds, and runs a unit in the guest that loads it the way a desktop session
does: threaded processes that write, map, truncate and rename the same
files and die mid-operation, readers of a source tree, fsync+rename saves, a
growing journal, TCP/TLS transfers over virtio-net and e1000, ssh logins
running tmux, D-Bus calls, ptys, timers, signals and core dumps. The guest
prints a pulse every second, per-CPU busy time every 2 s and the latency of
a `loginctl` call, a `busctl` call, a cold file read, an fsync and an exec
every 3 s on the serial console, all captured in
`target/soak/<name>/serial.log`. When the pulse stops, the host dumps every
vCPU's registers through QMP before it ends the run.
`verification/data/cachyos-soak/soak-report.py target/soak/<name>` prints
memory over time, the probe latencies, each lockup report with its
symbolized stack, and the tasks the detector found stranded behind a busy
CPU; `--stranded` prints the detector's own lines for those. While a guest
is running, `verification/data/cachyos-soak/soak-stack.py target/soak/<name>`
prints the kernel stack of every busy vCPU through QMP, to the stack's end
(the detector's backtrace stops after twenty frames).

`SOAK_KERNEL=<elf>` boots a saved kernel instead of building the tree, which
is how two commits are compared; `SOAK_ENV="SOAK_DIRECTED=0"` skips the
single-operation episodes that otherwise run first on the idle guest (exits
and fork+execs with dirty shared pages, long single system calls, journal
readers), and `SOAK_ENV="SOAK_SHARED_MAPS=0"` leaves the shared-mapping
workers out of the mixed load.

Nothing on the host is touched: the disks are files under `target/`, and
every listener and port forward is on 127.0.0.1.

### QEMU greeter over the firmware framebuffer

```sh
NARF_BUILD_LOCK=<lock file> verification/data/cachyos-greeter/run-greeter.sh
```

This rehearses the P14s Gen 5 AMD's graphical boot. That machine has no
NARF display driver: amdgpu binds but publishes no DRM card. The only DRM
card is `simpledrm` over the UEFI GOP framebuffer. The QEMU rehearsal displays the SDDM greeter with KWin's llvmpipe renderer
and an enabled output. The report checks the compositor's live state, and
the screen capture provides the displayed-pixel evidence; real-hardware
graphical acceptance remains open.

- **Display.** QEMU's ramfb (`-vga none -device ramfb`), which OVMF
  drives as a GOP framebuffer. It is a plain framebuffer in guest RAM with
  no PCI function, and NARF has no driver for it. Bochs and virtio-gpu
  would be taken by their native NARF drivers.
- **Boot chain.** The `cachyos-gate` chain, OVMF -> GRUB -> Limine -> NARF,
  row `ro` (`--real-root`).
- **Image.** A CachyOS KDE image built by `REGEN_cachyos_root_image.sh`
  with `sddm plasma-desktop cachyos-kde-settings kwin mesa mesa-utils
  qt6-wayland`, under `target/cachyos-greeter/`.
  `verification/data/cachyos-greeter/image-hook.sh` then:
  - sets `graphical.target` as the default;
  - makes `sddm` the display manager, with CachyOS's own SDDM settings:
    the breeze theme and the Wayland greeter under
    `kwin_wayland --drm`;
  - adds a uid 1000 user;
  - stages `narf-greeter-report.service`.
- **Report.** Once kwin_wayland and the greeter run,
  `narf-greeter-report.service` (`greeter-report.sh`) writes
  `/run/narf-greeter/report.txt`. It records:
  - every `/sys/class/drm/*/device/uevent` and the device's real path;
  - udev's seat tags;
  - `loginctl seat-status seat0`;
  - the tail of `journalctl -b -u sddm`;
  - the DRM files kwin_wayland holds;
  - KWin support information, including its actual renderer and enabled outputs;
  - `eglinfo -B -p gbm` as an independent GBM diagnostic;
  - a final `GREETER-VERDICT PASS` or `FAIL <why>`.
- **Capture.** The gate's logged-in shell (`NARF_GATE_CMD`) prints the
  report and holds the VM. Meanwhile `qmp-screendump.py` takes QMP
  screendumps.

The evidence lands in `target/cachyos-greeter/report/`, or in
`$GREETER_REPORT`:

- `greeter.png`, `greeter.ppm` and `greeter-later.png`;
- `periodic/*.png`, the display every 30 s until then;
- `report.txt`;
- the boot's `serial.log` and the gate's `gate.log`.

The automated checks require a successful gate, a `PASS` report (sddm
active and not failed, kwin_wayland holding a DRM card, and at least one
enabled output reported by KWin), and `greeter.png`. Inspect the screendump separately: it
must show the greeter. Running processes and an existing image file alone
do not prove that anything was displayed.

`GREETER_SKIP_IMAGE=1` reuses the image, and `GREETER_GATE_ARGS=--skip-build`
reuses the gate's staged bundles.

## Open implementation work

The UEFI packaging path is now implemented, but these deployment items remain:

| Item | Needed before calling it supported |
| --- | --- |
| CachyOS root acceptance | Done for root-ro (`cachyos-root-smoke`, `cachyos-gate` row 1) including login and clean shutdown; root-rw needs btrfs chmod/chown/utimes and the gate's rw rows; networking remains. |
| Encrypted root boot | Build/stage a NARF initramfs, add credential policy and kernel arguments, and provide an interactive or distribution-managed unlock path. |
| CachyOS Btrfs layout | Gate the default `@` subvolume layout, Zstd, fstab-generated mounts, snapshots, and shutdown/recovery behavior. |
| Secure Boot key lifecycle | A deploying distribution or administrator must own enrollment, rotation, revocation, recovery, and signing-key custody; NARF deliberately does not automate firmware key changes. |
| Hardware support matrix | Run repeatable silicon tests keyed by PCI/USB/ACPI IDs, firmware versions, and machine models instead of inferring support from in-tree code. |

Those changes should use focused follow-up branches because they change boot
policy, test infrastructure, filesystems, or drivers.

## If something is not supported

Do not try to make NARF the default kernel or repair the production
installation from the failed NARF boot. Reboot the existing `linux-cachyos`
entry, then choose the narrow fallback for the missing layer:

1. If `narf-uefi status` fails, mount the ESP and rerun `narf-uefi install`
   with an explicit `--esp`. If the active manager still has no NARF entry,
   use QEMU or the standalone NARF ISO/USB image and report the manager and
   ESP layout.
2. If the root is encrypted, keep it locked and use a disposable unencrypted
   ext4 test image. The measured-initramfs keyfile flow is for intentionally
   constructed test images, not an automatic CachyOS unlock replacement.
3. If the filesystem is XFS, F2FS, or ZFS, do not mount it through NARF. Clone
   the workload onto a disposable ext4 image instead. Treat an existing Btrfs
   CachyOS root the same way until its full boot layout has an acceptance test.
4. If storage does not bind, stop before mounting or writing. Reproduce with a
   QEMU virtio-blk or NVMe device and report the physical controller's PCI ID.
5. If networking is missing, collect logs offline and reproduce with QEMU
   e1000. Prefer a known supported wired device over Wi-Fi for bare-metal
   bring-up.
6. If graphics or input fails, use serial output, the boot framebuffer, and a
   USB keyboard. A graphical desktop is not the first proof of a sound boot.
7. If implementing the missing support, keep it in an external crate and add
   it through a composition first. Record the exact PCI/USB/ACPI identity and
   firmware requirements before choosing built-in versus runtime-module form.

From CachyOS, collect read-only inventory before filing a report:

```sh
uname -a
lspci -nnk
lsusb
lsblk -f
findmnt -no SOURCE,FSTYPE,OPTIONS /
findmnt /boot /boot/efi
```

Include that inventory, the exact NARF commit, how the image was built, the
boot method, kernel arguments, and the complete serial log. If the failure is
device-specific, identify the vendor/device ID and firmware revision rather
than only the product name.

For the authoritative implementation status, see [STATUS.md](../STATUS.md),
the [desktop compatibility track](DESKTOP_LINUX_PLAN.md), and the
[release-packaging guide](../packaging/README.md).
