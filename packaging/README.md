# NARF release packaging

The default x86_64 payload is a self-contained native NARF EFI application.
`cargo narf build efi-image` builds it without Limine; `cargo narf pkg package` and
`cargo narf pkg install` use that same build path. See [native EFI](../docs/NATIVE_UEFI.md)
for source builds, firmware selection, encrypted root, and manual installation.

Packages own `/boot/narf-kernel-<version>` (including the legacy-BIOS GRUB
copy), `/usr/lib/narf/uefi/` (EFI image, matching extracted kernel, version,
architecture, hashes and bundle manifest), `/usr/lib/narf/modules/<version>/`
(the release loadable-module set), `/usr/bin/narf-uefi`, and
`/etc/grub.d/42_narf`. The x86 EFI image embeds the exact stripped kernel,
CPIO archive, and command line in a versioned `.narf` section. The builder and
installer verify all three SHA-256 hashes; `native-efi.py` can inspect/extract
that section without executing the image. A PE signature authenticates the
complete embedded boot configuration.

The install hook publishes `/EFI/NARF/narf.efi` on the mounted ESP and a
Type #1 `/loader/entries/narf.conf` entry. UEFI GRUB chainloads that image,
systemd-boot consumes the BLS entry, rEFInd discovers it, and an installed
CachyOS Limine manager can chainload it through `limine-entry-tool`. No kernel,
archive, or Limine configuration sidecars are needed on the x86 ESP. These
paths are relative to the ESP, not necessarily the host root. BIOS GRUB keeps
its Multiboot2 path. aarch64 retains its existing separate, digest-bound kernel
and NARF EFI loader.

`--limine-efi FILE` explicitly selects legacy x86 packaging, with the existing
config/kernel digest binding. Only that layout installs `limine.conf` and its
marked GRUB fallback. Native upgrades remove those obsolete managed sidecars
after publishing the complete new image; unrelated host files are preserved.
An adopted host Multiboot entry must be migrated explicitly as described below.
Existing ISO, GRUB-image, and USB-image commands retain their layouts.

Published media and native release packages are integrity-bound but unsigned:
the project does not possess an administrator's or distribution's private key.
Native packages can be signed during their build, or the installed loader can
be signed with an existing `sbctl` policy. See
[UEFI Secure Boot](../docs/SECURE_BOOT.md).

## Install and verify the UEFI payload

`narf-uefi` automatically recognizes a mounted FAT ESP at `/efi`, `/boot`, or
`/boot/efi`. A package install succeeds without modifying firmware state when
no ESP is mounted, so verify it before rebooting:

```sh
sudo narf-uefi status
```

For a nonstandard mount point, install explicitly and then regenerate a GRUB
configuration if GRUB is the active manager:

```sh
sudo narf-uefi install --esp /path/to/esp
sudo grub-mkconfig -o /boot/grub/grub.cfg
```

For a machine whose Secure Boot keys are already managed by `sbctl`, opt into
local signing once. The helper remembers that policy and re-signs upgrades:

```sh
sudo narf-uefi install --sign-with-sbctl
sudo narf-uefi status
```

The helper never changes UEFI NVRAM or the firmware's default boot entry. It
adds `/EFI/NARF`, the legacy-only marked `/boot/limine/limine.conf` fallback, the
`narf.conf` BLS entry, its saved ESP path, and an optional CachyOS Limine menu
entry. `sudo narf-uefi remove` removes only files carrying NARF's marker or
known package paths, plus that registration. Native package removal invokes
the same operation; mount the recorded ESP before removing the package so it
can be cleaned.

With explicit legacy Limine packages, an existing NARF hardware-test entry can still load `boot():/boot/narf-frame`
from an older `grub-image` bundle. Package installation normally updates
`/EFI/NARF/narf-frame`, so that older entry otherwise keeps booting its previous
kernel. Adopt its existing menu explicitly:

```sh
sudo narf-uefi install --esp /boot/efi \
  --limine-config /boot/efi/boot/limine/limine.conf
sudo narf-uefi status --esp /boot/efi
```

The config must be on the selected ESP and contain exactly one NARF
Multiboot2 entry using `boot():/boot/narf-frame` or
`boot():/EFI/NARF/narf-frame`. The helper copies the packaged kernel to that
entry's existing location and saves the config path for subsequent upgrades.
It preserves the menu, root policy, command line, firmware initramfs, and EFI
application. Before replacing a legacy kernel, it saves the original at
`/var/lib/narf/limine-kernel-before-package` on the host root. Kernel updates
are staged one at a time so they fit alongside the firmware initramfs on a
512-MiB ESP. Status also checks the selected kernel
against the package; a stale or moved entry fails verification. An entry with
a kernel digest must already name the packaged digest. Removal keeps the
pre-existing menu, legacy kernel, and backup, and forgets the adoption state.

Supported outputs:

- Debian and Ubuntu: `.deb`
- Fedora and other RPM distributions: `.rpm`
- Arch Linux: `.pkg.tar.zst`
- Gentoo: versioned source archive plus an overlay-ready `.ebuild`
- Distribution-independent: `.tar.gz`

## Cargo frontend

Developers working from a source checkout may install the optional Cargo
subcommand:

```sh
cargo install --path build/cargo-narf
cargo narf pkg detect
cargo narf pkg package --version 7.0.0 --formats auto
```

`auto` reads `/etc/os-release`. The wrapper locates the checkout and calls the
same reproducible `build-release.sh` path used by release CI; it does not carry
a second package implementation.

For a local installation, build one native artifact and delegate installation
to the host package manager:

```sh
cargo narf pkg install --version 7.0.0
# Inspect the final privileged command without executing it:
cargo narf pkg install --version 7.0.0 --dry-run
# Embed an installed-root policy in the image being packaged:
cargo narf pkg package --version 7.0.0 --formats tar \
  --cmdline 'root=UUID=YOUR-ROOT-UUID narf.disks=root-ro'
```

`--cmdline` and `--initramfs` apply to a new native x86 build and cannot be
combined with `--skip-build`. With `--skip-build`, `--uefi-loader FILE` selects
an already complete native image; the kernel is extracted from it, preventing
packaging a stale or different kernel sidecar.

Debian-family systems use apt/dpkg, RPM-family systems use dnf/rpm, and Arch
systems use pacman. Gentoo remains generation-only because registering an
overlay is a separate administrator policy decision. The wrapper never copies
files into `/boot` itself: package ownership, upgrade ordering and removal stay
with the native distribution database. End users installing release `.deb`,
`.rpm`, or `.pkg.tar.zst` artifacts do not need Cargo or a Rust toolchain.

Build every format available on the current host:

```sh
packaging/build-release.sh --version 7.0.0 --formats all
cargo narf pkg package --version 7.0.0 --formats all
```

For aarch64, `--arch aarch64` builds and binds NARF's own UEFI loader. An
already-built loader can be supplied explicitly:

```sh
cargo narf build image --arch=aarch64
cargo narf pkg package --version 7.0.0 --arch aarch64 --formats all \
  --uefi-loader target/narf-uefi-aarch64/narf.efi
```

The x86_64 path builds `target/narf-x86_64.efi`; aarch64 builds its canonical
kernel, stripped ESP copy, and separate loader. `--skip-build` requires those
architecture-specific artifacts. Unavailable formats are skipped with `all`;
an explicitly requested unavailable format is an error. Outputs, `SHA256SUMS`,
and `release-manifest.json` land in `target/release-assets/<version>/`.

To migrate a saved host Limine adoption, first rebuild a native image containing
the old entry's root policy and selected firmware. Change that NARF menu entry
to an EFI chainload of `/EFI/NARF/narf.efi`; retain any fallback entry needed
for recovery. Then remove only `/var/lib/narf/limine-config` (the adoption
record), install the native package, and run `narf-uefi status`. The installer
refuses to discard this record automatically because an older external command
line or firmware archive cannot be inferred from the new embedded policy.

Distributions may pass `--secure-boot-key` and `--secure-boot-cert`; the builder
signs with `sbsign` and verifies the result with `sbverify`. Both arguments are
also available through `cargo narf pkg package` and `cargo narf pkg install`. Keys are
inputs only and are never copied into staging or release assets.

To package an existing complete image without compiling:

```sh
packaging/build-release.sh --version 7.0.0 --skip-build \
  --uefi-loader target/narf-x86_64.efi
```

## Tagging

`prepare-tag.sh 7.0.0` validates the version, clean tree, current branch, and
release commit. It prints the signed-tag command by default. A human maintainer
may pass `--create` to create the signed `v7.0.0` tag locally, then push it
after review. The tool never pushes and AI agents must never create or sign a
release tag.

The GitHub release workflow validates an existing signed `v*` tag,
boots the ISO through OVMF, rebuilds the publishable non-smoke ISO,
and builds packages in distribution containers. It uploads the ISO,
its checksum, packages, and the per-architecture `.ko` sets
(`release-modules-x86_64`, `release-modules-aarch64`) only after all
jobs succeed.

## Release kernel modules

From v7.0.0, the release build ships a loadable-module set of 18
drivers with real in-module datapaths per architecture (wireless
ath9k/ath10k/ath11k/iwlwifi/mt76/brcm/rtw/rtl, wired e1000/igc/aqc1xx/
mlx4/realtek, NVMe, USB ftdi/storage, platform thinkpad-led/
audio-micmute). aarch64 also ships wired forcedeth, i40e, igb,
ixgbe, rtl8139 and vmxnet3, valid `"m"` keys which
`configs/release.toml` keeps built in on x86_64, so the aarch64
set is 24. GPU drivers have no loadable form yet, and the
registration-only crates are excluded.

Once PR #3134 lands, the set comes from two sources on x86_64: the
release image is built from `configs/release.toml`, so 6 of the 18
(wired e1000/igc/aqc1xx/mlx4/realtek and NVMe) are built as `.ko` by
the image build itself — ABI-stamped for the release kernel, staged
into the initramfs, autoloaded via `modules_load=` — and the other 12
keep coming from a standalone `build-module` step. The aarch64 release
image is not config-driven, so all 24 aarch64 `.ko` files come
from the standalone step — the 18 plus forcedeth, `i40e`, `igb`,
`ixgbe` (82599/X540), `rtl8139` and `vmxnet3`, valid `"m"` keys
that stay `"y"` in `configs/release.toml`, so x86_64 builds them in
and ships no forcedeth, i40e, igb, ixgbe, rtl8139 or vmxnet3 `.ko`.
The `"m"` value in a driver config is the same mechanism for
local/dev builds (on main since PR #2537; see the administrator
guide's `"m"` section).

The kernel job builds the set and uploads `release-modules-x86_64` /
`release-modules-aarch64`: on x86_64 the artifact is the union of the 6
config-driven `.ko` files from the image build and the 12 from the
standalone step, verified to be exactly 18 files before upload; on
aarch64 all 24 come from the standalone step. The packages job passes
them to `build-release.sh --modules-dir`, which stages them under
`/usr/lib/narf/modules/<version>/` in every package format and fails
the build if the directory is missing or empty. The publish job
downloads each arch's set into its own directory and stages it into
the release assets as flat `<stem>-<arch>.ko` files (for example
`narf_drivers_nvme-x86_64.ko` and `narf_drivers_nvme-aarch64.ko`, since
both arches build the same file names; the publish job expects 18
x86_64 and 24 aarch64 files), covered by the consolidated
`SHA256SUMS`.

The x86_64 release EFI image also carries the set in its initramfs and
autoloads it (`modules_load=` in the embedded command line); mounting
root from NVMe depends on the nvme module autoloading before root
mount. aarch64 release images carry no initramfs, so the aarch64 set
ships via packages and release assets only. Of the packaged and asset
`.ko` files, the 6 config-driven ones are ABI-stamped; the 12 from the
standalone step on x86_64 — and all 24 on aarch64 — are built without
a `--kernel-abi` stamp, so loader acceptance of those against the
release kernel is first-tag verification.

## Crate version pull requests

Crate versions are independent from the kernel/package release version. A
crate opts into automated version preparation only when its manifest has both
an explicit version and:

```toml
[package.metadata.narf]
release-managed = true
```

Workspace-inherited versions are intentionally ignored. Prepare one or more
point releases locally with:

```sh
cargo narf ci crate-release bump --package narf-tpm --package narf-i3c
cargo narf ci crate-release check --package narf-tpm --package narf-i3c
```

Use `--set narf-tpm=0.2.0` when an exact non-patch version is required. The
bump updates registry requirements for internal path dependencies and may add
a release-managed dependent only if its existing requirement no longer accepts
the new version. It does not commit, tag, push, or publish.

The `Crate version pull request` workflow exposes the same package and exact
version selections through manual dispatch. Its monthly run uses publication
tags named `crate/NAME/vVERSION` and opens a PR only for crates with owned-file
changes since that tag. A crate with no matching tag is skipped, which keeps
unpublished crates held back while desktop support is still incomplete. Set
the repository variable `NARF_MONTHLY_CRATE_BUMPS=true` only when periodic PRs
should begin. The workflow deliberately has no crates.io token and cannot
publish; publication will be a separate maintainer-approved gate. After it
opens the PR, it explicitly dispatches the normal CI workflow on the new head
because GitHub suppresses recursive pull-request events from `GITHUB_TOKEN`.

The separate `Distribution packaging readiness` workflow builds both kernel
architectures each week, then constructs packages in Debian, Ubuntu, Fedora,
Arch, and Gentoo containers. Native x86_64 packages are installed, queried,
and removed inside their disposable container; cross-architecture and Gentoo
outputs receive structural checks. It uploads short-lived Actions artifacts,
not release assets. Manual dispatch is always available. Scheduled runs remain
dormant until `NARF_DISTRO_READINESS=true`, so the matrix can be enabled after
the remaining distro fixes land without changing the workflow again.

The ordinary package test verifies the isolated ESP layout and native package
hooks on both architectures. `packaging/test-uefi-boot.sh` adds the end-to-end x86_64 acceptance
path: OVMF launches an installed-style GRUB build, the generated NARF stanza
chainloads the package's self-contained `/EFI/NARF/narf.efi`, and the embedded kernel
must print its clean-exit marker with no panic. CI runs that gate after the
removable-media UEFI boot.

`packaging/test-aarch64-package-boot.sh` boots the native aarch64 package under
AAVMF and requires a one-byte kernel modification to be rejected.
`packaging/test-secure-boot.sh` enrolls an ephemeral certificate into a
disposable OVMF variable store, boots the signed x86_64 chain with Secure Boot
enforced, and requires firmware authentication rejection of unsigned images and
separate kernel, initramfs, and command-line modifications. A timeout alone is
not a passing rejection. Logs and a JSON report remain under
`target/secure-boot-native/`; ephemeral private keys are removed. Use
`packaging/test-secure-boot.sh --limine` for the legacy binding gate.
`packaging/test-native-luks.py` boots real cryptsetup-generated LUKS1/LUKS2
regular-file fixtures, including serial unlock/retry/cancel/timeout; see the
native EFI guide for invocation and physical-machine acceptance.

`packaging/test-native-root-defaults.py` boots an installed-init syscall
fixture on disposable ext4 images. It verifies that default boots persist
both user writes and `/var/log/narf-boot-0001.log`, that `ro` leaves the
entire image unchanged, and that `narf.rootlog=off` disables only logging:

```sh
python3 packaging/test-native-root-defaults.py \
  --kernel target/x86_64-unknown-none/release/narf-frame \
  --initramfs target/native-uefi-x86_64/initramfs.cpio \
  --ovmf /usr/share/edk2-ovmf/OVMF_CODE.fd
```

Use a kernel built with `boot-init`; logs and results are saved under
`target/native-root-defaults/`.

## Device-mapper interoperability test

`test-device-mapper.py` runs the host's unmodified `cryptsetup`, `dmsetup`,
`mount`, and `umount`
inside a disposable NARF guest. It opens a LUKS2/Argon2id volume, mounts its
Btrfs filesystem, checks existing plaintext, writes and fsyncs a proof file,
rejects removal while mounted, and closes/reopens the mapping. The host then
decrypts the fixture and uses `btrfs check --readonly --check-data-csum` and `btrfs restore` to
verify persisted data independently of NARF. A wrong-passphrase attempt must
not publish a mapping.
The guest also checks `/proc/<pid>/syscall` for a child blocked in `read`,
covering the x86 syscall frame layout used by parked-task inspection.
Mount commands probe the filesystem automatically, including a read-only
reopen; a direct mount syscall also checks the stored proof. Block ioctl
canaries verify the four-byte `BLKBSZGET` result despite its eight-byte
encoded size. Libmount/libblkid diagnostics and command exit signals are
captured in the serial log.

`--stress --cpus 32` adds two concurrent workers, each writing and reading
back a distinct 4 MiB file in 64 KiB requests, fsyncing every 512 KiB, then
renaming the file and syncing its directory. A separate parent checks a
five-second scheduling deadline while they run; the outer timeout catches
a guest that never resumes. Reopening the mapping verifies both files,
and Linux checks every restored byte. This is a bounded correctness and
liveness test, not a performance benchmark or a hardware stability claim.

```sh
python3 packaging/test-device-mapper.py \
  --kernel target/device-mapper-kernel.elf \
  --initramfs target/device-mapper-initramfs.cpio \
  --accel kvm
```

Use a `boot-init` x86 kernel with the distro-init features (the native EFI
build for `init=/sbin/openrc-init` supplies them). Dependencies are
`cryptsetup`, `dmsetup`, `mount`, `umount`, `musl-gcc`, `mkfs.ext4`, Btrfs tools, QEMU, and Python
`cryptography`. KVM uses the host CPU, which is needed when installed binaries
require instructions absent from QEMU's software CPU; generic binaries can
use the default `--accel tcg`.

All disks and test credentials are regular files under
`target/device-mapper-smoke`; the test opens no host block devices, creates
no host mapper entries, and needs no host mounts. `--prepare-only` prepares
the fixture, and `--reuse` retains it while iterating on the kernel. The
serial log and `report.json` record the result.

For installed OpenRC boots, `narf-boot-trace.conf` samples network state,
process wait channels, mountinfo, diskstats, and public mapper state into
`/var/log/narf-openrc-*` when the kernel command line enables `narf.rootlog`.
Install it under `/etc/rc.conf.d/`. Each full sample includes the IPv4
neighbour entries and their devices alongside addresses and routes. The
sampler also records changes to SSH socket endpoints and repeats the
neighbour dump when it observes a handshake in SYN-RECEIVED. Sampling
ends after about an hour. Mapper sampling reads
public state only. Compare completed I/O, outstanding I/O,
and flush counters between samples to help distinguish storage waits from
network failures. PSI is not collected because NARF currently exposes
placeholder pressure values.
