# Administrator guide

NARF is still a development operating system. QEMU on x86_64 and aarch64 is
the repeatable test environment. The x86_64 Linux-compatible userspace is much
further along than aarch64, while physical AMD laptop bring-up is active Stage
5 work rather than a generally supported deployment. Check
[STATUS.md](../STATUS.md) before treating any device or workload as supported.

## Build boot media

Builds are optimized by default; use `--debug` only when its diagnostics are
needed.

```sh
cargo narf build image --arch=x86_64
cargo narf build image --arch=aarch64
cargo narf build iso-boot --arch=x86_64
cargo narf build iso-boot --arch=aarch64
```

`image` creates the bootable image. `iso-boot` builds removable-media output
and boots it under OVMF/AAVMF for a UEFI check. To write the generated x86_64
ISO to a USB device, resolve the exact block device first, then run:

```sh
cargo narf disk disk-write --device /dev/sdX
```

That command wipes the selected device. A successful QEMU ISO boot or USB
write does not prove that NARF supports the target machine. The current
physical-hardware target is the AMD Renoir/HawkPoint laptop set in
[STATUS.md](../STATUS.md). Native packages provide upgrades and removal, but
general disk installation remains a distribution integration task.

## Install beside an existing system

Native x86_64 and aarch64 packages install NARF as an additional target. On
UEFI they place an
isolated loader and kernel under `/EFI/NARF` on the mounted EFI System
Partition. UEFI GRUB chainloads it, systemd-boot reads the generated BLS entry,
rEFInd discovers it, and CachyOS Limine is registered when
`limine-entry-tool` is available. Legacy-BIOS GRUB continues to load the
Multiboot2 kernel directly.

Verify the payload before rebooting:

```sh
sudo narf-uefi status
```

If the ESP was not mounted during package installation, mount it and run:

```sh
sudo narf-uefi install --esp /boot/efi
```

Use the machine's actual ESP mount point. The command does not change UEFI
NVRAM or make NARF the default. Keep the distribution kernel as the default
and recovery target. If the machine already uses an enrolled `sbctl` policy,
sign the bound loader and remember that choice for upgrades:

```sh
sudo narf-uefi install --sign-with-sbctl
sudo narf-uefi status
```

The helper never creates or enrolls keys. Distribution package builders can
instead pass an existing signing key and certificate to the package command.
See [release packaging](../packaging/README.md) and the
[Secure Boot guide](SECURE_BOOT.md) before changing firmware keys, and the
[CachyOS guide](BOOTING_ON_CACHYOS.md) for manager-specific checks.

## Choose a boot profile

Commands that accept build arguments support
`--hw-profile full|minimal|virtio-only|legacy-only`. `full` is the default;
`minimal` is useful for serial-only fault isolation. QEMU graphical runs can
select `--gpu-backend virtio-2d` or `virgl` (the latter also needs a
GL-capable display, such as `--display gtk,gl=on`). Cargo features can be
passed as a comma-separated `--features` list. Do not enable development-only
features such as `firmware-allow-unsigned` or `module-allow-unsigned` on a
production image.

Per-driver selection with `--config` (a TOML file naming drivers `y`/`n`/`"m"`,
with `configs/all.toml` selecting everything built in and
`configs/minimal.toml` selecting nothing) is on main (merged in PR #2537)
and ships in v7.0.0. Driver selection is the config file when one is
passed, otherwise the build's default set plus `--features` and
`--hw-profile`.

### `"m"`: build a driver as a loadable module

A key set to `"m"` means three things together: the
driver is not built into the kernel (and does not register from the built
image); its `.ko` is built by the same `cargo narf` invocation, ABI-stamped
for the kernel being built; and the `.ko` is staged in the initramfs and
autoloaded at boot via the embedded `modules_load=`, exactly as a
release-shipped module loads. `"m"` is never a silent `"n"` or `"y"`.

Only twelve keys accept `"m"` today — net `aqc1xx`, `e1000`,
`forcedeth`, `i40e`, `igb`, `igc`, `ixgbe` (82599/X540 only;
X550/X550EM/E610 stay built-in only), `mlx4`, `realtek`, `rtl8139`,
`vmxnet3`, and storage `nvme` — because only those have a dual-build
crate with a real in-module datapath. `"m"` on any of the other 13
net/storage keys is a hard error naming the driver: their module
crates are registration-only and would refuse every device. GPU
keys do not exist yet.

When a driver is `"m"` while its group still has `"y"` siblings, the
built-in crate does not claim the device: the `*-module-only` feature (or
its equivalent) is engaged for that driver — `e1000`, `mlx4`, `realtek`
(RTL8125 only), `nvme`, plus `igc`, `aqc1xx`, `forcedeth`, `igb`,
`rtl8139` and `vmxnet3` — so the early-loaded `.ko` owns the device.
A raw `--features` flag cannot turn an `"m"` driver back into a
built-in; the module set comes from the TOML only.

`cargo narf build image --arch aarch64` with a config containing `"m"`
fails loudly: the aarch64 UEFI image path cannot stage modules yet. That
is the pre-existing limitation, the same as for `--module-crate` there;
QEMU run/test/boot-smoke on aarch64 are unaffected.

The shipped `all`/`minimal` presets carry no `"m"` keys:
`configs/all.toml` stays all `"y"`, `configs/minimal.toml` stays all
`"n"`. The one shipped config that does is `configs/release.toml` —
see the release module set below; it exists once PR #3134 lands.

## Build a distribution composition

Keep distribution or site-specific crate selection outside the NARF checkout
and pass it to every build/media command:

```sh
cargo narf build build --arch=x86_64 --composition /etc/narf/site.toml
cargo narf build image --arch=x86_64 --composition /etc/narf/site.toml
```

Built-in entries are fixed into the image, including any declared protection
domain. Module entries are ABI-stamped for that kernel, staged in the
initramfs, and autoloaded in their per-module domains. Production compositions
must provide a detached signature and public key for every module; do not use
`allow_unsigned_modules` or `--allow-unsigned-modules` in a shipping profile.
Those public keys are added to the kernel's build-time module trust store;
an existing absolute `NARF_MODULE_TRUSTED_KEYS` store is retained and merged.
Paths are relative to the composition file, which makes the file relocatable
with its packaging inputs. Generated overlays and artifacts are under
`target/narf-compositions/`; neither source checkout is edited. See
[External kernel composition](extending/composition.md) for the schema and the
current aarch64 UEFI module-image limitation.

## Assign a host PCIe device to QEMU

On x86_64, `--passthrough-device BDF` assigns a Linux host PCI function through
VFIO. Repeat it for every function that belongs to the device, such as a GPU
and its HD-audio function:

```sh
cargo narf run passthrough -d 03:00.0 -d 03:00.1
cargo narf run run --arch=x86_64 \
  --passthrough-device 03:00.0 \
  --passthrough-device 03:00.1
```

The first command is a read-only readiness check. The second repeats that
preflight, injects QEMU `vfio-pci` devices, and boots NARF. The Linux host must
have KVM and an enabled IOMMU, and every assigned endpoint must already be
bound to `vfio-pci`. cargo narf checks IOMMU-group completeness and whether the
device BARs fit NARF's mapped physical windows, but never rebinds host
hardware. Prefer the distribution's early-boot VFIO configuration; detaching
the GPU driving an active desktop can terminate the session and may leave the
card unable to reset until reboot. See
[Running on Linux](RUNNING_ON_LINUX.md#311-pass-through-a-physical-pcie-device)
for the host/guest boundary and troubleshooting details.

## Userspace, storage, and networking

On x86_64, `boot-init` starts the in-tree init/getty/shell path and can run
unmodified musl and glibc binaries through the Linux-compatible syscall layer.
The detailed root-filesystem workflow is in
[Running on Linux](RUNNING_ON_LINUX.md#5-running-real-linux-software-the-rootfs-image-model).
Persistent and distribution root filesystems are prepared as host-side disk
images; NARF does not yet provide a mature installer, package manager, or
fleet-management plane.

For a live network check, use:

```sh
cargo narf smoke net-smoke --arch=x86_64
cargo narf smoke e1000-module-net-smoke --arch=x86_64
```

Both network commands verify host-to-guest TCP, host-to-guest UDP, and a guest
DNS query through QEMU SLIRP. The second command builds and ABI-stamps
`e1000.ko`, loads it into `driver2` before PCI probing, suppresses the built-in
e1000 claimant for that boot, and requires the module-owned NIC to carry all
three exchanges. `redis-smoke` adds an unmodified application TCP check. These
commands validate the virtual test topology, not every physical NIC or
production network configuration. The current network contracts and legacy
in-kernel IPv4 path are described in
[net/specification/spec.md](../net/specification/spec.md).

## Build and authenticate runtime modules

Read the kernel's exported-ABI hash and stamp it into the module. The e1000
crate is the current dual-build reference:

```sh
cat /sys/kernel/abi_hash
cargo narf build build-module --package narf-drivers-net-e1000 \
  --no-default-features --features module \
  --arch x86_64 --kernel-abi 0x1f3a90c2
```

For an out-of-tree crate, pass
`--manifest-path /path/to/crate/Cargo.toml`. A composition normally replaces
this manual sequence for an image build and derives the ABI stamp directly
from the selected kernel.

Add `--compress` for the bounded LZ4 envelope. Production kernels embed raw
Ed25519 trust roots from the absolute build-time path in
`NARF_MODULE_TRUSTED_KEYS`. Sign `BLAKE3(the exact final .ko or .ko.lz4
bytes)`, then attach the detached signature and public key:

```sh
cargo narf build build-module --package <crate> --arch x86_64 \
  --kernel-abi 0x1f3a90c2 --compress --out module.ko.lz4
# Produce module.sig and module.pub with the authorized release signer.
cargo narf build attach-module-signature --module module.ko.lz4 \
  --signature module.sig --public-key module.pub
```

The loader authenticates a compressed envelope before decompression. Unsigned
loads are accepted only when the kernel was deliberately built with the
developer/CI `module-allow-unsigned` feature.

## Load, inspect, and unload modules

The Linux-shaped `init_module` and `finit_module` syscalls load an in-memory
image or an image from an open file descriptor; `delete_module` unloads it.
They require module-load authority (`CAP_SYS_MODULE` in the compatibility
boundary). Module dependencies listed in `depends=` must already be live:
there is no kernel dependency autoloader. A userspace `insmod`/`rmmod` client
may drive these syscalls, but do not assume a complete Linux `modprobe` policy
and alias database exists.

Boot-critical drivers can instead be named from the initramfs on the
bootloader-supplied kernel command line:

```text
modules_load=lib/modules/e1000.ko modules_domain=driver2
```

For independent placement, use
`modules_domains=lib/modules/e1000.ko=driver2,lib/modules/acme.ko=driver3`.
`modules_domain` remains the fallback for paths without a mapping.

The comma-separated `modules_load=` list is processed before PCI device
probing. `modules_domains=` is the per-image administrator override and
`modules_domain=` is its fallback. Neither bypasses signatures, ABI matching, declared capability
checks, or the rule that runtime-loaded text cannot enter `FRAME`.

The manifest's `target_domain=` is the author's default. The authorized caller
can pass `domain=net`, `block`, `graphics`, `input`, `crypto`, `bpf`,
`scratch`, or `driver0` through `driver4` to the load syscall. This override
changes the effective isolation domain for a runtime module; `FRAME` is always
rejected.
By contrast, a driver compiled into the kernel has a statically assigned
domain and cannot be moved by a module parameter.

### Release module set (v7.0.0 and later)

The v7.0.0 release ships a loadable-module set of 18 drivers with real
in-module datapaths, per architecture — wireless ath9k, ath10k, ath11k,
iwlwifi, mt76, brcm, rtw, rtl; wired e1000, igc, aqc1xx, mlx4, realtek;
NVMe; USB ftdi and usb-storage; platform thinkpad-led and audio-micmute.
GPU drivers have no loadable form yet, and 22 registration-only crates
are excluded — their `.ko` would register device IDs and then refuse
every device.

Once PR #3134 lands, the x86_64 release image is built from
`configs/release.toml`: six of the 18 — wired e1000, igc, aqc1xx, mlx4,
realtek, and NVMe — are `"m"` there, so they ship as modules only and
are no longer built into the x86_64 kernel. Their `.ko` files are built
by the release image build itself, ABI-stamped for the release kernel,
staged into the initramfs, and autoloaded at boot. The other 12 have no
config keys yet, so they stay built in and their `.ko` files keep coming
from a standalone `build-module` step. The aarch64 release image is not
config-driven — its UEFI image path cannot stage modules yet — so it
keeps the all-built-in kernel and builds its `.ko` files in the standalone
step: the same 18 plus `forcedeth`, `i40e`, `igb`, `ixgbe`
(82599/X540), `rtl8139` and `vmxnet3`, which are valid `"m"` keys
that `configs/release.toml` keeps built in on x86_64, so 24 in all.

On x86_64, the release EFI image carries the set in its initramfs and
autoloads it at boot, so the drivers are live before PCI probing. That
includes NVMe: mounting root from NVMe depends on the initramfs
autoloading the nvme module before root mount. On aarch64, the release
image carries no initramfs and autoloads nothing; load the modules from
the installed package instead.

Installed packages stage the set under `/usr/lib/narf/modules/<version>/`.
The same per-architecture `.ko` files are published as flat files with
the release assets, named `<stem>-<arch>.ko` (for example
`narf_drivers_nvme-x86_64.ko`) because both arches build the same
names. Load one by hand from the package directory with the
syscalls above; the usual rules apply — per-symbol CRCs are checked
before any module code runs, `depends=` must already be live, and the
domain rules above still hold. The release set is unsigned and the
release image is built to permit unsigned modules. The initramfs copies
are ABI-stamped for the release kernel. Of the packaged and asset copies,
the 6 config-driven ones are stamped too (they are copied from the image
build); the 12 from the standalone step on x86_64 — and all 24 on
aarch64 — are built without a `--kernel-abi` stamp, so whether the
loader accepts those against the release kernel is first-tag
verification.

Inspect live state through `/proc/modules`, `/sys/kernel/abi_hash`, and
`/sys/module/<name>/` (including `refcnt`, `initstate`, dependency holders,
sections, and declared parameters). The selected domain is currently a loader
decision rather than a sysfs attribute, so retain the load parameters in the
operator record. Unload refuses a module with live references, removes
registered callbacks/interfaces, invokes the optional exit function, and
releases its resources. A known safety gap
remains: there is not yet a full SMP grace period between making module text
unreachable and unmapping it. Treat runtime unload on SMP production systems
as experimental and see [modules/DESIGN.md](../modules/DESIGN.md) for the
current limitation.

Load failures should be diagnosed from the kernel log and module sysfs state.
Common causes are a mismatched `/sys/kernel/abi_hash`, absent/invalid
signature, a missing dependency, an undeclared capability required by an
import, an unexported symbol, or an invalid domain name. The full manifest and
ABI rules are in [MODULE_AUTHORING.md](../modules/MODULE_AUTHORING.md).

## Security boundary

Runtime modules execute privileged native code, but the loader constrains
their accepted image, imports, capabilities, memory permissions, and isolation
domain. The stable boundary is a curated primitive/`repr(C)` C ABI; Rust trait
objects and `repr(Rust)` layouts never cross it. A valid signature establishes
publisher trust, not safety. Required capabilities still gate sensitive
exports, and the module cannot select the FRAME domain.

NARF has no conventional all-powerful root authority. Operational access is
capability-based even where the Linux-compatibility layer presents familiar
UIDs and syscall names. Review the [security model](../security-model/specification/spec.md)
and [module design](../modules/DESIGN.md) before deploying custom privileged
code.
