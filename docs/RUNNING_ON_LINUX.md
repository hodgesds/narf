# Running NARF on a Linux system

A practical, end-to-end guide for a developer on an ordinary Linux
workstation: build NARF, boot it under QEMU, log in over the serial
console, run the test suite, and run **real, unmodified Linux software**
on top of the NARF kernel.

Everything here is grounded in the actual build orchestrator
(`build/cargo-narf/src/main.rs`), the rootfs regeneration scripts under
`verification/data/musl-demo/`, and the CI workflow (`.github/workflows/ci.yml`).
See also [`README.md`](../README.md) (project overview) and
[`TESTING.md`](../TESTING.md) (the full testing surface).

> **Architecture note.** **x86_64** is the first-class, full path: it runs
> the interactive shell, `boot-init`, the ELF loader, real musl/glibc
> binaries, and off-box networking. **aarch64** boots under
> `qemu-system-aarch64 -M virt` and runs the async demo + kernel-test
> suite, but its userspace is a stub — `run-interactive`, `net-smoke`,
> `redis-smoke`, and `musl-demo` all bail with "only x86_64 is wired"
> because `boot-init`/the shell are gated to
> `cfg(all(feature = "boot-init", target_arch = "x86_64"))`. Follow this
> guide with `--arch=x86_64` unless a step says otherwise.

---

## 1. Prerequisites

### 1.1 Rust toolchain

NARF pins a nightly toolchain in [`rust-toolchain.toml`](../rust-toolchain.toml):

```toml
channel = "nightly-2025-09-14"
components = ["rust-src", "llvm-tools", "clippy", "rustfmt"]
profile = "minimal"
```

`rustup` picks up the pin automatically on the first `cargo` invocation
in the repo — you do **not** need `+nightly`. The build compiles
`core`/`alloc`/`compiler_builtins` from source per target via
`-Zbuild-std` (there are no precompiled cross targets), so **`rust-src`
is required**. `llvm-tools` is needed for the ISO/objcopy paths.

If your `rustup` hasn't fetched the pin yet:

```sh
rustup show active-toolchain || rustup toolchain install
rustup component add rust-src llvm-tools clippy rustfmt
```

### 1.2 Host packages (QEMU + friends)

The authoritative package list is CI's "Install host build deps" step
(`.github/workflows/ci.yml`), which on Ubuntu installs:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  qemu-system-x86 \
  qemu-system-arm \
  qemu-efi-aarch64 \
  cpio \
  mtools \
  dosfstools \
  e2fsprogs \
  ovmf \
  xorriso
```

What each is for:

| Package | Provides | Needed for |
|---|---|---|
| `qemu-system-x86` | `qemu-system-x86_64` | every x86_64 boot/run/test command |
| `qemu-system-arm` | `qemu-system-aarch64` | `--arch=aarch64` runs |
| `qemu-efi-aarch64` | AAVMF firmware | aarch64 UEFI ISO boots |
| `cpio` | (also built in-process) | initramfs firmware CPIO |
| `mtools` / `dosfstools` | FAT tooling | `cargo narf build image` / `iso-boot` (ESP) |
| `e2fsprogs` | `mke2fs`, `debugfs` | building/editing the ext2 rootfs image |
| `ovmf` | OVMF UEFI firmware | `cargo narf build iso-boot` (UEFI boot path) |
| `xorriso` | ISO authoring | removable-media ISO construction |

Linux-compatibility fixture regeneration and some CI smokes additionally use
`musl-tools`, `clang`, `lld`, and `linux-libc-dev`.

On Arch the equivalents are `qemu-full` (or `qemu-system-x86` +
`qemu-system-aarch64`), `cpio`, `mtools`, `dosfstools`, `e2fsprogs`,
`libisoburn` (for `xorriso`), and `edk2-ovmf`. Building an ext2 rootfs
also needs `e2fsprogs >= 1.43` (for `mke2fs -d`) plus `curl` and `tar`.

### 1.3 KVM (fast runs)

QEMU auto-selects an accelerator: **KVM when `/dev/kvm` exists**, otherwise
single-threaded TCG. KVM makes boots and the test suite dramatically
faster (TCG on a CI runner is ~5–10x slower). Make sure your user can
access `/dev/kvm`:

```sh
ls -l /dev/kvm                 # should exist
sudo usermod -aG kvm "$USER"   # then log out/in
```

You don't pass any flag to opt into KVM — it's automatic. You *can*
force an accelerator with `XTASK_QEMU_ACCEL` (see §7).

---

## 2. Get the code & first build

```sh
git clone <your-narf-remote> narf
cd narf

# Cross-compile the kernel (default: narf-frame, x86_64-unknown-none, release)
cargo narf build build --arch=x86_64
```

`cargo narf build build` (dispatched to `cargo_build` in
`build/cargo-narf/src/main.rs`) runs, in effect:

```sh
cargo build -p narf-frame --target x86_64-unknown-none \
  --release \
  -Z build-std=core,compiler_builtins,alloc \
  -Z build-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128
```

The kernel ELF lands at `target/<triple>/<profile>/narf-frame`
(e.g. `target/x86_64-unknown-none/release/narf-frame`).

`BuildArgs` (shared by most subcommands) knobs:

| Flag | Default | Meaning |
|---|---|---|
| `--arch` | `x86_64` | `x86_64` or `aarch64` |
| `--debug` | off | use a debug build instead of the release default |
| `--package` | `narf-frame` | crate to build |
| `--features` | *(empty)* | comma-separated cargo features |
| `--display` | `none` | QEMU display (`none`, `gtk`, …) |
| `--hw-profile` | `full` | `full` / `minimal` / `virtio-only` / `legacy-only` |
| `--passthrough-device BDF` | *(none)* | attach an x86_64 host PCI function through VFIO; repeat per function |

The first build is slow (build-std compiles the sysroot crates); later
builds are incremental.

---

## 3. Boot it & log in

### Self-contained native EFI (x86_64)

To boot through UEFI without Limine, build the single-file source artifact:

```sh
cargo narf build efi-image
cargo narf build efi-image --run
cargo narf build efi-image --smoke
```

The normal output is `target/narf-x86_64.efi`; smoke mode writes a separate
image and powers off after boot. The run path needs QEMU + OVMF and uses a
read-only virtual FAT ESP containing only the EFI application. It embeds the
kernel, initramfs and command line. Native x86 packages use this image by
default; ISO/media commands retain their existing layouts. See [native EFI](NATIVE_UEFI.md) for installation
on an ESP, GRUB/systemd-boot entries, firmware selection, and current limits.

### 3.1 The async demo

```sh
cargo narf run run --arch=x86_64
```

This builds the kernel and launches `qemu-system-x86_64` with a q35
machine, `-cpu max`, a NUMA/HMAT topology, serial on stdio, and the
full virtio + legacy device set (see `qemu_args` in main.rs). Without
`boot-init`, the kernel runs the async demo and halts.

### 3.1.1 Pass through a physical PCIe device

PCIe assignment is configured before the guest starts, so this is an cargo narf
boot option rather than a NARF kernel command-line parameter. Linux must have
IOMMU support enabled and must already bind every assigned endpoint to
`vfio-pci`; cargo narf deliberately does not detach devices from host drivers.
For a multifunction GPU, pass both the graphics and audio functions:

```sh
# Inspect readiness without launching QEMU.
cargo narf run passthrough -d 03:00.0 -d 03:00.1

# Run the same preflight, then actually attach both functions and boot NARF.
cargo narf run run --arch=x86_64 \
  --passthrough-device 03:00.0 \
  --passthrough-device 03:00.1
```

The preflight requires usable KVM, non-empty Linux IOMMU groups, `vfio-pci`
ownership, every non-bridge endpoint in each selected group, and BARs that fit
NARF's mapped physical-address windows. It also rejects a forced TCG
accelerator. Leave `NARF_QEMU_CPU` unset unless you know the replacement keeps
the PCI hole below NARF's 1-TiB physical mapping ceiling; cargo narf clamps its
default `max` CPU model to 40 physical-address bits for this reason.

The preflight also refuses a group whose
`/sys/kernel/iommu_groups/<n>/reserved_regions` lists a `direct` range. The
platform's IOMMU table (AMD IVRS unity ranges, Intel DMAR RMRRs) then requires
the device to stay identity-mapped, Linux logs "Firmware has requested this
device have a 1:1 IOMMU mapping", and QEMU fails with `failed to setup
container for group N: ... Invalid argument`. Only firmware can remove such a
range; `direct-relaxable` ranges are harmless. The RX 6750 XT on the Gigabyte
B650I AORUS ULTRA has two (groups 14 and 15), so it cannot be passed through
on that board as shipped. Test its native modeset by booting NARF on the
host instead.

On the Linux host, enable AMD-Vi or VT-d in firmware and use the distribution's
normal early-boot VFIO configuration (`vfio-pci.ids=vendor:device`, initramfs
module configuration, or `driver_override`) to claim the device. Prefer
early-boot binding for a GPU. Runtime-unbinding the adapter driving the host
desktop can terminate the session or leave the card unable to reset. NARF sees
the assigned function as an ordinary PCIe device and needs no passthrough flag
inside the guest.

The preflight also checks two host limits that otherwise fail inside QEMU
with an unhelpful message:

- **`/dev/vfio/<group>` must be openable by your user.** vfio-pci creates the
  group nodes root-only. Until the next rebind:
  `sudo chown $USER /dev/vfio/14 /dev/vfio/15` (use your group numbers), or
  add a udev rule `SUBSYSTEM=="vfio", OWNER="<user>"`.
- **`RLIMIT_MEMLOCK` must cover the guest's RAM.** VFIO pins every page of
  guest RAM for DMA; the usual default is 8 MiB. Raise it for the shell you
  run cargo narf from (`sudo prlimit --pid $$ --memlock=unlimited`) or add
  `<user> - memlock unlimited` under `/etc/security/limits.d/` and log in
  again. The check uses `NARF_QEMU_MEM_MB` (default 1024; 4096 for
  `cachyos-root-smoke`) plus 256 MiB.

On a desktop whose only display is the card being passed through, the card
can be handed over without a reboot once nothing uses it:

```sh
sudo systemctl stop plasmalogin        # or the display manager in use
sudo modprobe vfio-pci
for d in 0000:03:00.1 0000:03:00.0; do
  echo vfio-pci | sudo tee /sys/bus/pci/devices/$d/driver_override
  echo $d | sudo tee /sys/bus/pci/devices/$d/driver/unbind
  echo $d | sudo tee /sys/bus/pci/drivers_probe
done
```

`driver_override` lasts until the next host boot. Undo it by writing an empty
line to each `driver_override` and repeating the unbind and `drivers_probe`.

When a passed-through device is a display controller, cargo narf drops QEMU's own
display adapters (`-vga none`, no virtio-gpu), so the card is the guest's only
GPU and the kernel console and any compositor use it. Firmware the card needs
before the root mounts goes into the initramfs automatically (Navi 22:
`amdgpu/navy_flounder*`, imported first with
`cargo narf firmware import-firmware --source /usr/lib/firmware --vendor amdgpu`);
`--initramfs-firmware` overrides the choice.

#### Booting an installed CachyOS on the passed-through card

`cargo narf smoke cachyos-root-smoke` boots CachyOS's own systemd as PID 1 under
`narf.disks=root-ro`. With `--disk` it boots an existing installed image, for
example a desktop VM image with plymouth and plasmalogin, instead of the
generated fixture:

```sh
cargo narf smoke cachyos-root-smoke --arch=x86_64 \
  --disk ~/vms/cachyos-fresh.raw \
  --passthrough-device 03:00.0 --passthrough-device 03:00.1 \
  --interactive --serial-log /tmp/narf-gpu.serial
```

- The image is only ever a read-only backing file. The guest's NVMe is a fresh
  qcow2 overlay (`target/narf-cachyos-disk-overlay.qcow2`); cargo narf refuses an
  image another process has open, and afterwards checks that the base image's
  size and mtime are unchanged and that a root-ro boot left no data in the
  overlay.
- The root's UUID and filesystem are read from the image's GPT (`--root-uuid`
  for a qcow2 base). An ext4 root gets no `rootflags`; btrfs gets
  `subvol=/@`.
- The image's default target (graphical.target with plasmalogin on a desktop
  install) is booted; add `--cmdline systemd.unit=multi-user.target` for a
  text boot.
- `--interactive` attaches the terminal to the serial console until the guest
  powers off or Ctrl-C. Without it the run stops at the serial login prompt
  (the image's root password is not known to cargo narf). Either way the
  units systemd reported as slow start jobs are listed at the end.
- The picture is on the card's own outputs, not in a QEMU window.

**Resetting the card between runs.** QEMU resets an assigned device when it
starts and when the guest reboots. Navi 22 has no function-level reset; the
host offers only a secondary bus reset (`cat
/sys/bus/pci/devices/0000:03:00.0/reset_method` prints `bus`), which vfio-pci
can use because both functions are assigned together. The guest boots without
OVMF, so nothing posts the card's VBIOS: NARF's Navi 22 init path
(`drivers/gpu/src/amdgpu_reset_navi22.rs`) checks for a running PSP SOS,
mode1-resets the ASIC if it finds one (restoring the cached Resizable BAR
sizes), and posts the card itself through ATOM `ASIC_Init` from the VBIOS. A
run that ends with the card still running (QEMU killed) is therefore
recovered by the next guest's own reset. If the host instead reports the card
gone (`lspci` shows header type 0x7f, or vfio logs `Unknown header type`),
only a host reboot recovers it.

### 3.2 The interactive shell + login

To get a real login shell, boot with `boot-init` on. The easiest way is
`run-interactive`, which turns on `boot-init` + `firmware-allow-unsigned`
for you, waits for the prompt, types a command, and asserts output:

```sh
# Type `echo hello world` at the shell and assert `hello world`
cargo narf run run-interactive --arch=x86_64 \
  --cmd "echo hello world" --expect "hello world"
```

`RunInteractiveArgs` adds two flags on top of `BuildArgs`:

| Flag | Default | Meaning |
|---|---|---|
| `--cmd` | `echo hello world` | line typed at the shell (harness appends `\n`) |
| `--expect` | `hello world` | substring asserted on serial stdout afterward |

To drive the console **yourself**, boot with a display and interact over
`-serial stdio`:

```sh
# boot-init on, GTK window; the serial console is your terminal
cargo narf run run --arch=x86_64 --features boot-init --display=gtk
```

**Boot flow and login.** With `boot-init`, the kernel spawns `init`, then
`getty` (in place of a bare shell). `getty` sets up a login session
(`setsid` → controlling tty → foreground process group) and execs
`/bin/shell`, so the shell runs with real job control
(`frame/src/bare_main.rs`). The boot seeds a credential store at `/etc`:

- `/etc/passwd`: `root:x:0:0:root:/root:/bin/shell`
- `/etc/shadow`: root's password hash (`$n1$…`), mode `0600` owned by uid/gid 0

**The login is user `root`, password `narf`** (salt `n4rf`; verified by
the host-tested login-core hasher — regenerate the hash there if you
change it). Log in over the serial console, and you land at the shell
prompt (`narf> `).

**What works at the prompt.** The in-tree shell parses pipes and
conditionals and runs built-ins (`echo`, `pwd`, `ls`, `cat`, `cd`, …)
plus a large set of named ELF programs baked into the image — for
example `oci_smoke`, `distro_init`, `chroot_run`, and the many
`*_smoke` binaries registered in `bare_main.rs`. Each is launched
through the real execve + ELF loader + syscall-instruction dispatch
path. Example:

```sh
cargo narf run run-interactive --arch=x86_64 \
  --cmd "oci_smoke" --expect "oci-smoke-ok"
```

---

## 4. Test suite & smokes

### 4.1 Full kernel-test suite

```sh
cargo narf test test --arch=x86_64
```

By default `Cmd::Test` runs the kernel suite and then the production-path
postflight checks:

1. **Kernel-test phase** — forces the `kernel-test` feature on, boots,
   and runs every in-kernel smoke. The runner calls `exit_kernel(0)`
   only when all pass; cargo narf gates on QEMU's exit status (a failing
   suite → nonzero → the command fails). Kernel-test builds use a
   separate disk (`target/narf-vblk-test.img`) so they never clobber
   your Alpine rootfs.
2. **Boot-smoke phase** — re-boots *without* `kernel-test` (real init
   flow) and scans serial output for panic markers + success markers.
3. **Host interoperability phase** — checks the generated btrfs image with
   the host tooling.

Use `--subsystem net,ipc` to prefix-filter the in-kernel tests. Use
`--kernel-tests-only` only for a focused iteration; it deliberately skips both
postflight checks.

### 4.2 Real-init boot smoke

```sh
cargo narf test boot-smoke --arch=x86_64
```

Forces the `boot-smoke` feature on (ACPI S5 on x86_64 or PSCI
`SYSTEM_OFF` on aarch64 after init drains), streams serial output, and fails on any panic
marker (`*** KERNEL PANIC ***`, `panicked at`, `double fault`, `general
protection`, `kernel page fault`, `unsafe precondition`) or on a timeout
without a natural QEMU power-off. Timeout: `XTASK_BOOT_SMOKE_TIMEOUT_SECS`
(default 300 seconds).

### 4.3 The linux-compat demo binaries

```sh
cargo narf smoke musl-demo --arch=x86_64   # x86_64 only
```

Runs two `run-interactive` boots verifying `/bin/hello` (hand-rolled
`syscall` asm) and `/bin/hello_musl` (stock musl-static ELF) print
through the shell + execve + ELF loader + `syscall` dispatch +
`CR4.OSFXSR`.

### 4.4 Off-box network smokes

```sh
cargo narf smoke net-smoke   --arch=x86_64   # TCP + UDP + guest DNS through SLIRP
cargo narf smoke e1000-module-net-smoke --arch=x86_64 # same over module-owned e1000
cargo narf smoke redis-smoke --arch=x86_64   # unmodified redis-server, host SET/GET
```

All force `boot-init` + `firmware-allow-unsigned` + `qemu-net` on.
`net-smoke` verifies host-to-guest TCP and UDP plus a guest DNS lookup through
the SLIRP resolver. `e1000-module-net-smoke` runs the identical protocol checks
after building, ABI-stamping, and pre-probe loading `e1000.ko` into `driver2`
with the built-in e1000 claimant disabled. `redis-smoke` opens a real host TCP
socket and performs a SET/GET round-trip. See §6 for how the forwarding works.

---

## 5. Running real Linux software (the rootfs-image model)

NARF runs unmodified Linux userlands using a **container-runtime model**:
you build an ext2 disk image holding a real distro rootfs, NARF mounts it
on the virtio-blk device at `/mnt` (with `/dev` bind-mounted and a
writable `/tmp`), and a small launcher `chroot()`s into it and `execve`s
the distro's own binaries. The kernel is never rebuilt to change what
runs inside — you edit the image.

> The rootfs images are **not committed to git** (only the `REGEN_*.sh`
> scripts are). Build the image locally first.

### 5.1 Build an Alpine (musl) rootfs

Alpine is musl-based, matching NARF's strongest ABI support. The
regeneration script is
[`verification/data/musl-demo/REGEN_alpine_rootfs.sh`](../verification/data/musl-demo/REGEN_alpine_rootfs.sh):

```sh
sh verification/data/musl-demo/REGEN_alpine_rootfs.sh
```

It downloads `alpine-minirootfs-3.21.0-x86_64.tar.gz`, unpacks it, and
builds a ~28 MiB **plain ext2** image at `target/narf-vblk.img`:

```sh
mke2fs -q -F -t ext2 -b 1024 \
  -O ^has_journal,^extent,^64bit,^metadata_csum,^dir_index,^resize_inode,^huge_file,^flex_bg,^ext_attr \
  -d "$WORK/root" target/narf-vblk.img 28672
```

The plain-ext2 options (no journal/extents/64bit/csum) deliberately
exercise NARF's indirect-block + fast-symlink read paths. `target/narf-vblk.img`
is exactly the path `cargo narf`'s `virtio_blk_image_path()` uses: if the file
already exists cargo narf uses it **verbatim**; only when it's absent does
cargo narf drop a tiny placeholder ext2 image (a single `/hello.txt`) so the
`mnt-mount-ext2` boot step has something to mount. So build the Alpine
image *before* running the distro/chroot demos.

### 5.2 Boot into the distro

The Alpine launcher is `distro_init`, which chroots into `/mnt` and execs
Alpine's own busybox:

```sh
cargo narf run run-interactive --arch=x86_64 \
  --cmd distro_init --expect alpine-shell-ran
```

Inside the chroot, `uname` prints `NARF x86_64` — Alpine's unmodified
busybox + musl running on the NARF kernel.

### 5.3 Iterate on arbitrary programs via `/probe.sh`

The generic launcher is `chroot_run`
([`verification/data/musl-demo/chroot_run.c`](../verification/data/musl-demo/chroot_run.c)).
It chroots into `/mnt`, sets `PATH`/`LD_LIBRARY_PATH`, and runs
`/probe.sh` through the distro's busybox:

```c
char *argv[] = { "busybox", "sh", "/probe.sh", NULL };
execve("/bin/busybox", argv, environ);
```

So the "run real Linux software, see what breaks" loop is: put a
`/probe.sh` into the rootfs image, then:

```sh
cargo narf run run-interactive --arch=x86_64 --cmd chroot_run --expect PROBE-DONE
```

(By convention `/probe.sh` ends by printing `PROBE-DONE`, so
`--expect PROBE-DONE` asserts it ran to completion — pick whatever
`--expect` substring matches your script's output.)

**Editing `/probe.sh` inside the image without rebuilding.** The
`REGEN_alpine_rootfs.sh` script does not seed a `/probe.sh` — you add
one. Because the image is plain ext2, `debugfs` (from `e2fsprogs`, which
you already installed) can write into it offline:

```sh
# author your script on the host
cat > /tmp/probe.sh <<'EOF'
#!/bin/sh
busybox uname -a
busybox echo "hello from inside the distro"
echo PROBE-DONE
EOF

# inject it into the rootfs image (-w = writable)
debugfs -w -R "rm /probe.sh" target/narf-vblk.img 2>/dev/null || true
debugfs -w -R "write /tmp/probe.sh probe.sh" target/narf-vblk.img
```

Then re-run the `chroot_run` command above. To iterate on a different
program, drop its binary in and call it from `/probe.sh` the same way.
(If `debugfs` write-in-place gives you trouble on your `e2fsprogs`
version, the always-works fallback is to unpack the rootfs, add the file,
and rebuild the image with `mke2fs -d` as the REGEN script does.)

### 5.4 glibc / systemd (debootstrap)

For a glibc userland (and toward systemd), build a Debian rootfs into the
same `target/narf-vblk.img` path instead of Alpine, e.g. with
`debootstrap`:

```sh
sudo debootstrap --arch=amd64 --variant=minbase trixie /tmp/debroot
# then pack /tmp/debroot into an ext2 image at target/narf-vblk.img,
# mirroring REGEN_alpine_rootfs.sh's mke2fs -d invocation.
```

Dynamic Debian glibc + `systemd --version`/`--test` run on NARF under
KVM today (with caveats around AVX-512/XSAVE and mount fstype breadth);
this is an active bring-up area rather than a one-command flow, so treat
it as advanced. There is **no** committed REGEN script for a Debian desktop
or server — you assemble that image yourself. For one built with debootstrap
for a single purpose, see §5.5.

### 5.5 Compile Rust on NARF

`verification/data/rust-on-narf/` holds a test in which NARF compiles, runs
and tests a small crate itself. The disk has Ubuntu's gcc and the toolchain of
`rust-toolchain.toml`, the same tools as in NARF's CI jobs:

```sh
verification/data/rust-on-narf/REGEN_rust_rootfs.sh   # debootstrap, sudo

NARF_VBLK_IMG=target/narf-rust-vblk.img XTASK_QEMU_SNAPSHOT=1 \
NARF_QEMU_MEM_MB=4096 NARF_QEMU_SMP=4 XTASK_RI_ECHO_TIMEOUT_SECS=4500 \
  cargo narf run run-interactive --arch=x86_64 \
    --cmd "chroot_run /bin/sh /run.sh || poweroff" \
    --expect RUST-ON-NARF-DONE
```

`run.sh` prints `RUST-STEP <name>` before each step, and the image script runs
it on Linux before it packs the disk. After a failure it prints what each
thread waits for, and the guest powers off. The `rust-on-narf` workflow does
all of this every day.

---

## 6. Off-box networking

The off-box smokes use QEMU's user-mode (SLIRP) backend plus a host→guest
port forward. The `qemu-net` feature statically configures the guest's
virtio-net iface with the well-known SLIRP lease (10.0.2.15/24, gw
10.0.2.2) at boot, so a guest server is reachable from the host via a
QEMU `hostfwd`.

- **`net-smoke`** sets `XTASK_QEMU_HOSTFWD=tcp:127.0.0.1:17777-:7777`,
  boots the auto-spawned `netserve` echo server on guest `:7777`, and
  round-trips a line from host `127.0.0.1:17777`.
- **`e1000-module-net-smoke`** uses the legacy QEMU netdev's equivalent
  forwarding, stages `e1000.ko` in an initramfs, autoloads it before PCI
  probing with `modules_domain=driver2`, and requires its exclusive 82540EM
  datapath to pass the same TCP, UDP, and DNS checks.
- **`redis-smoke`** forwards host `16379` → guest `6379`, waits for the
  unmodified `redis-server` to print `Ready to accept connections`, then
  does RESP `SET`/`GET` from the host.

You can also request forwarding manually for `cargo narf run run` by exporting
`XTASK_QEMU_HOSTFWD` yourself (form: `tcp:HOSTIP:HOSTPORT-:GUESTPORT`).
For higher-fidelity / multi-queue networking, `XTASK_QEMU_TAP=<ifname>`
switches to a real host tap backend (the guest is reachable directly at
its static IP; you pre-create + bring up the tap), and
`XTASK_QEMU_QUEUES=N` requests N virtio-net queue pairs on a
`multi_queue` tap. With `--hw-profile=legacy-only`, the same
`XTASK_QEMU_TAP` setting attaches the e1000 NIC instead. In the full hardware
profile, set `XTASK_QEMU_LEGACY_TAP=<ifname>` to give e1000 its own distinct
TAP while `XTASK_QEMU_TAP` remains assigned to virtio-net.
`XTASK_QEMU_NETDUMP=<path>` pcaps the virtio-net wire.

---

## 7. Performance knobs

All of these are environment variables read by `qemu_args`/the command
handlers in `build/cargo-narf/src/main.rs`:

| Env var | Effect | Default |
|---|---|---|
| *(automatic)* | KVM used when `/dev/kvm` exists, else TCG | auto |
| `XTASK_QEMU_ACCEL` | force accel, e.g. `kvm` or `tcg,thread=multi` | unset (auto) |
| `NARF_QEMU_SMP` | vCPU count; also drops the 16-CPU NUMA/HMAT topology (e.g. `NARF_QEMU_SMP=2` cuts boot time under TCG) | unset → `16,sockets=2,cores=8` |
| `NARF_QEMU_MEM_MB` | total guest RAM in MiB (must be even; split across 2 NUMA nodes) | `1024` |
| `NARF_QEMU_CPU` | QEMU CPU model, e.g. `max,-x2apic,-tsc-deadline` | `max` |
| `NARF_QEMU_EXTRA` | extra whitespace-separated QEMU args (e.g. `-gdb tcp::1234`) | unset |
| `NARF_QEMU_IOMMU` | x86_64 only: `intel` or `amd` puts the guest behind an emulated VT-d / AMD-Vi with interrupt remapping and x2APIC destinations (adds `kernel-irqchip=split`); the kernel turns remapping on unless booted with `intremap=off`. AMD-Vi also gets `dma-remap=on`; without it QEMU 10.2 does not translate emulated devices' DMA through the page tables | unset (no IOMMU) |
| `NARF_GIC_VERSION` | aarch64 only: `virt` GIC architecture, `2` or `3` (`2` exercises the GICv2 backend used by Qualcomm IPQ SoCs; DTBs are cached per version) | `3` |
| `XTASK_QEMU_TAP` | virtio-net TAP; e1000 TAP under `--hw-profile=legacy-only` | unset (SLIRP) |
| `XTASK_QEMU_LEGACY_TAP` | dedicated e1000 TAP in any hardware profile | unset (SLIRP) |
| `XTASK_QEMU_APPEND` | kernel cmdline via multiboot2 `-append` | unset |
| `XTASK_QEMU_TIMEOUT_SECS` | `run` / kernel-test overall cap | `2400` |
| `XTASK_QEMU_IDLE_SECS` | kernel-test phase: fail after this long with no serial output and an idle QEMU (`0` disables) | `300` |
| `XTASK_QEMU_FIRST_OUTPUT_SECS` | kernel-test phase: fail when the guest has printed nothing at all this long after launch, however busy QEMU is (`0` disables) | `120` |
| `XTASK_QEMU_SILENCE_SECS` | kernel-test phase: fail after this long with no serial output, however busy QEMU is (`0` disables) | `0` |
| `XTASK_BOOT_SMOKE_TIMEOUT_SECS` | `boot-smoke` timeout | `300` |
| `XTASK_RI_PROMPT_TIMEOUT_SECS` | `run-interactive` prompt wait | `120` |
| `XTASK_RI_ECHO_TIMEOUT_SECS` | `run-interactive` and `musl-demo` per-command wait; a `musl-demo` program that has ended without its success line fails after 20 s | `120` |

Fast local iteration on a KVM host: keep the defaults (KVM is picked
automatically). On a machine without KVM (TCG), set `NARF_QEMU_SMP=2` to
skip the expensive 16-AP bring-up for user-program smokes.

---

## 8. Feature flags (reference)

cargo narf enables the right features per command via `ensure_feature`, so you
rarely pass `--features` by hand. The ones worth knowing (defined in
`frame/Cargo.toml` and forwarded to sub-crates):

| Feature | Turns on |
|---|---|
| `boot-init` | Spawn `init` → `getty` → `/bin/shell`; the interactive/userspace path. Implies `linux-compat`. Auto-added by `run-interactive`, `net-smoke`, `redis-smoke`, `image`, `iso-boot`. x86_64 only in practice. |
| `linux-compat` | Linux-shaped syscall surface (epoll, eventfd, timerfd, clone3, mmap, fcntl, statx, mount/chroot, POSIX timers, …). Pulled in by `boot-init`. |
| `container` | PID/mount/network/UTS/IPC namespace isolation (the OCI persona). |
| `qemu-net` | Static SLIRP guest network config for off-box serving. Auto-added by the net/redis smokes. |
| `cgroup` / `cgroup-all` | cgroup-v2 unified hierarchy at `/sys/fs/cgroup`; `cgroup-all` enables every controller (pids/misc/memory/cpu/cpuset/io/psi). A kernel only *enforces* a controller it was built with. |
| `boot-smoke` | Clean shutdown after the real init flow drains (used by `boot-smoke`/`test` phase 2). |
| `firmware-allow-unsigned` | Accept unsigned firmware blobs (bring-up; signed-key infra isn't wired yet). Auto-added alongside `boot-init`. |
| `kernel-test` | In-kernel smoke-test runner (auto-added by `test` phase 1). |

`--no-default-features` pins user tasks to the BSP (the default feature
set is `user-task-smp`, which lets user tasks migrate onto APs).

---

## 9. Troubleshooting

**No `/dev/kvm` / permission denied.** QEMU silently falls back to TCG
(much slower) if `/dev/kvm` is missing or unreadable. Check
`ls -l /dev/kvm` and add yourself to the `kvm` group. Force behavior
with `XTASK_QEMU_ACCEL=kvm` (fail loudly if KVM is unavailable) or
`XTASK_QEMU_ACCEL=tcg`.

**Missing rootfs image / distro demo prints `chroot-fail`.** If
`target/narf-vblk.img` doesn't hold a real distro, cargo narf drops a tiny
placeholder (just `/hello.txt`) and the chroot launchers fail. Run
`sh verification/data/musl-demo/REGEN_alpine_rootfs.sh` first. Note the
kernel-test suite uses a *separate* disk (`narf-vblk-test.img`), so
running `cargo narf test test` won't clobber your rootfs — but any command
that *creates* the placeholder does so only when the file is absent.

**`chroot_run` runs but nothing happens / `exec-fail`.** You haven't put
a `/probe.sh` into the image (§5.3), or it isn't executable via busybox.
`debugfs -R "stat /probe.sh" target/narf-vblk.img` to confirm it's there.

**Command bails with "only x86_64 is wired".** `run-interactive`,
`net-smoke`, `redis-smoke`, and `musl-demo` are x86_64-only because
`boot-init`/the shell are gated to x86_64. Use `--arch=x86_64`.

**QEMU host crash during virtio-balloon bring-up.** Some packaged QEMU
builds (notably GitHub Actions' `qemu-system-x86`) SIGSEGV negotiating
the balloon device. Set `XTASK_QEMU_NO_BALLOON=1` to drop the device;
the balloon smokes then Skip. CI sets this globally.

**Buddy-allocator pressure / QEMU host crash under the full suite.** The
~5000-smoke suite sits near the buddy margin at the 1 GiB default and a
DMA-heavy probe can crash the emulator. Raise headroom with
`NARF_QEMU_MEM_MB=2048` (CI does this).

**x2APIC-gated smokes Skip under TCG.** CI's `qemu64` falls back to
xAPIC, so x2APIC-gated shootdown smokes Skip rather than run. If you need
them, run on a KVM host or use `XTASK_QEMU_ACCEL=tcg,thread=multi` with a
CPU model that exposes x2APIC.

**Boot hangs.** `run` kills a hung QEMU after `XTASK_QEMU_TIMEOUT_SECS`
(default 2400 seconds). The kernel-test phase of `cargo narf test test` also stops a
guest that prints nothing for `XTASK_QEMU_IDLE_SECS` (default 300 seconds)
while QEMU is idle, one that has not printed its first byte within
`XTASK_QEMU_FIRST_OUTPUT_SECS` (default 120 seconds),
or that reports a kernel panic/fault and does not exit within 10 seconds,
and names the last serial line, which is the last smoke that finished. For a live debug session, attach gdb with
`NARF_QEMU_EXTRA="-gdb tcp::1234 -S"`; under `cargo narf test test`, also set
`XTASK_QEMU_FIRST_OUTPUT_SECS=0` so the paused guest is not taken for a hung one.

---

## See also

- [`README.md`](../README.md) — project overview & quick start
- [`TESTING.md`](../TESTING.md) — the full testing surface (ISO, USB, real hardware)
- [`docs/PERSONAS.md`](PERSONAS.md) — the `linux-compat` + `container` feature personas
- `build/cargo-narf/src/main.rs` — the orchestrator every command here comes from
