# NARF
<img width="1254" height="1254" alt="image" src="https://github.com/user-attachments/assets/c8d57a15-785b-4753-8351-3b75b3221db8" />


**A framekernel with first-class Linux compatibility.**

**Narf** is a `no_std` Rust operating system
for x86_64 and aarch64. NARF combines a small Ring-0 trusted computing
base (TCB) with a kernel organized into protection domains, then
exposes both a native interface and a Linux-compatible userspace
interface. The goal is to contain kernel faults without giving up the
shared-memory performance of a monolithic kernel or the software
ecosystem built around the Linux ABI.

NARF's default license is GPL-2.0-or-later. See [`LICENSE`](LICENSE) and
the [source notices](LICENSES.md).

---

## What is a framekernel?

A **framekernel** is a kernel architecture in which a small trusted
core — the *frame* — establishes the system's protection rules, while
the rest of the kernel runs in hardware-isolated domains. The frame
handles the operations that must be globally trusted: bootstrapping
the machine, entering and leaving protection domains, dispatching
traps, scheduling work, and managing memory protection.

A framekernel occupies a middle ground between familiar kernel models:

| Model | Where kernel services run | What must be trusted |
|---|---|---|
| Monolithic kernel | One privileged address space | The whole kernel, including every in-kernel driver |
| Microkernel | Separate user processes and address spaces | A small kernel; service calls cross address-space boundaries |
| Framekernel | One privileged address space split into hardware-enforced domains | The frame; isolated services remain outside the TCB |

Sharing an address space preserves direct calls and shared-memory data
paths. Hardware domains prevent “runs in Ring 0” from meaning “may
read or overwrite the entire kernel.” The result is a small security
boundary without requiring a process and page-table switch for every
kernel service.

## How NARF uses the framekernel model

NARF's frame consists of `frame/`, the memory domain manager, the
capability core, and the executor core; `security-model/` defines that
trusted boundary. Drivers and other kernel subsystems execute at Ring
0 / EL1. On the x86_64 backends, domain protection prevents them from
freely accessing the frame or one another; the aarch64 design applies
the same boundary with MTE tags.

NARF turns that architecture into a complete system with three
connected mechanisms:

1. **Domain backends.** NARF defines up to 16 protection domains. On
   x86_64, boot-time feature detection selects **PKS** on supported
   Intel systems or **PCID-tagged page tables** on AMD and older Intel
   systems. The aarch64 design maps the same contract to **MTE** tags.
   See
   [`docs/DOMAIN_BACKENDS.md`](docs/DOMAIN_BACKENDS.md).

2. **The async executor is the scheduler.** Syscalls, IRQ work, and
   driver tasks are a mix of stackless Rust `Future`s and stackful tasks.
   Direct context transfer lets a caller donate its remaining time slice
   to a callee, avoiding a second scheduling round trip.

3. **Narf-Ring carries data across boundaries.** Shared-memory rings
   transfer ownership of buffers instead of copying their bytes. The
   domain system constrains access, and the executor wakes the
   receiving task.

## Linux compatibility is a first-class feature

Linux compatibility is a supported userspace contract, not an
afterthought or a claim that NARF is internally Linux. NARF implements
a growing Linux ABI surface directly on its native process, VFS,
networking, device, and async primitives. That surface
includes Linux syscall numbers and semantics, dynamic ELF loading for
musl, familiar interfaces such as epoll/eventfd/timerfd, and Linux
device ABIs including fbdev, evdev, uinput, and DRM/KMS. Composable
`container` and `cgroup` personalities add namespaces and the cgroup-v2
hierarchy.

This compatibility is delivered as the composable `linux-compat`
personality and is enabled by default in the userspace crate. A
NARF-native build can omit it with `--no-default-features`, and CI
checks the native, Linux-compatible, container, and cgroup feature
combinations independently.

The important boundary is deliberate: Linux programs see the ABI they
expect, while NARF retains isolated kernel domains and an async-first
implementation underneath. See
[`docs/PERSONAS.md`](docs/PERSONAS.md) for feature composition.

---

## Install on a Linux distribution

> **No release exists yet.** Prebuilt native packages will be the
> recommended installation path once the first tagged release lands
> (with a one-line installer); until then there is nothing to
> download from a release page. To try NARF today, build from a
> checkout (below) and boot it under QEMU or from a USB stick — see
> [Quick start](#quick-start).

Prebuilt native packages do not require a Rust toolchain. Once the
first release is published, download the package for your
distribution from the release page, then install it with the
distribution's package manager:

```sh
VERSION=7.0.0

# Debian or Ubuntu
sudo apt install "./narf-kernel_${VERSION}_amd64.deb"

# Fedora or another RPM-based distribution
sudo dnf install ./narf-kernel-${VERSION}-*.x86_64.rpm

# Arch Linux
sudo pacman -U "./narf-kernel-${VERSION}-1-x86_64.pkg.tar.zst"
```

Packages are produced for x86_64/amd64 and aarch64/arm64. Each installs a
versioned kernel in `/boot` and an isolated UEFI payload on the mounted EFI
System Partition. It integrates with UEFI GRUB, systemd-boot/BLS, rEFInd,
and CachyOS Limine; the GRUB generator retains a direct Multiboot2
path for legacy BIOS. Run `sudo narf-uefi status` before rebooting.
Keep your distribution kernel installed and configured as the
default until you have validated NARF on the machine.

To build and install a native package from a NARF checkout, install the optional
Cargo frontend and let it detect the host package manager:

```sh
cargo install --path build/cargo-narf
cargo narf pkg detect
cargo narf pkg install --version 7.0.0 --dry-run
cargo narf pkg install --version 7.0.0
```

If NARF fails on your hardware, file a report with
[`cargo narf report`](docs/REPORTING_BUGS.md) — it collects only
allow-listed diagnostics, shows you a preview, and files a public
GitHub issue.

`cargo narf pkg install` builds a native package and delegates installation to
`apt`/`dpkg`, `dnf`/`rpm`, or `pacman`; it never copies files directly into
`/boot`. Gentoo output is generated as an overlay-ready ebuild rather than
installed automatically because overlay registration is host policy.
The x86 packager builds a native single-file EFI image containing its kernel,
initramfs, and command line. Pass `--cmdline` or `--initramfs` to customize it.
`--limine-efi /path/to/BOOTX64.EFI` explicitly selects legacy packaging.

Native packages support x86_64 UEFI/legacy BIOS and aarch64 UEFI. Their loaders
are cryptographically bound to the exact configuration and kernel. A
distribution can sign during package construction, or an administrator can run
`sudo narf-uefi install --sign-with-sbctl` with an existing enrolled `sbctl`
policy. Published project artifacts remain unsigned because the project does
not hold each machine's private key. See
[UEFI Secure Boot](docs/SECURE_BOOT.md) and
[packaging/README.md](packaging/README.md) for key-policy boundaries, ESP detection,
boot-manager integration, package creation, removal, and recovery commands.
CachyOS users should also read
[Booting NARF from CachyOS](docs/BOOTING_ON_CACHYOS.md): it separates the
supported QEMU/USB and GRUB alternate-boot workflows from the not-yet-supported
goal of running the installed CachyOS root as NARF userspace.

---

## Quick start

For a self-contained x86_64 EFI application that firmware can boot directly,
without Limine, run `cargo narf build efi-image`; add `--run` to boot through OVMF
or `--smoke` for a clean-shutdown gate. See
[Build, run, and install native EFI](docs/NATIVE_UEFI.md) for ESP installation,
boot-manager entries, firmware inclusion, and current limits. Native x86
packages use this image by default; existing media layouts remain available.

**Prerequisites:** Rust nightly (pinned in `rust-toolchain.toml`),
`qemu-system-x86_64` + `qemu-system-aarch64`, `xorriso`, `mtools`,
`ovmf` + `qemu-efi-aarch64` for the x86_64 and aarch64 UEFI paths.

```sh
# Boot the async demo under QEMU
cargo narf run run --arch=x86_64
cargo narf run run --arch=aarch64

# Boot the interactive shell — type `echo hello world` at the narf> prompt
cargo narf run run --arch=x86_64 --display=gtk

# Run the full kernel-test suite (prints a pass/fail/skip summary)
cargo narf test test --arch=x86_64

# Run an OCI-style container end-to-end: the `oci_smoke` runtime reads a
# kernel-seeded bundle at /oci, unshares namespaces, chroots into the
# bundle rootfs, and execs the contained entrypoint, which proves it is
# isolated (sees the container's own /etc/os-release). The nightly
# `nightly-oci` CI job runs this same demo on a schedule.
cargo narf run run-interactive --arch=x86_64 --cmd "oci_smoke" --expect "oci-smoke-ok"

# Serve off-box: boot a guest TCP echo server reachable from the host via
# a QEMU port-forward, then connect a real host socket and round-trip a
# line over virtio-net (kernel TCP server path + blocking accept).
cargo narf smoke net-smoke --arch=x86_64

# Boot via Limine ISO + OVMF UEFI and require a clean boot marker
cargo narf build iso-boot --arch=x86_64

# Boot the AA64 fallback loader + ESP under AAVMF
cargo narf build iso-boot --arch=aarch64

# Build the ISO without booting
cargo narf build image --arch=x86_64

# Build a GRUB bundle (direct BIOS Multiboot2 + UEFI chainload assets)
cargo narf build grub-image --arch=x86_64
```

External developers and distributions can compose crates without editing this
checkout. Built-ins are linked into the frame Cargo graph; modules are
ABI-stamped, staged, and optionally autoloaded:

```sh
cargo narf build build --composition ../my-kernel/narf.toml
cargo narf run run --composition ../my-kernel/narf.toml

# One-off local development
cargo narf build build --builtin-crate ../my-driver/Cargo.toml
cargo narf run run --module-crate ../my-module/Cargo.toml \
  --allow-unsigned-modules
```

See [External kernel composition](docs/extending/composition.md) for the
manifest, crate entry contract, static/load-time domain selection, signing,
and image behavior.

Maintainers can prepare independently versioned crate releases without tying
them to the kernel version. See the
[developer guide](docs/DEVELOPER_GUIDE.md#prepare-an-independent-crate-point-release)
for point bumps, local package preflight, and the review-only monthly PR
workflow. Crates.io publication is not enabled yet.

**Hardware profiles** isolate driver paths under `cargo narf run run`:

```sh
cargo narf run run --arch=x86_64 --hw-profile=minimal      # serial only
cargo narf run run --arch=x86_64 --hw-profile=virtio-only  # virtio + serial
cargo narf run run --arch=x86_64 --hw-profile=legacy-only  # non-virtio + serial
```

**Burning to USB** for real-hardware boot:

```sh
# Auto-detect the first USB-attached disk
sudo cargo narf disk disk-write

# Or specify the device + fast-wipe (zeroes MBR/GPT/ESP regions only)
sudo cargo narf disk disk-write --device=/dev/sdX --fast-wipe
sync && sudo eject /dev/sdX
```

cargo narf refuses to write to a non-USB-attached device — `/dev/sda`
that's your system disk won't be touched by accident. For a real
partitioned install (GPT + ESP + ext4 root), use `disk-write-partitioned`
with `--esp-size-mib` / `--root-fs` / `--root-label` flags.

---

## How it differs from Linux / BSD

| | Linux / BSD | NARF |
|---|---|---|
| TCB | Monolithic kernel — every driver is in the TCB | Minimal `frame/` + memory domain manager + caps core + executor + `security-model/`; drivers are *not* in the TCB |
| Isolation | Address space (rings 0/3) | Up to 16 Ring-0 domains; PKS / PCID enforcement on x86_64, MTE design on aarch64 |
| IPC | pipes / UDS / SysV / futex / io_uring | `Narf-Ring` — typed zero-copy ownership transfer with explicit acquire/release |
| Concurrency | Threads + locks | Stackless `Future`s and stackful tasks on a domain-aware executor; direct context transfer |
| ACPI / AML | ACPICA (C, imported) | From-scratch Rust parser + AML interpreter inside the TCB |

A Linux-compat persona (`--features linux-compat`) sits on top of the
native surface and exposes Linux syscall numbers so musl-static binaries
can run. A `container` persona adds PID / mount / network / UTS / IPC
namespaces orthogonally. See [`docs/PERSONAS.md`](docs/PERSONAS.md) and
[`COMPARISON.md`](COMPARISON.md) (longer-form comparison with Linux,
the BSDs, and classical microkernels).

---

## Repository layout

```
narf/
├── DESIGN.md / STATUS.md / GLOSSARY.md / AGENTS.md
├── docs/                       — PERSONAS, DOMAIN_BACKENDS, design notes
│
│ ── Cross-cutting ──
├── arch/                       — HAL: x86_64 + aarch64
├── abi/                        — Kernel ↔ user boundary (async rings)
├── security-model/             — Threat model, capabilities × domains
├── build/cargo-narf/                — Cargo workspace orchestration + QEMU harness
├── verification/               — Kernel-test harness, smoke registry
├── process/                    — Contribution flow, AI-agent rules, security
│
│ ── TCB + core ──
├── frame/                      — TCB: boot CPU, traps, panic path
├── memory/                     — Phys alloc, VM, PKS / MTE / PCID domains
├── capabilities/               — Cap tables, `Cap<T, R>` types, derivation
├── scheduler/                  — Async executor, direct context transfer
├── ipc/                        — Narf-Ring zero-copy rings
├── interrupts/                 — UIPI (x86_64), GICv3 ITS (aarch64), IRQ routing
├── lib/                        — no_std sync, intrusive collections, typed IDs
│
│ ── Platform ──
├── boot/                       — Bootloader handoff (PVH / FDT)
├── console/                    — Early serial (16550A / PL011), panic sink
├── time/                       — Monotonic + wall clocks, hrtimers
├── rcu/                        — QSBR, epoch, hazard pointers, sleepable
├── bus/                        — PCIe ECAM + MMIO + devicetree enumeration
├── io/                         — DMA buffer management, IOMMU / SMMU
├── acpi/  aml/                 — ACPI table parser + AML interpreter
├── power/                      — Idle states, DVFS, suspend / resume, thermal
├── crypto/                     — Primitives, DRBG, `Cap<Key>`, signed manifests
├── tpm/                        — TPM 2.0 (TIS / CRB) + measured boot
├── wireless/                   — WPA3 SAE, common 802.11 utilities
│
│ ── Drivers ──
├── drivers/                    — Driver framework
│   ├── virtio/  nvme/  net/    — Block, network
│   ├── gpu/  hwmon/  usb/      — Display, thermal, USB host + HID
│   ├── input/  i2c/  gpio/     — Touchpad / keyboard, bus controllers
│   ├── platform/  storage/     — EC, SDHCI, AHCI
│   └── wireless/               — iwlwifi, ath11k, rtw88, rtw89, rtl8xxxu, mt76
│
│ ── Storage + filesystems ──
├── block/                      — Block-device trait + I/O scheduler
├── filesystem/                 — VFS, mount tree, page cache, ext2/Btrfs, devpts
│
│ ── Userspace ──
├── userspace/                  — Process model, ELF loader, syscall surface
├── user-runtime/               — Userspace syscall wrappers
├── narf-libc/                  — In-tree no_std libc shim
│
│ ── Networking ──
├── net/                        — Frame-ring contract, iface registry, TCP/UDP/ICMP host stack
│
│ ── Observability ──
├── tracing/                    — USDT, dynamic probes, FnTime, flight recorders
├── observability/              — PMU, GDB stub, crash dumps, FB status-panel
├── fb/                         — Framebuffer driver + FB status-panel slot
```

Every subsystem folder contains a `specification/spec.md` (purpose,
public interface, invariants), a `research/README.md` (annotated
reading list), and `research/summaries/` (distilled primary sources).

---

## Target architectures

| Arch | Status |
|---|---|
| **x86_64** | First-class. Limine Multiboot2 path; removable and installed UEFI boot is OVMF-gated, including a signed Secure Boot chain and tampered-kernel rejection. |
| **aarch64** | First-class. Linux-compatible FDT entry via direct boot or the digest-bound `BOOTAA64.EFI` loader; removable media and native packages are AAVMF-gated. Generic Timer + GICv3 + PSCI. |

---

## Documentation index

| Doc | When to read |
|---|---|
| [`AGENTS.md`](AGENTS.md) | Token-efficient navigation map (for AI agents and humans in a hurry) |
| [`DESIGN.md`](DESIGN.md) | Architecture and design direction |
| [`GLOSSARY.md`](GLOSSARY.md) | Framekernel / Narf-Ring / Domain definitions |
| [`STATUS.md`](STATUS.md) | Milestone progress, exercised paths, and open work |
| [`COMPARISON.md`](COMPARISON.md) | Long-form comparison with Linux, the BSDs, and classical microkernels |
| [`docs/PERSONAS.md`](docs/PERSONAS.md) | `linux-compat` + `container` feature surfaces |
| [`docs/DOMAIN_BACKENDS.md`](docs/DOMAIN_BACKENDS.md) | Per-silicon enforcement matrix (PKS / MTE / PCID / VMPL / SFI) |
| [`docs/SECURE_BOOT.md`](docs/SECURE_BOOT.md) | UEFI trust chain, signing/enrollment policy, and tamper-negative tests |
| [`docs/extending/composition.md`](docs/extending/composition.md) | Link external crates as built-ins or build/stage them as modules without repository edits |
| [`process/specification/spec.md`](process/specification/spec.md) | Contribution flow (binding on humans and AI agents) |
| [`security-model/specification/spec.md`](security-model/specification/spec.md) | Threat model, cap × domain composition |
| `<subsystem>/specification/spec.md` | Per-crate purpose, public interface, invariants |

---

## Contributing

Pull requests are welcome. NARF is designed to be modular and
composable: subsystems are crates behind trait interfaces, so multiple
implementations can coexist — a new driver, filesystem, scheduler
policy, or domain backend can land as its own crate implementing the
existing traits, without rewriting the core. If you are adding an
alternative implementation, keep the trait surface stable and put the
new code behind it.

The contribution flow is defined in
[`process/specification/spec.md`](process/specification/spec.md), which
is binding on humans and AI agents alike. In short:

1. Open an issue describing the problem or feature, classified by
   change class (trivial, standard, interface, TCB, security-critical).
2. Work on a short-lived topic branch off `main`.
3. Open a pull request stating the change class, the subsystems and
   spec sections touched, the security impact, and the tests run.
4. Review bars follow the change class: TCB changes need two
   maintainers including a security reviewer, and interface changes
   must carry the spec update in the same PR.

AI agents contribute through identifiable, auditable accounts and never
merge. Maintainers merge; see the process spec for the merge gates.

Found a bug? File it with [`cargo narf report`](docs/REPORTING_BUGS.md)
— it collects only allow-listed diagnostics, shows a preview, and files
a public GitHub issue.

---

## Donate

This project does not take donations. NARF shares its name with the
**Native American Rights Fund**, a nonprofit that fights to protect
Native American rights, resources, and lifeways through litigation,
legal advocacy, and legal expertise. If you would like to donate,
please donate to them: [https://narf.org/](https://narf.org/).

---

## License

NARF adopted GPL-2.0-or-later on 2026-05-20. The full GPL version 2 text
is in [`LICENSE`](LICENSE). Source file headers and accompanying notices
identify upstream copyright holders, license terms, and exceptions that
apply to individual files. The [license index](LICENSES.md) links
to the additional license texts and Linux kernel credits.

Code written before the relicense was originally MPL-2.0 and carries its
historical clean-room provenance where documented. For attribution of
adapted code and NARF material used in generated source, see
[Source attribution](AGENTS.md#source-attribution).
