# Developer guide

This guide is the short, current route from a fresh checkout to a reviewed
NARF change. See [Running on Linux](RUNNING_ON_LINUX.md) for a longer QEMU
walkthrough and [TESTING.md](../TESTING.md) for the complete test surface.

## Set up the checkout

NARF pins Rust in [`rust-toolchain.toml`](../rust-toolchain.toml), including
`rust-src`, `llvm-tools`, `clippy`, and `rustfmt`. Let `rustup` select that
toolchain; do not add an arbitrary `+nightly` override.

The common Ubuntu host dependencies are QEMU for both architectures, OVMF and
AAVMF firmware, FAT/ISO and filesystem utilities, plus the C toolchains used by
Linux-compatibility fixtures:

```sh
sudo apt-get install qemu-system-x86 qemu-system-arm qemu-efi-aarch64 \
  ovmf cpio mtools dosfstools e2fsprogs xorriso \
  musl-tools clang lld linux-libc-dev
```

The native-package Secure Boot gate additionally needs `sbsigntool`, OpenSSL,
and `python3-virt-firmware`. It uses only ephemeral CI keys. Production signing
keys must never be put in this checkout or a test fixture.

Not every package is needed for a kernel-only build. The detailed purpose of
each dependency is in [Running on Linux](RUNNING_ON_LINUX.md#1-prerequisites).

## Build, boot, and test

The x86_64 native EFI path builds one file with its kernel and initramfs:

```sh
cargo narf build efi-image
cargo narf build efi-image --run
cargo narf build efi-image --smoke
```

See [native EFI installation and running](NATIVE_UEFI.md) for prerequisites,
custom archives/command lines, ESP installation, and the distinction from the
existing Limine-backed media commands; native x86 packages use EFI images.

The `cargo narf` command is the supported front end. Optimized (`release`) builds
are the default; pass `--debug` when debug assertions or debug symbols matter.

```sh
cargo narf build build --arch=x86_64
cargo narf build build --arch=aarch64
cargo narf run run --arch=x86_64
cargo narf test test --arch=x86_64
cargo narf test test --arch=aarch64
```

For a kernel tuned to the build machine itself, add `--native` (the target
`--arch` must match the host):

```sh
cargo narf build build --arch=x86_64 --native
```

Native selects `[profile.native]` (opt-level 3, codegen-units 1; LTO stays
off — fat LTO OOMs build hosts and thin LTO mis-relocates compiler-builtins
under `code-model=kernel`) and appends `-C target-cpu=native` behind the
kernel SIMD guard: scheduling/tuning and integer instructions for the host
CPU, but FP/SIMD codegen stays disabled on x86_64 (soft-float target; the
kernel does not save FPU state on general paths) and SVE stays off on
aarch64. Expect a much longer build. The artifact is not reproducible and
may not run on older CPUs — never ship it as a release image; release builds
never default to native.

Use `--features a,b`, `--hw-profile full|minimal|virtio-only|legacy-only`, and
`--package <crate>` where appropriate. `--kasan` is x86_64-only. The
interactive Linux userspace and network/application smokes are currently
x86_64-only:

```sh
cargo narf run run-interactive --arch=x86_64 \
  --cmd "echo hello world" --expect "hello world"
cargo narf smoke net-smoke --arch=x86_64
cargo narf smoke e1000-module-net-smoke --arch=x86_64
```

For a faster focused cycle, kernel test names are prefix-filtered:

```sh
cargo narf test test --arch=x86_64 --subsystem net --kernel-tests-only
```

Before review, run the checks relevant to the changed crates and both kernel
targets. The repository-wide baseline is:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo narf test host-test
cargo narf test test --arch=x86_64
cargo narf test test --arch=aarch64
git diff --check
```

Some target-specific crates need `--target x86_64-unknown-none` or
`aarch64-unknown-none` when invoked directly. Prefer `cargo narf` for kernel
builds and tests because it supplies the build-std flags and linker settings.

## Navigate the workspace

The root `Cargo.toml` is a single workspace. Kernel mechanism is split into
small `no_std` crates: `frame/`, `memory/`, `scheduler/`, `capabilities/`,
`ipc/`, `io/`, `net/`, `filesystem/`, `userspace/`, and the driver crates under
`drivers/`. `build/cargo-narf/` owns build and QEMU orchestration. Consult the repo
map in [AGENTS.md](../AGENTS.md) and the current progress in
[STATUS.md](../STATUS.md).

Subsystem contracts normally live in `<subsystem>/specification/spec.md`;
where a directory instead names a canonical design document, follow its
README. Read the owning contract before changing the subsystem. An interface
change must update section 3 of the specification in the same change. TCB
files have the higher review and safety-argument rules in the
[process specification](../process/specification/spec.md).

## Add or extend a subsystem or driver

Start at the [extension guide](extending/README.md). It links the actual traits
and registration hooks for filesystems, memory, scheduling, IPC,
capabilities, syscalls, buses, and device classes. Use an existing small
driver as the structural reference and add tests at the lowest useful layer,
then an in-kernel smoke for cross-crate or hardware-facing behavior.

Built-in drivers register initcalls and bus matches during boot and may use the
kernel's Rust crate APIs. In-tree crates can remain workspace dependencies;
out-of-tree crates use an external composition so no NARF manifest or source
file needs an integration edit. Runtime-loadable drivers instead use the
deliberately small C module ABI described below; a loadable object cannot link
Rust kernel crates.

## Compose external crates without repository changes

Keep the integrator's manifest beside the external crates and pass it to
`build`, `run`, `test`, or `image`:

```sh
cargo narf build build --composition ../my-kernel/narf.toml
cargo narf run run --composition ../my-kernel/narf.toml
```

A `mode = "builtin"` component joins the frame's Cargo graph through a
generated overlay below `target/`; its `register` entry is invoked at the
declared init stage. If it declares `domain`, `register` receives that
compile-time `DomainId`. A `mode = "module"` component is built from its own
manifest, ABI-stamped, signed/compressed as configured, placed in the
initramfs, and assigned its domain when the loader admits it. Relative paths
are resolved from the composition file. See
[External kernel composition](extending/composition.md) for the complete
schema and contracts.

## Build a runtime module

The canonical instructions are [Writing a NARF kernel module](../modules/MODULE_AUTHORING.md)
and the [module design](../modules/DESIGN.md). The shorter
[runtime-module guide](extending/modules.md) explains the operational flow.

A standalone module is a `#![no_std]` Cargo crate built as a `staticlib`, with
`narf_module_init` and optionally `narf_module_exit`. It declares the primitive
`extern "C"` KSYMTAB functions it calls and must not depend on kernel crates.
Rust layouts and trait objects are not a stable cross-build ABI.

A dual-build driver keeps the kernel dependencies optional:

```toml
[features]
default = ["builtin"]
builtin = ["dep:narf-net", "dep:narf-bus"]
module = []
```

The built-in configuration can assign its isolation domain as a compile-time
constant. The module configuration drops the default feature and has its
domain chosen by the loader:

```sh
cat /sys/kernel/abi_hash
cargo narf build build-module --package narf-drivers-net-e1000 \
  --no-default-features --features module \
  --arch x86_64 --kernel-abi 0x1f3a90c2
```

For an out-of-tree package, add
`--manifest-path ../my-module/Cargo.toml`. For repeatable kernel and module
selection, prefer `--composition` so the ABI stamp, initramfs path, autoload
list, and per-module domain are generated together.

`drivers/net/e1000/` is the current reference dual-build consumer. Its
built-in path uses `DomainId::DRIVER_0`; its `.ko` manifest defaults to
`target_domain=net`, which an authorized loader may override with, for
example, `domain=driver3`.

For a driver that must own hardware during the ordinary boot probe, stage the
ABI-stamped image in the initramfs and boot with, for example,
`modules_load=lib/modules/e1000.ko modules_domain=driver2`. Compositions use
`modules_domains=path=domain,...` when different modules need different
placements. Autoload runs after
KABI/trust initialization and before `Stage::Device`; the e1000 facade's
`e1000-module-only` profile suppresses its built-in PCI registration for this
fixture. `cargo narf smoke e1000-module-net-smoke --arch=x86_64` is the executable
reference for that complete path.

The module manifest declares identity, ABI hash, dependencies, required
capabilities, and the default target domain. Build-time `.narf_kparams` entries
are exposed under `/sys/module/<name>/parameters/`. Dependencies must already
be loaded; NARF does not currently autoload them. Production module images
must be signed after their final raw or compressed bytes are built. Never ship
the developer-only `module-allow-unsigned` feature.

## Keep evidence with the change

Tests and documentation should establish the claim being changed. Do not
report performance from a single run: use the sample size, confidence
intervals, and statistical gates in
[verification/specification/spec.md](../verification/specification/spec.md).
For Linux ABI work, update the appropriate executable smoke and keep
the public interface in
[userspace/specification/spec.md](../userspace/specification/spec.md)
consistent with the implementation.

## Prepare an independent crate point release

Crates.io versions are not tied to the NARF kernel release. Only manifests
with an explicit `package.version` and
`package.metadata.narf.release-managed = true` participate in release
automation; crates that inherit `workspace.package.version` are left alone.

```sh
# Show the current opt-in set and its publication-tag names.
cargo narf ci crate-release list

# Prepare and locally package-check one crate. Repeat --package as needed.
cargo narf ci crate-release bump --package narf-tpm
cargo narf ci crate-release check --package narf-tpm
```

The bump command also supplies registry versions for local path dependencies.
It never publishes or commits. For a reviewed major/minor change, use
`--set NAME=VERSION`. The GitHub `Crate version pull request` workflow can run
the same operation on demand and can open monthly changed-crate PRs once the
`NARF_MONTHLY_CRATE_BUMPS` repository variable is enabled. Publication remains
disabled until the desktop-support release gate is approved.
