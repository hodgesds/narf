// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![allow(
    clippy::doc_lazy_continuation,
    clippy::type_complexity,
    clippy::never_loop,
    clippy::manual_strip
)]
// NARF build orchestrator (the `cargo narf` dev frontend).
// Spec: build/specification/spec.md §3.
//
// `cargo narf run run   --arch=x86_64 [--release]` — cross-build + QEMU boot
// `cargo narf test test --arch=aarch64`            — boot + run kernel tests
// `cargo narf test host-test`                      — fast host unit-test gate
// `cargo narf build image --arch=<arch>`           — bootable UEFI media
// `cargo narf build grub-image --arch=x86_64`      — GRUB bundle (direct BIOS + UEFI shim)
// `cargo narf build bzimage`                        — kexec-loadable bzImage (x86_64)

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

mod aarch64_initrd;
mod affected;
/// Android boot image v4 packer for Pixel 7 (`panther`) bring-up (#5675).
mod android_boot;
/// `verification/specification/spec.md` §8's statistics, split out because
/// they are the only part of cargo narf with unit tests — a wrong t-distribution
/// tail invalidates every number that passes through it, silently.
mod bench_stats;
/// The `bpf` subcommand: boot the suite, harvest the samples, apply §8.
mod bpf_bench;
mod btrfs_crash;
mod btrfs_cycles;
mod btrfs_host;
mod btrfs_interop;
mod build_commit;
mod bzimage_image;
/// `cachyos-gate`: the pre-hardware validation matrix for the installed
/// CachyOS root (docs/BOOTING_ON_CACHYOS.md, "Pre-hardware validation gate").
mod cachyos_gate;
mod cachyos_root;
mod ci_clippy;
mod composition;
mod configs;
mod crate_release;
mod ctap_e2e;
mod efi_image;
mod embedded_budget;
mod embedded_census;
mod ext4_host;
mod ext4_interop;
mod frame_budget;
mod guest_cpus;
mod hibernate_e2e;
mod http3_smoke;
mod kallsyms;
mod kaslr_knob;
#[cfg(test)]
mod lock_heads;
/// The `affected` subcommand: crate reverse-dependency closure → the set
/// of CI jobs/subsystems a diff can affect. Its pure core is unit-tested.
mod net_robust;
mod passthrough;
/// QEMU `raspi4b` boot smoke for `--board raspi4b` (tracker #3565).
mod raspi4b;
mod relocs;
mod usb_image;
mod wifi_firmware;
mod wifi_fixture_tools;

/// NARF build orchestrator (`cargo narf`).
///
/// The top level is one group per area; each group holds the commands that
/// used to be flat `cargo xtask <command>` invocations, e.g.
/// `cargo xtask build` is now `cargo narf build build` and
/// `cargo xtask test` is now `cargo narf test test`. `cargo xtask` itself
/// keeps working as a deprecated shim (see `normalized_args`).
#[derive(Parser)]
#[command(
    name = "cargo narf",
    bin_name = "cargo narf",
    author,
    version,
    about = "NARF build orchestrator"
)]
pub(crate) struct Cli {
    /// NARF source checkout. Defaults to the current directory or an ancestor.
    /// Only the `pkg` group uses it; the dev groups locate the workspace
    /// themselves via `workspace_root()`.
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    #[command(subcommand)]
    command: TopCommand,
}

/// Top-level command groups for `cargo narf`.
#[derive(Subcommand)]
pub(crate) enum TopCommand {
    /// Cross-compile the kernel and build artifacts.
    #[command(subcommand)]
    Build(BuildCmd),
    /// Run kernel tests and host unit tests.
    #[command(subcommand)]
    Test(TestCmd),
    /// Cross-compile and boot under QEMU.
    #[command(subcommand)]
    Run(RunCmd),
    /// Live smoke checks (network, filesystems, CachyOS, modules).
    #[command(subcommand)]
    Smoke(SmokeCmd),
    /// Performance benchmarks with a Linux baseline.
    #[command(subcommand)]
    Bench(BenchCmd),
    /// Firmware packaging and Wi-Fi deployment tools.
    #[command(subcommand)]
    Firmware(FirmwareCmd),
    /// Native distribution packages (build / install / detect).
    #[command(subcommand)]
    Pkg(crate::pkg::PkgCmd),
    /// CI tooling: affected-set computation, clippy, crate releases.
    #[command(subcommand)]
    Ci(CiCmd),
    /// USB sticks and disk images.
    #[command(subcommand)]
    Disk(DiskCmd),
    /// Collect diagnostics and file a bug report on GitHub
    /// (host-side Linux path only; alias: bug-report).
    #[command(alias = "bug-report")]
    Report(crate::report::ReportArgs),
}

#[derive(Subcommand)]
pub(crate) enum BuildCmd {
    /// Cross-compile the kernel.
    Build(BuildArgs),
    /// Cross-compile a kernel-module crate into a single relocatable
    /// object — the NARF equivalent of a `.ko`.
    BuildModule(BuildModuleArgs),
    /// Verify and append an Ed25519 trailer to an already-built raw or
    /// compressed module image.
    AttachModuleSignature(AttachModuleSignatureArgs),
    /// Build a self-contained x86_64 EFI image; optionally run it through OVMF.
    EfiImage(efi_image::Args),
    /// Emit a kexec-loadable bzImage (x86_64) from the kernel ELF:
    /// setup header + flattened payload, initrd/cmdline supplied by
    /// the host loader at `kexec -c -l` time, never embedded.
    #[command(name = "bzimage")]
    BzImage(bzimage_image::Args),
    /// Pack the Pixel 7 (`panther`) Android boot image (header v4,
    /// LZ4-legacy kernel, self-signed AVB hash footer) for the
    /// unlocked `fastboot boot` path. Builds `--board panther`
    /// unless `--kernel-image` names an already-flattened Image.
    #[command(name = "android-boot-image")]
    AndroidBootImage(android_boot::Args),
    /// Produce a bootable image.
    Image(BuildArgs),
    /// Produce a GRUB bundle. BIOS boots the generated Multiboot2 ELF
    /// directly; x86_64 UEFI chainloads the bundled Limine EFI app.
    GrubImage(GrubImageArgs),
    /// Build removable media and boot it under OVMF/AAVMF UEFI.
    IsoBoot(BuildArgs),
    /// Extract the kernel's relocation table for KASLR and report what a
    /// boot-time slide would have to patch.
    Relocs(RelocsArgs),
    /// Generate the kernel symbol table (`/proc/kallsyms`) from a linked
    /// image, optionally patching it into the `.kallsyms` reservation.
    Kallsyms(KallsymsArgs),
}

#[derive(Subcommand)]
pub(crate) enum TestCmd {
    /// Cross-compile and run kernel tests under QEMU.
    Test(TestArgs),
    /// Run the fast, hardware-independent unit-test suite on the host.
    HostTest(HostTestArgs),
    /// Cross-compile and boot under QEMU as a real init pass (no
    /// kernel-test feature), parsing serial output for panic markers
    /// and known success markers.
    BootSmoke(BootSmokeArgs),
}

#[derive(Subcommand)]
pub(crate) enum RunCmd {
    /// Cross-compile and boot under QEMU.
    Run(BuildArgs),
    /// Cross-compile and boot under QEMU with `boot-init` on, drive
    /// the serial port programmatically, and assert the guest echoes.
    RunInteractive(RunInteractiveArgs),
    /// Boot under QEMU with a graphical display + the user-mode
    /// testbin running.
    Demo(BuildArgs),
    /// Cross-compile and boot the mounted /mnt rootfs's
    /// `/lib/systemd/systemd` as REAL PID 1.
    SystemdPid1(BuildArgs),
    /// Check the host is set up to pass a PCIe device through to QEMU, and
    /// print the launch recipe. Checks only; it launches nothing.
    /// (Lives in `run` because it is the QEMU-boot preflight check.)
    Passthrough(PassthroughArgs),
}

#[derive(Subcommand)]
pub(crate) enum SmokeCmd {
    /// Live TCP/UDP/DNS network-stack smoke over virtio-net.
    NetSmoke(NetSmokeArgs),
    /// Off-box redis smoke over virtio-net.
    RedisSmoke(BuildArgs),
    /// Boot a CachyOS-layout btrfs root as an NVMe disk and wait for
    /// agetty's login prompt.
    CachyosRootSmoke(cachyos_root::Args),
    /// Build a CachyOS-shaped btrfs disk image, boot it root-rw, and
    /// require host `btrfs check` clean.
    BtrfsRootrwInterop(btrfs_interop::Args),
    /// Kill QEMU right after a btrfs `fsync` returns, reboot, and require
    /// the data back plus a clean host `btrfs check`.
    BtrfsCrashSmoke(btrfs_crash::Args),
    /// Many btrfs mount -> write -> sync -> unmount -> remount -> verify
    /// cycles in one boot per guest.
    BtrfsCycles(btrfs_cycles::Args),
    /// Hibernate on one boot and resume on the next (S4).
    HibernateE2e(hibernate_e2e::Args),
    /// Fixture CTAP2 token + fixture-TPM acceptance in QEMU (#1007).
    CtapE2e(ctap_e2e::Args),
    /// Host-side (no QEMU) root-rw btrfs harness.
    BtrfsHostRw(btrfs_host::Args),
    /// Host-side (no QEMU) ext4 write harness.
    Ext4HostRw(ext4_host::Args),
    /// Build a GPT disk whose root is LUKS1 around an ext4 filesystem,
    /// boot it root-rw, type the passphrase, and verify on the host.
    Ext4RootrwInterop(ext4_interop::Args),
    /// Pre-hardware validation gate for booting the installed CachyOS root.
    CachyosGate(cachyos_gate::Args),
    /// Exercise real HTTP/3 from a running CachyOS guest through SLIRP.
    Http3Smoke(http3_smoke::Args),
    /// NVMe flush + clean-shutdown check.
    NvmePoweroffCheck(RunInteractiveArgs),
    /// The same live TCP/UDP/DNS smoke over an exclusively module-driven
    /// QEMU e1000.
    E1000ModuleNetSmoke(BuildArgs),
    /// USB datapath C-ABI proof over QEMU's `usb-serial`.
    FtdiModuleSerialSmoke(BuildArgs),
    /// Block datapath C-ABI proof over QEMU's NVMe controller.
    NvmeModuleBlockSmoke(BuildArgs),
    /// USB + block datapath C-ABI proof over QEMU's `usb-storage`.
    UsbStorageModuleBlockSmoke(BuildArgs),
    /// The same live TCP/UDP/DNS smoke over the built-in igb driver.
    IgbNetSmoke(BuildArgs),
    /// Internal: net-smoke's namespace TCP peer. Runs inside `unshare -rn`.
    #[command(hide = true)]
    NetPeer(NetPeerArgs),
    /// Boot under QEMU and verify both linux-compat demo binaries.
    MuslDemo(MuslDemoArgs),
}

#[derive(Subcommand)]
pub(crate) enum BenchCmd {
    /// Off-box redis PERFORMANCE benchmark with a Linux baseline.
    Redis(BuildArgs),
    /// stress-ng PERFORMANCE sweep with a Linux baseline.
    Stress(BuildArgs),
    /// `perf bench` PERFORMANCE sweep with a Linux baseline.
    Perf(BuildArgs),
    /// Multi-queue / RSS throughput+latency benchmark.
    MtEcho(BuildArgs),
    /// BPF microbenchmark suite under the `verification/` §8 statistical
    /// protocol.
    Bpf(bpf_bench::BpfBenchArgs),
}

#[derive(Subcommand)]
pub(crate) enum FirmwareCmd {
    /// Wrap a raw firmware payload with the NARF trailer.
    PackFirmware(PackFirmwareArgs),
    /// Bulk-import firmware blobs from a source directory tree.
    ImportFirmware(ImportFirmwareArgs),
    /// Inventory Wi-Fi firmware payloads and unresolved deployment prerequisites.
    WifiFirmware(wifi_firmware::Args),
    /// Encode explicit Wi-Fi deployment board facts in Rust.
    WifiFixtures(wifi_fixture_tools::Args),
}

#[derive(Subcommand)]
pub(crate) enum CiCmd {
    /// Compute which CI jobs and kernel-test subsystems a change can
    /// affect, from the git diff against a base ref + the workspace
    /// reverse-dependency closure.
    Affected(affected::AffectedArgs),
    /// Lint changed packages, without linting their dependencies.
    ClippyChanged(ci_clippy::Args),
    /// Enforce the embedded footprint budgets on one measurement,
    /// report trend/headroom, and diff the initcall census
    /// against its pin (issue #1062).
    EmbeddedBudget(embedded_budget::Args),
    /// Enumerate the kernel-test fan-out groups for CI as JSON
    /// (fan-out scope L1(b), trackers #3794/#3806): one group per
    /// affected subsystem tag for small selections, sharded groups
    /// for large ones, and the fixed full-suite partition when no
    /// subsystem filter is given.
    KernelTestGroups(KernelTestGroupsArgs),
    /// Run the host-side btrfs write-interop postflight on one
    /// NARF-written image (the kernel-test aggregate job runs this
    /// on the image the btrfs group uploaded).
    BtrfsPostflight(BtrfsPostflightArgs),
    /// Build every kernel-test `.ko` fixture once into a directory
    /// mirroring the guest paths, so prebuilt-image jobs stage them
    /// without a toolchain (see `NARF_PREBUILT_FIXTURES`).
    BuildTestFixtures(BuildTestFixturesArgs),
    /// Plan, validate, or prepare independently versioned crates for release.
    CrateRelease(crate_release::Args),
}

#[derive(Subcommand)]
pub(crate) enum DiskCmd {
    /// Wipe and burn the NARF ISO to a USB stick, with verification
    /// after a logical detach.
    DiskWrite(DiskWriteArgs),
    /// Wipe a USB stick and lay out a partitioned NARF disk.
    DiskWritePartitioned(DiskWritePartitionedArgs),
    /// Build a UEFI USB-stick image file (MBR + FAT32 ESP) with the
    /// persistent boot log enabled.
    UsbImage(Box<usb_image::UsbImageArgs>),
}

/// Translate the nested `cargo narf` CLI into the flat internal `Cmd`
/// dispatch form. `Pkg` is never translated: `main()` dispatches it to
/// the packaging frontend before calling this.
fn to_flat(cmd: TopCommand) -> Cmd {
    match cmd {
        TopCommand::Build(c) => match c {
            BuildCmd::Build(a) => Cmd::Build(a),
            BuildCmd::BuildModule(a) => Cmd::BuildModule(a),
            BuildCmd::AttachModuleSignature(a) => Cmd::AttachModuleSignature(a),
            BuildCmd::EfiImage(a) => Cmd::EfiImage(a),
            BuildCmd::BzImage(a) => Cmd::BzImage(a),
            BuildCmd::AndroidBootImage(a) => Cmd::AndroidBootImage(a),
            BuildCmd::Image(a) => Cmd::Image(a),
            BuildCmd::GrubImage(a) => Cmd::GrubImage(a),
            BuildCmd::IsoBoot(a) => Cmd::IsoBoot(a),
            BuildCmd::Relocs(a) => Cmd::Relocs(a),
            BuildCmd::Kallsyms(a) => Cmd::Kallsyms(a),
        },
        TopCommand::Test(c) => match c {
            TestCmd::Test(a) => Cmd::Test(a),
            TestCmd::HostTest(a) => Cmd::HostTest(a),
            TestCmd::BootSmoke(a) => Cmd::BootSmoke(a),
        },
        TopCommand::Run(c) => match c {
            RunCmd::Run(a) => Cmd::Run(a),
            RunCmd::RunInteractive(a) => Cmd::RunInteractive(a),
            RunCmd::Demo(a) => Cmd::Demo(a),
            RunCmd::SystemdPid1(a) => Cmd::SystemdPid1(a),
            RunCmd::Passthrough(a) => Cmd::Passthrough(a),
        },
        TopCommand::Smoke(c) => match c {
            SmokeCmd::NetSmoke(a) => Cmd::NetSmoke(a),
            SmokeCmd::RedisSmoke(a) => Cmd::RedisSmoke(a),
            SmokeCmd::CachyosRootSmoke(a) => Cmd::CachyosRootSmoke(a),
            SmokeCmd::BtrfsRootrwInterop(a) => Cmd::BtrfsRootrwInterop(a),
            SmokeCmd::BtrfsCrashSmoke(a) => Cmd::BtrfsCrashSmoke(a),
            SmokeCmd::BtrfsCycles(a) => Cmd::BtrfsCycles(a),
            SmokeCmd::HibernateE2e(a) => Cmd::HibernateE2e(a),
            SmokeCmd::CtapE2e(a) => Cmd::CtapE2e(a),
            SmokeCmd::BtrfsHostRw(a) => Cmd::BtrfsHostRw(a),
            SmokeCmd::Ext4HostRw(a) => Cmd::Ext4HostRw(a),
            SmokeCmd::Ext4RootrwInterop(a) => Cmd::Ext4RootrwInterop(a),
            SmokeCmd::CachyosGate(a) => Cmd::CachyosGate(a),
            SmokeCmd::Http3Smoke(a) => Cmd::Http3Smoke(a),
            SmokeCmd::NvmePoweroffCheck(a) => Cmd::NvmePoweroffCheck(a),
            SmokeCmd::E1000ModuleNetSmoke(a) => Cmd::E1000ModuleNetSmoke(a),
            SmokeCmd::FtdiModuleSerialSmoke(a) => Cmd::FtdiModuleSerialSmoke(a),
            SmokeCmd::NvmeModuleBlockSmoke(a) => Cmd::NvmeModuleBlockSmoke(a),
            SmokeCmd::UsbStorageModuleBlockSmoke(a) => Cmd::UsbStorageModuleBlockSmoke(a),
            SmokeCmd::IgbNetSmoke(a) => Cmd::IgbNetSmoke(a),
            SmokeCmd::NetPeer(a) => Cmd::NetPeer(a),
            SmokeCmd::MuslDemo(a) => Cmd::MuslDemo(a),
        },
        TopCommand::Bench(c) => match c {
            BenchCmd::Redis(a) => Cmd::RedisBench(a),
            BenchCmd::Stress(a) => Cmd::StressBench(a),
            BenchCmd::Perf(a) => Cmd::PerfBench(a),
            BenchCmd::MtEcho(a) => Cmd::MtEchoBench(a),
            BenchCmd::Bpf(a) => Cmd::BpfBench(a),
        },
        TopCommand::Firmware(c) => match c {
            FirmwareCmd::PackFirmware(a) => Cmd::PackFirmware(a),
            FirmwareCmd::ImportFirmware(a) => Cmd::ImportFirmware(a),
            FirmwareCmd::WifiFirmware(a) => Cmd::WifiFirmware(a),
            FirmwareCmd::WifiFixtures(a) => Cmd::WifiFixtures(a),
        },
        TopCommand::Ci(c) => match c {
            CiCmd::Affected(a) => Cmd::Affected(a),
            CiCmd::ClippyChanged(a) => Cmd::ClippyChanged(a),
            CiCmd::EmbeddedBudget(a) => Cmd::EmbeddedBudget(a),
            CiCmd::KernelTestGroups(a) => Cmd::KernelTestGroups(a),
            CiCmd::BtrfsPostflight(a) => Cmd::BtrfsPostflight(a),
            CiCmd::BuildTestFixtures(a) => Cmd::BuildTestFixtures(a),
            CiCmd::CrateRelease(a) => Cmd::CrateRelease(a),
        },
        TopCommand::Disk(c) => match c {
            DiskCmd::DiskWrite(a) => Cmd::DiskWrite(a),
            DiskCmd::DiskWritePartitioned(a) => Cmd::DiskWritePartitioned(a),
            DiskCmd::UsbImage(a) => Cmd::UsbImage(*a),
        },
        TopCommand::Report(a) => Cmd::Report(a),
        TopCommand::Pkg(_) => unreachable!("pkg is dispatched in main() before to_flat()"),
    }
}

#[derive(clap::Args, Clone, Default)]
pub(crate) struct HostTestArgs {
    /// Comma-separated host-suite packages to run (see
    /// `HOST_TEST_PACKAGES`); unset runs the whole suite. CI passes
    /// the affected selection from `cargo narf ci affected`.
    #[arg(long)]
    packages: Option<String>,
}

#[derive(clap::Args, Clone)]
pub(crate) struct BootSmokeArgs {
    #[command(flatten)]
    build: BuildArgs,
    /// Boot this prebuilt kernel ELF instead of building one. The
    /// image must already carry the `boot-smoke` feature.
    #[arg(long)]
    prebuilt: Option<PathBuf>,
}

#[derive(clap::Args, Clone)]
pub(crate) struct NetSmokeArgs {
    #[command(flatten)]
    build: BuildArgs,
    /// Boot this prebuilt kernel ELF instead of building one. The
    /// image must already carry `boot-init`, `firmware-allow-unsigned`
    /// and `qemu-net` (the shared musl-demo image does).
    #[arg(long)]
    prebuilt: Option<PathBuf>,
}

#[derive(clap::Args, Clone)]
pub(crate) struct BuildTestFixturesArgs {
    #[arg(long)]
    arch: Arch,
    /// Directory to write the fixture bundle into, mirroring the
    /// guest paths (`lib/modules/...`).
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct RelocsArgs {
    /// Linked kernel ELF to read.
    elf: std::path::PathBuf,
    /// Write the encoded table here instead of only reporting counts.
    #[arg(long)]
    out: Option<std::path::PathBuf>,
    /// Patch the table into the image's reserved `.kaslr_relocs` section.
    #[arg(long)]
    patch: bool,
}

#[derive(clap::Args)]
pub(crate) struct KallsymsArgs {
    /// Linked kernel ELF to read.
    elf: std::path::PathBuf,
    /// Write the table into the image's reserved `.kallsyms` section.
    #[arg(long)]
    patch: bool,
    /// Print the image's (patched) table in `/proc/kallsyms` format, with
    /// every address moved by this KASLR slide (hex `0x...` or decimal; the
    /// panic report's "Kernel Offset:"). For symbolising a capture offline.
    #[arg(long)]
    print_slide: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the fast, hardware-independent unit-test suite on the host.
    ///
    /// This intentionally names an allowlist: crates that require the
    /// kernel linker script, privileged instructions, or QEMU belong in
    /// `cargo narf test test`, not in this gate.
    HostTest(HostTestArgs),
    /// Collect diagnostics and file a bug report on GitHub
    /// (host-side Linux path only; see `crate::report`).
    Report(crate::report::ReportArgs),
    /// Compute which CI jobs and kernel-test subsystems a change can
    /// affect, from the git diff against a base ref + the workspace
    /// reverse-dependency closure. Emits JSON (default) or GitHub Actions
    /// outputs (`--github`). Hub-crate / build-infra / unknown-path
    /// changes and nightly / manual events force a full run.
    Affected(affected::AffectedArgs),

    /// Lint changed packages, without linting their dependencies.
    ClippyChanged(ci_clippy::Args),
    /// Enforce the embedded footprint budgets (issue #1062).
    EmbeddedBudget(embedded_budget::Args),
    /// Enumerate kernel-test fan-out groups for CI as JSON.
    KernelTestGroups(KernelTestGroupsArgs),
    /// Host-side btrfs write-interop postflight on one image.
    BtrfsPostflight(BtrfsPostflightArgs),
    BuildTestFixtures(BuildTestFixturesArgs),
    /// Plan, validate, or prepare independently versioned crates for release.
    /// This never uploads a crate or creates a git commit.
    CrateRelease(crate_release::Args),
    /// Check the host is set up to pass a PCIe device through to QEMU, and
    /// print the launch recipe.
    ///
    /// Four things have to be true and three of them fail silently: KVM
    /// available, the host IOMMU on, every device in the card's IOMMU group
    /// bound to vfio-pci, and the card's BARs inside the physical ranges
    /// NARF's page tables actually map. The last is specific to this kernel
    /// — a BAR parked outside those ranges faults on first register access
    /// and looks exactly like a driver bug.
    ///
    /// Checks only; it launches nothing.
    Passthrough(PassthroughArgs),
    /// Extract the kernel's relocation table for KASLR and report what a
    /// boot-time slide would have to patch. Requires a kernel linked with
    /// `--emit-relocs`.
    Relocs(RelocsArgs),
    /// Generate the kernel symbol table (`/proc/kallsyms`) from a linked
    /// image, optionally patching it into the `.kallsyms` reservation or
    /// printing it. Every `cargo narf build build` already patches; this is for
    /// inspecting an image or symbolising a capture.
    Kallsyms(KallsymsArgs),
    /// Cross-compile the kernel.
    Build(BuildArgs),
    /// Build a self-contained x86_64 EFI image; optionally run it through OVMF.
    EfiImage(efi_image::Args),
    /// Emit a kexec-loadable bzImage (x86_64) from the kernel ELF.
    BzImage(bzimage_image::Args),
    /// Pack the Pixel 7 (`panther`) Android boot image.
    AndroidBootImage(android_boot::Args),
    /// Cross-compile and boot under QEMU.
    Run(BuildArgs),
    /// Cross-compile and run kernel tests under QEMU.
    Test(TestArgs),
    /// Cross-compile a kernel-module crate into a single relocatable
    /// object — the NARF equivalent of a `.ko`.
    BuildModule(BuildModuleArgs),
    /// Verify and append an Ed25519 trailer to an already-built raw or
    /// compressed module image.
    AttachModuleSignature(AttachModuleSignatureArgs),
    /// Cross-compile and boot under QEMU as a real init pass (no
    /// kernel-test feature), parsing serial output for panic markers
    /// and known success markers. Catches regressions that smoke
    /// tests miss because smokes exercise modules in isolation
    /// rather than the full boot flow.
    BootSmoke(BootSmokeArgs),
    /// Cross-compile and boot the mounted /mnt rootfs's
    /// `/lib/systemd/systemd` as REAL PID 1 (sets
    /// `init=/usr/lib/systemd/systemd` on the kernel cmdline, which makes
    /// boot-init spawn the chroot launcher as the first user task instead of
    /// NARF init/getty). The NICs
    /// come up down and unconfigured, as on Linux, for the distro's network
    /// manager to bring up and DHCP from QEMU's user-mode network.
    /// XTASK_SYSTEMD_PID1_NET_CHECK=1 instead builds with the static
    /// `qemu-net` configuration (eth0 = 10.0.2.15/24, gateway 10.0.2.2) and
    /// asserts the network WORKS: a host-side listener answers the rootfs's
    /// narf-net-check gate through SLIRP and the gate's verdict line is the run's
    /// success/failure marker.
    /// Streams + captures serial for a timeout, then kills QEMU and
    /// prints a digest of systemd's output. Requires a systemd rootfs
    /// disk at `target/narf-vblk.img`. Timeout via
    /// `XTASK_SYSTEMD_PID1_TIMEOUT_SECS` (default 120). Optional
    /// `XTASK_SYSTEMD_PID1_SUCCESS_MARKER` and
    /// `XTASK_SYSTEMD_PID1_FAILURE_MARKER` turn the capture into a
    /// fail-fast integration assertion.
    SystemdPid1(BuildArgs),
    /// Boot a CachyOS-layout btrfs root (GPT ESP + `@` subvolumes, the
    /// host's fstab shape, real CachyOS systemd userspace) as an NVMe disk
    /// with the bare-metal cmdline (`root=UUID=… rootflags=subvol=/@
    /// init=/usr/lib/systemd/systemd narf.disks=root-ro`) and wait for agetty's login prompt.
    /// Builds `target/narf-cachyos-root.img` unprivileged on first use (see
    /// `verification/data/cachyos-root/REGEN_cachyos_root_image.sh`).
    CachyosRootSmoke(cachyos_root::Args),
    /// Build a CachyOS-shaped btrfs disk image (host mkfs features, `@`
    /// subvolumes, zstd, `chattr +C` journals) unprivileged, boot it under
    /// `narf.disks=root-rw` running systemd-/pacman-shaped writes in `@`,
    /// `@home` and `@log`, then require host `btrfs check` clean, `btrfs
    /// restore` content matches and the GPT/ESP untouched. The host-exact
    /// BLOCK_GROUP_TREE variant is written the same way (`--bgt=writable`,
    /// the default) or must be refused by name and stay bit-identical
    /// (`--bgt=refused`).
    BtrfsRootrwInterop(btrfs_interop::Args),
    /// Kill QEMU right after a btrfs `fsync` returns, reboot, and require the
    /// data back plus a clean host `btrfs check` (commit durability).
    BtrfsCrashSmoke(btrfs_crash::Args),
    /// Many btrfs mount -> write -> sync -> unmount -> remount -> verify
    /// cycles in one boot per guest, on a CachyOS-shaped root booted under
    /// `narf.disks=root-rw` (NVMe, 512-byte LBAs); `--jobs` guests run in
    /// parallel, each with its own image and seed. Host `btrfs check
    /// --check-data-csum` and `btrfs restore` against the guest's final
    /// manifest afterwards.
    BtrfsCycles(btrfs_cycles::Args),
    /// Hibernate on one boot and resume on the next (S4): boot 1 fills
    /// 16 MiB with a token-seeded pattern and hibernates to an image file
    /// on an ext4 root; boot 2 resumes it through `narf.resume=` and must
    /// report the same token and digest. x86_64, one CPU; OFF policy
    /// unless `--tpm-socket` names a swtpm.
    HibernateE2e(hibernate_e2e::Args),
    CtapE2e(ctap_e2e::Args),
    /// Host-side (no QEMU) root-rw btrfs harness: CachyOS-shaped fixtures
    /// and the Linux snapshot fixture mounted through NARF's btrfs driver in
    /// a host process, a seeded random workload checked against a model,
    /// `btrfs check`/`restore`, NARF remount, and crash-consistency replay of
    /// the recorded write/flush stream (`verification/btrfs-host`).
    BtrfsHostRw(btrfs_host::Args),
    /// Host-side (no QEMU) ext4 write harness: CachyOS-shaped fixtures made
    /// by `mkfs.ext4 -d`, mounted through NARF's ext4 driver in a host
    /// process, a seeded random workload checked against a model, then
    /// `e2fsck -fn`, `debugfs rdump` and a NARF remount
    /// (`verification/ext4-host`).
    Ext4HostRw(ext4_host::Args),
    /// Build a GPT disk whose root is LUKS1 around a `mkfs.ext4 -d`
    /// filesystem (host defaults, indexed directories) unprivileged, boot it
    /// under `narf.disks=root-rw rd.luks.prompt=console`, type the
    /// passphrase on the emulated PS/2 keyboard, run pacman-/systemd-shaped
    /// writes, remount read-only; then decrypt on the host and require
    /// `e2fsck -fn` clean, the filesystem clean with the mount counted, the
    /// content exact and every byte outside the payload unchanged.
    Ext4RootrwInterop(ext4_interop::Args),
    /// Pre-hardware validation gate for booting the installed CachyOS root:
    /// boots the real `grub-image` bundle (OVMF -> GRUB -> Limine -> NARF) on
    /// a q35 machine with a decoy NVMe and a CachyOS-layout btrfs root NVMe,
    /// and runs root-ro, root-rw, crash-consistency, repeated-cycle and Linux
    /// interop rows with host-side `btrfs check`/`restore`. Prints a PASS/FAIL
    /// table; exits nonzero on any failure. `--real-root <image>` runs the
    /// same matrix on a copy of a real host-root image (Gate C).
    CachyosGate(cachyos_gate::Args),
    /// Exercise real HTTP/3 from a running CachyOS guest through SLIRP.
    ///
    /// The host runs an in-process QUIC/HTTP/3 fixture. The guest's curl must
    /// complete 16 parallel HTTP/3 requests on exactly one QUIC connection,
    /// then eight independent concurrent connections. This requires an SSH
    /// forward to the already-running guest and an explicit scoped password.
    Http3Smoke(http3_smoke::Args),
    /// Cross-compile and boot under QEMU with `boot-init` on, drive
    /// the serial port programmatically by typing `echo hello world`
    /// into QEMU's stdin, and assert that `hello world\n` appears on
    /// QEMU's serial stdout. Closes the Wave-37+ interactive loop:
    /// keystrokes → narf_input ring → /dev/console → sys_read fd 0 →
    /// shell parser → echo built-in → sys_write fd 1 → UART.
    RunInteractive(RunInteractiveArgs),
    /// NVMe flush + clean-shutdown check: boot with an extra scratch NVMe
    /// disk (`nvme0`), write a token to it from the shell, `poweroff`, and
    /// require every controller's `CC.SHN normal shutdown: Complete`; then
    /// boot again on the same image (QEMU `cache=writeback`, so only a real
    /// Flush makes the write durable on the host) and read the token back.
    /// `--cmd` / `--expect` are ignored.
    NvmePoweroffCheck(RunInteractiveArgs),
    /// Live TCP/UDP/DNS network-stack smoke. Boot with `qemu-net` (statically
    /// configures the virtio NIC with the SLIRP lease) + TCP and UDP QEMU
    /// `hostfwd` rules, round-trip payloads from the host through the guest
    /// server, and require the guest to resolve `example.com` through SLIRP's
    /// DNS proxy. Proves bidirectional TCP/UDP and DNS over virtio-net.
    NetSmoke(NetSmokeArgs),
    /// The same live TCP/UDP/DNS smoke over an exclusively module-driven
    /// QEMU e1000. Builds and ABI-stamps e1000.ko, stages it in an initramfs,
    /// loads it into an operator-selected driver frame before PCI probing,
    /// and leaves the built-in e1000 registration disabled for this boot.
    E1000ModuleNetSmoke(BuildArgs),
    /// USB datapath C-ABI proof over QEMU's `usb-serial` (an FTDI FT232BM).
    /// Builds and ABI-stamps ftdi.ko (`narf-drivers-usb-ftdi`), autoloads it
    /// from the initramfs with the built-in FTDI binder stepped aside
    /// (`narf-drivers-usb/ftdi-module-only`), then has the guest shell write
    /// to and read from the module's `/dev/ttyUSB0` while a host socket plays
    /// the far end of the serial line. Proves control, bulk-IN and bulk-OUT
    /// transfers driven entirely by module text.
    FtdiModuleSerialSmoke(BuildArgs),
    /// Block datapath C-ABI proof over QEMU's NVMe controller. Builds and
    /// ABI-stamps nvme.ko, autoloads it before PCI probing with the built-in
    /// NVMe matches withdrawn (`narf-drivers-nvme/nvme-module-only`), and
    /// serves a purpose-built 32 KiB image. The guest shell reads the
    /// module's `/dev/nvme0n1` (a host-only marker must come back) and writes
    /// a token into sector 0; after QEMU exits the image file must hold the
    /// token with the rest of the sector and the marker intact. Proves
    /// multi-page reads, a read-modify-write and a write driven entirely by
    /// module text.
    NvmeModuleBlockSmoke(BuildArgs),
    /// USB + block datapath C-ABI proof over QEMU's `usb-storage` (a
    /// Bulk-Only Transport stick). Builds and ABI-stamps usb-storage.ko,
    /// autoloads it with the built-in MSC binder stepped aside
    /// (`narf-drivers-usb/msc-module-only`), and serves a purpose-built
    /// 32 KiB image. The guest shell writes a token into sector 0 of the
    /// module's `/dev/usb-msc0` and reads the stick back (a host-only marker
    /// must come back); after QEMU exits the image file must hold the token
    /// with every other byte unchanged. Proves SCSI over module-submitted
    /// bulk transfers feeding a module-backed disk.
    UsbStorageModuleBlockSmoke(BuildArgs),
    /// The same live TCP/UDP/DNS smoke over the built-in igb driver bound to
    /// QEMU's `-device igb` (82576, 0x10C9). Boots LegacyOnly with the static
    /// IPv4 late initcall so igb is the sole NIC and owns the SLIRP lease,
    /// exercising the advanced one-buffer-descriptor datapath end to end.
    IgbNetSmoke(BuildArgs),
    /// Internal: net-smoke's namespace TCP peer. Runs inside `unshare -rn`
    /// (spawned by net-smoke), owns tap0 and serves the Linux-peer phases.
    #[command(hide = true)]
    NetPeer(NetPeerArgs),
    /// Off-box redis smoke. Boot with `qemu-net` + a QEMU `hostfwd`,
    /// wait for the auto-spawned unmodified `redis-server` to print
    /// `Ready to accept connections`, then open a real host TCP socket to
    /// the forwarded port and round-trip RESP `SET`/`GET`. Proves a real
    /// third-party server daemon serves off-box over virtio-net.
    RedisSmoke(BuildArgs),
    /// Off-box redis PERFORMANCE benchmark with a Linux baseline.
    /// Boots `qemu-net` + `hostfwd`, waits for the unmodified
    /// `redis-server` to come up, then drives a pipelined SET/GET
    /// throughput workload + a sequential-PING latency workload from a
    /// real host TCP socket. Re-runs the IDENTICAL workload against the
    /// SAME redis binary spawned natively on the Linux host and prints
    /// a side-by-side NARF-guest-vs-Linux-host comparison.
    RedisBench(BuildArgs),
    /// stress-ng PERFORMANCE sweep with a Linux baseline. Boots NARF
    /// with the Alpine stress rootfs (`REGEN_stress_rootfs.sh`, which
    /// bakes `/sweep.sh`) and runs a sequential per-stressor bogo-ops
    /// pass via `chroot_run`; then boots a stock Linux kernel
    /// (`XTASK_LINUX_KERNEL`, else newest `/boot/vmlinuz-*`) under the
    /// SAME QEMU config (machine, -cpu, -smp + NUMA topology, RAM,
    /// accelerator, virtio-blk snapshot of the SAME rootfs image) and
    /// runs the IDENTICAL `/sweep.sh`, then prints a per-stressor
    /// bogo-ops/s table with NARF/Linux ratios and the geometric mean.
    /// Knobs: `XTASK_STRESS_DUR` (per-stressor duration, default 10s),
    /// `XTASK_STRESS_WORKERS` (workers per stressor, default 2),
    /// `XTASK_STRESS_LIST` (comma list overriding /sweep.sh's default
    /// stressor set). Not a test: it gates nothing and asserts
    /// nothing. It answers "where does NARF stand".
    StressBench(BuildArgs),
    /// `perf bench` PERFORMANCE sweep with a Linux baseline. Same shape
    /// as [`Cmd::StressBench`] but drives the upstream `perf bench`
    /// micro-benchmarks (`/perfbench.sh`, baked by
    /// `REGEN_stress_rootfs.sh`): sched-pipe (ping-pong wakeup+switch),
    /// syscall-basic, the futex family (hash/wake/requeue/lock-pi),
    /// epoll-wait, and a memcpy-bandwidth sanity. Boots NARF and a stock
    /// Linux kernel under the SAME QEMU config against a `-snapshot` of
    /// the SAME rootfs image, then prints a per-benchmark table with
    /// direction-aware NARF/Linux ratios (>1x always = NARF faster) and
    /// the geometric mean. Knobs: `XTASK_PERF_THREADS` (thread/parallel
    /// scale, default = guest vCPUs), `XTASK_STRESS_TIMEOUT_SECS`.
    PerfBench(BuildArgs),
    /// Multi-queue / RSS throughput+latency benchmark. Boots NARF with
    /// the `mt-echo` feature (a multithreaded SO_REUSEPORT echo server:
    /// one Listen TCB per worker thread, distinct flows steered to
    /// distinct workers/cores), then drives a host-side load generator
    /// (N persistent connections, request→response) and reports
    /// req/s + p50/p99/p99.9 latency. Sweeps the kernel cmdline
    /// `mt_echo_threads=N` and the virtio-net queue count
    /// (`XTASK_QEMU_QUEUES`, tap only) so the MQ scaling curve is
    /// visible. The workload redis (single-threaded) cannot exercise.
    MtEchoBench(BuildArgs),
    /// Wave-78 — boot under QEMU and verify both linux-compat demo
    /// binaries (`/bin/hello` and `/bin/hello_musl`) print their
    /// expected output through the real shell + execve + ELF
    /// loader + syscall-instruction dispatch + SSE init path. Two
    /// `run-interactive` invocations under the hood; fails CI if
    /// either binary regresses. x86_64 only — `hello_musl` is a
    /// stock-musl-built ELF that requires `int 0x80` / `syscall`
    /// dual dispatch + CR4.OSFXSR.
    MuslDemo(MuslDemoArgs),
    /// BPF microbenchmark suite under the `verification/` §8 statistical
    /// protocol. Boots the kernel with `narf-bpf/bench` + the `bpf_bench`
    /// cmdline flag, harvests the raw samples the in-kernel harness emits,
    /// and computes median + 95% bootstrap CI, Welch's t AND Mann-Whitney U
    /// (both must agree), and a Benjamini-Hochberg correction across the
    /// suite. Verifies §8.2's noise-control preconditions first and refuses
    /// to run without `--allow-unverified-runner` when they fail.
    ///
    /// Not a test: it gates nothing and asserts nothing. It answers "what
    /// does this cost".
    BpfBench(bpf_bench::BpfBenchArgs),
    /// Produce a bootable image.
    Image(BuildArgs),
    /// Produce a GRUB bundle. BIOS boots the generated Multiboot2 ELF
    /// directly; x86_64 UEFI chainloads the bundled Limine EFI app. The BIOS
    /// ELF retains NARF's compact KASLR table but has no ordinary linker
    /// relocation sections, which GRUB refuses even when they are non-loadable.
    GrubImage(GrubImageArgs),
    /// Build removable media and boot it under OVMF/AAVMF UEFI.
    IsoBoot(BuildArgs),
    /// Boot under QEMU with a graphical display + the user-mode
    /// testbin running.
    Demo(BuildArgs),
    /// Wipe and burn the NARF ISO to a USB stick, with verification
    /// after a logical detach so the burn is guaranteed to land on
    /// real flash NAND (not USB-controller cache).
    DiskWrite(DiskWriteArgs),
    /// Wipe a USB stick and lay out a partitioned NARF disk:
    /// GPT with an ESP (FAT32) holding the kernel + Limine, and a
    /// labelled ext4 root partition (NARF_ROOT) holding /sbin/init
    /// + /bin/sh. Boot picks the root via `root=PARTLABEL=NARF_ROOT`
    /// on the kernel cmdline.
    DiskWritePartitioned(DiskWritePartitionedArgs),
    /// Build a UEFI USB-stick image file (MBR + FAT32 ESP) with the
    /// persistent boot log enabled (`narf.bootlog=<token>` + marker file).
    /// Write it with `disk-write --iso <image>`; `--qemu` boots a copy as
    /// QEMU USB storage and prints the logs it wrote.
    UsbImage(usb_image::UsbImageArgs),
    /// Wrap a raw firmware payload with the NARF trailer
    /// (`firmware/specification/spec.md` §6). Accepts a detached signature
    /// and public key; omitting both produces a developer-only unsigned
    /// blob. The wrapped output goes into
    /// `target/firmware/<name>` (so `cargo narf build image` stages it either
    /// into the initramfs CPIO if matched by `--initramfs-firmware`,
    /// or onto the root partition's /lib/firmware/ otherwise).
    PackFirmware(PackFirmwareArgs),
    /// Bulk-import firmware blobs from a source directory tree
    /// (default `/lib/firmware/`) into `target/firmware/`.
    /// Recursively walks, decompresses `.zst` entries on the fly
    /// (Arch's linux-firmware ships everything zstd-compressed), and
    /// wraps each with an unsigned developer NARF trailer. `cargo narf build image` then splits
    /// the result: blobs matched by `--initramfs-firmware` go into
    /// the initramfs CPIO; everything else stages onto the root
    /// partition's /lib/firmware/ (Linux hybrid model).
    ImportFirmware(ImportFirmwareArgs),
    /// Inventory Wi-Fi firmware payloads and unresolved deployment prerequisites.
    WifiFirmware(wifi_firmware::Args),
    /// Encode explicit Wi-Fi deployment board facts in Rust.
    WifiFixtures(wifi_fixture_tools::Args),
}

#[derive(Parser, Clone)]
pub(crate) struct ImportFirmwareArgs {
    /// Source firmware directory to walk. Defaults to the system's
    /// `/lib/firmware/` (matches Arch + Debian conventions).
    #[arg(long, default_value = "/lib/firmware")]
    source: String,

    /// Output dir under the workspace. Each blob lands at
    /// `<out>/<rel>` where `<rel>` is the path relative to `--source`
    /// with any `.zst` suffix stripped and flat Intel ucode/PNVM
    /// aliases placed under `iwlwifi/`. Default `target/firmware`
    /// keeps imported blobs out of the source tree (workspace's
    /// `firmware/` crate dir would collide) and inside `target/`
    /// which is already gitignored.
    #[arg(long, default_value = "target/firmware")]
    out: String,

    /// Optional vendor / subdirectory filter (e.g. `amdgpu`,
    /// `iwlwifi`, `mt76`). Only files whose path under `--source`
    /// or canonical registry key starts with this component prefix
    /// are imported. Use to build smaller
    /// targeted ISOs (e.g. AMD-laptop-only).
    #[arg(long)]
    vendor: Option<String>,

    /// Skip every file already present at the output path. Lets
    /// you re-run import after kernel upgrades to pick up only the
    /// newly-added blobs.
    #[arg(long)]
    skip_existing: bool,

    /// Clear the output dir before importing. Avoids stale blobs
    /// lingering when /lib/firmware/ drops a file across upstream
    /// releases.
    #[arg(long)]
    clean: bool,

    /// Limit each blob's payload to this many bytes. Defaults to
    /// 16 MiB (PSP `LOAD_IP_FW` packs size into bits[31:8], so
    /// anything larger is unloadable anyway). Bigger files are
    /// skipped with a warning, not truncated.
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    max_payload_bytes: u64,
}

#[derive(Parser, Clone)]
pub(crate) struct PackFirmwareArgs {
    /// Canonical blob name as the kernel sees it, e.g.
    /// `amdgpu/phoenix.bin`. This drives the on-disk path under
    /// `firmware/` AND the registry key the driver opens with
    /// `narf_firmware::open(name, auth)`.
    #[arg(long)]
    name: String,

    /// Path to the raw firmware payload (what the device's
    /// firmware loader actually consumes; e.g. an
    /// /lib/firmware/amdgpu/*.bin file).
    #[arg(long)]
    payload: String,

    /// Optional version string baked into the trailer metadata
    /// (TLV tag 0x01). Surfaced in `BoundFirmware.version` so the
    /// kernel can log "loaded vN.N" alongside the bound driver.
    #[arg(long)]
    version: Option<String>,

    /// Detached Ed25519 signature (64 raw bytes) over BLAKE3(payload).
    /// Signing happens externally; this command never loads private keys.
    #[arg(long, requires = "public_key")]
    signature: Option<PathBuf>,

    /// Ed25519 public key (32 raw bytes). Its SHA-256 fingerprint is
    /// stored in the trailer. The signature is checked before writing.
    #[arg(long, requires = "signature")]
    public_key: Option<PathBuf>,

    /// Output path. Defaults to `target/firmware/<name>` under the
    /// workspace root so subsequent `cargo narf build image` runs pick it up.
    #[arg(long)]
    out: Option<String>,
}

/// `cargo narf build grub-image`: the image build plus the host-install disk policy.
#[derive(Parser, Clone)]
pub(crate) struct GrubImageArgs {
    #[command(flatten)]
    build: BuildArgs,

    /// Legacy option: omit the explicit default `narf.disks=all` token.
    /// Disks are writable by default with or without this option.
    #[arg(long)]
    allow_all_disks: bool,

    /// Boot the host's installed distro root (systemd PID 1) instead of
    /// NARF's own userspace, under a root disk policy: `root-ro` (nothing is
    /// writable; a tmpfs overlay gives a writable view) or `root-rw` (ONLY
    /// the partition whose filesystem UUID is `--root-uuid` is written;
    /// its verified ESP is also writable; other devices stay read-only).
    /// Emits `narf.disks=<mode> root=UUID=<uuid> rootflags=<flags>
    /// init=/usr/lib/systemd/systemd`. With --root-uuid, defaults to root-rw.
    #[arg(
        long,
        value_enum,
        requires = "root_uuid",
        conflicts_with = "allow_all_disks"
    )]
    root_policy: Option<RootPolicy>,

    /// Filesystem UUID of the installed root (`blkid -s UUID -o value
    /// /dev/<root partition>`, or the `UUID=` of `/` in its fstab).
    #[arg(long, conflicts_with = "allow_all_disks")]
    root_uuid: Option<String>,

    /// `rootflags=` for the installed root (the btrfs subvolume of `/`).
    #[arg(long, default_value = "subvol=/@", requires = "root_uuid")]
    rootflags: String,

    /// Persistent boot log: add `narf.bootlog=<token>`, so NARF writes its
    /// kernel log to the USB FAT stick whose `/NARFLOG.ID` first line is the
    /// token (8-64 characters of `[A-Za-z0-9_-]`, e.g. 32 hex digits). Under
    /// the root policies that stick is the only writable device besides the
    /// root.
    #[arg(long, value_name = "TOKEN")]
    bootlog_token: Option<String>,

    /// Extra kernel command-line arguments appended after the disk policy
    /// (repeatable; each value may hold several whitespace-separated
    /// arguments), e.g. `--cmdline-extra "systemd.unit=multi-user.target
    /// fsck.mode=skip"` for a first trial of the installed root.
    #[arg(long, value_name = "ARGS")]
    cmdline_extra: Vec<String>,
}

impl GrubImageArgs {
    fn installed_root_policy(&self) -> Option<RootPolicy> {
        self.root_policy
            .or_else(|| self.root_uuid.as_ref().map(|_| RootPolicy::RootRw))
    }
}

/// Installed-root bundles include boot-init for direct PID 1 launch and the
/// cgroup support required by the default systemd selection.
fn grub_image_build_args(grub: &GrubImageArgs) -> BuildArgs {
    let mut build = grub.build.clone();
    if grub.installed_root_policy().is_some() {
        configure_distro_pid1_build(&mut build, false);
    }
    build
}

/// `narf.bootlog=` token rules (`drivers/fs/fat/src/bootlog.rs::parse_config`).
fn check_bootlog_token(token: &str) -> Result<()> {
    if !(8..=64).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("--bootlog-token must be 8..=64 characters of [A-Za-z0-9_-]");
    }
    Ok(())
}

/// `cmdline` with `narf.bootlog=<token>` appended when `--bootlog-token` is
/// given (refused when the line already names one).
fn with_bootlog_token(cmdline: String, grub: &GrubImageArgs) -> Result<String> {
    let Some(token) = &grub.bootlog_token else {
        return Ok(cmdline);
    };
    check_bootlog_token(token)?;
    if cmdline
        .split_whitespace()
        .any(|a| a.starts_with("narf.bootlog="))
    {
        bail!("--bootlog-token: the command line already carries narf.bootlog=");
    }
    Ok(if cmdline.is_empty() {
        format!("narf.bootlog={token}")
    } else {
        format!("{cmdline} narf.bootlog={token}")
    })
}

/// `narf.disks=` root policies `cargo narf build grub-image --root-policy` emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum RootPolicy {
    /// `narf.disks=root-ro`.
    #[value(name = "root-ro")]
    RootRo,
    /// `narf.disks=root-rw`.
    #[value(name = "root-rw")]
    RootRw,
}

impl RootPolicy {
    fn arg(self) -> &'static str {
        match self {
            RootPolicy::RootRo => "narf.disks=root-ro",
            RootPolicy::RootRw => "narf.disks=root-rw",
        }
    }
}

/// Canonical lowercase 8-4-4-4-12 form of `uuid`, or an error.
fn canonical_fs_uuid(uuid: &str) -> Result<String> {
    let lower = uuid.trim().to_ascii_lowercase();
    let groups: Vec<&str> = lower.split('-').collect();
    let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    if lens != [8, 4, 4, 4, 12]
        || !groups
            .iter()
            .all(|g| g.chars().all(|c| c.is_ascii_hexdigit()))
    {
        bail!("--root-uuid {uuid:?} is not a filesystem UUID (expected 8-4-4-4-12 hex)");
    }
    Ok(lower)
}

/// The kernel command line `grub-image` installs: the root policy's
/// arguments when `--root-policy` is given, otherwise
/// [`cmdline_with_disk_policy`]. A root policy refuses a base line that
/// already names a disk policy or a root, rather than emitting two.
fn grub_image_cmdline(cmdline: &str, grub: &GrubImageArgs) -> Result<String> {
    let mut line = with_bootlog_token(grub_image_policy_cmdline(cmdline, grub)?, grub)?;
    for extra in grub.cmdline_extra.iter().flat_map(|e| e.split_whitespace()) {
        if extra.starts_with("narf.disks=")
            || extra.starts_with("root=")
            || extra.starts_with("rootflags=")
            || extra.starts_with("narf.bootlog=")
        {
            bail!("--cmdline-extra: `{extra}` has its own grub-image option");
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(extra);
    }
    Ok(usb_image::with_display_console(line))
}

/// zram-generator's documented opt-out. NARF has a zram disk and swapon(2),
/// but no installed distro has been booted with the generator's swap units on
/// them yet, and a unit that waits for its device in vain costs 90 s of every
/// boot. Until that has been tried, an installed-root boot tells the generator
/// to stay out; `--cmdline-extra systemd.zram=1` lets it in.
pub(crate) const NO_ZRAM_ARG: &str = "systemd.zram=0";

fn grub_image_policy_cmdline(cmdline: &str, grub: &GrubImageArgs) -> Result<String> {
    let Some(policy) = grub.installed_root_policy() else {
        return Ok(cmdline_with_disk_policy(cmdline, grub.allow_all_disks));
    };
    let uuid = canonical_fs_uuid(grub.root_uuid.as_deref().unwrap_or_default())?;
    let cmdline = cmdline.trim();
    if let Some(clash) = cmdline.split_whitespace().find(|a| {
        a.starts_with("narf.disks=") || a.starts_with("root=") || a.starts_with("rootflags=")
    }) {
        bail!("--root-policy: the base command line already carries `{clash}`");
    }
    if grub.rootflags.split_whitespace().count() != 1 {
        bail!("--rootflags must be a single token, e.g. subvol=/@");
    }
    let mut tail = format!(
        "{} root=UUID={uuid} rootflags={}",
        policy.arg(),
        grub.rootflags
    );
    let tokens = cmdline
        .split_whitespace()
        .chain(grub.cmdline_extra.iter().flat_map(|e| e.split_whitespace()));
    // Only add systemd options when selecting systemd, the installed-root default.
    let init = tokens.clone().find(|arg| arg.starts_with("init="));
    if matches!(init, None | Some("init=/usr/lib/systemd/systemd")) {
        if init.is_none() {
            tail.push_str(" init=/usr/lib/systemd/systemd");
        }
        if !tokens.clone().any(|arg| arg.starts_with("systemd.zram=")) {
            tail.push(' ');
            tail.push_str(NO_ZRAM_ARG);
        }
    }
    Ok(if cmdline.is_empty() {
        tail
    } else {
        format!("{cmdline} {tail}")
    })
}

/// Host-install images use the kernel's writable default. Explicit policies
/// are preserved; removable-media images select boot-only separately.
fn cmdline_with_disk_policy(cmdline: &str, allow_all_disks: bool) -> String {
    let cmdline = cmdline.trim();
    if allow_all_disks
        || cmdline
            .split_whitespace()
            .any(|a| a.starts_with("narf.disks="))
    {
        return cmdline.to_string();
    }
    if cmdline.is_empty() {
        "narf.disks=all".to_string()
    } else {
        format!("{cmdline} narf.disks=all")
    }
}

/// A staged `limine.conf` with [`cmdline_with_disk_policy`] applied to its
/// `kernel_cmdline:` lines; a config without one (the staged image has none
/// when the composition adds no boot arguments) gets one after each entry's
/// `path:`.
#[cfg(test)]
fn limine_conf_with_disk_policy(conf: &str, allow_all_disks: bool) -> String {
    limine_conf_with_cmdline(conf, |cl| Ok(cmdline_with_disk_policy(cl, allow_all_disks)))
        .expect("infallible")
}

/// A staged `limine.conf` whose `kernel_cmdline:` lines are rewritten by
/// `apply` (one is added after each entry's `path:` when there is none).
fn limine_conf_with_cmdline(conf: &str, apply: impl Fn(&str) -> Result<String>) -> Result<String> {
    let has_cmdline = conf
        .lines()
        .any(|l| l.trim_start().starts_with("kernel_cmdline:"));
    let mut out = String::with_capacity(conf.len() + 32);
    // Entry options (`path:`, `module_path:`, ...) belong indented under
    // their `/Entry` line; an unindented one (staged configs lost the
    // `module_path:` indent) is re-indented, or Limine reads it as a global
    // option and boots without the initramfs module.
    let mut in_entry = false;
    for line in conf.lines() {
        let fixed;
        let line = if line.starts_with('/') {
            in_entry = true;
            line
        } else if in_entry
            && !line.is_empty()
            && !line.starts_with(char::is_whitespace)
            && line.contains(':')
        {
            fixed = format!("    {line}");
            fixed.as_str()
        } else {
            line
        };
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        if let Some(rest) = trimmed.strip_prefix("kernel_cmdline:") {
            let cl = apply(rest)?;
            out.push_str(&format!("{indent}kernel_cmdline: {cl}\n"));
            continue;
        }
        out.push_str(line);
        out.push('\n');
        if !has_cmdline && (trimmed.starts_with("path:") || trimmed.starts_with("kernel_path:")) {
            let cl = apply("")?;
            if !cl.is_empty() {
                out.push_str(&format!("{indent}kernel_cmdline: {cl}\n"));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod qemu_append_tests {
    use super::*;

    #[test]
    fn joins_the_non_empty_parts() {
        let parts = ["a=1".to_string(), String::new(), "b".to_string()];
        assert_eq!(qemu_append(&parts).unwrap(), "a=1 b");
        assert_eq!(qemu_append(&[String::new()]).unwrap(), "");
    }

    #[test]
    fn no_iommu_guest_gets_the_named_passthrough_opt_in() {
        let none: Vec<String> = vec!["quiet".to_string()];
        assert_eq!(iommu_pt_bootarg(&none, false), "iommu=pt");
        // An emulated IOMMU means translated-by-default stands.
        assert_eq!(iommu_pt_bootarg(&none, true), "");
        // A caller-pinned policy is never overridden.
        for pinned in ["iommu.passthrough=0", "iommu=pt", "iommu=off"] {
            let parts = vec![format!("quiet {pinned}")];
            assert_eq!(iommu_pt_bootarg(&parts, false), "", "{pinned}");
        }
    }

    #[test]
    fn refuses_a_command_line_the_kernel_would_cut() {
        let cap = narf_boot_protocol::CMDLINE_CAP;
        // The kernel keeps CMDLINE_CAP - 1 bytes: that much is accepted.
        let fits = "x".repeat(cap - 1);
        assert_eq!(qemu_append(std::slice::from_ref(&fits)).unwrap(), fits);
        // One byte more would lose the tail, as a long `test_subsystem=`
        // list did: refused, naming the size.
        let filter = format!("test_subsystem={}", "a/b,".repeat(cap / 4));
        let err = qemu_append(&["console=ttyS0".to_string(), filter]).unwrap_err();
        assert!(err.to_string().contains("dropped silently"), "{err}");
    }
}

#[cfg(test)]
mod disk_policy_tests {
    use super::*;

    #[test]
    fn host_install_cmdline_defaults_to_writable_disks() {
        assert_eq!(cmdline_with_disk_policy("", false), "narf.disks=all");
        assert_eq!(
            cmdline_with_disk_policy(" quiet root=PARTLABEL=NARF_ROOT", false),
            "quiet root=PARTLABEL=NARF_ROOT narf.disks=all"
        );
        assert_eq!(cmdline_with_disk_policy("quiet", true), "quiet");
        assert_eq!(
            cmdline_with_disk_policy("narf.disks=all", false),
            "narf.disks=all"
        );
        for policy in ["boot-only", "root-ro", "root-rw"] {
            let line = format!("narf.disks={policy}");
            assert_eq!(cmdline_with_disk_policy(&line, false), line);
        }
    }

    #[test]
    fn grub_image_limine_conf_gets_writable_default() {
        let without = "/NARF\n    protocol: multiboot2\n    path: boot():/boot/narf-frame\n    module_path: boot():/boot/initramfs.cpio\n";
        let got = limine_conf_with_disk_policy(without, false);
        assert!(
            got.contains("    path: boot():/boot/narf-frame\n    kernel_cmdline: narf.disks=all\n")
        );
        let with = "/NARF\n    path: boot():/boot/narf-frame\n    kernel_cmdline: amdgpu.native_display=1\n";
        let got = limine_conf_with_disk_policy(with, false);
        assert!(got.contains("    kernel_cmdline: amdgpu.native_display=1 narf.disks=all\n"));
        assert_eq!(got.matches("kernel_cmdline").count(), 1);
        assert_eq!(limine_conf_with_disk_policy(without, true), without);
    }

    fn grub(args: &[&str]) -> GrubImageArgs {
        let mut argv = vec!["cargo-narf", "build", "grub-image"];
        argv.extend_from_slice(args);
        let TopCommand::Build(BuildCmd::GrubImage(args)) =
            Cli::try_parse_from(argv).expect("parse").command
        else {
            panic!("grub-image")
        };
        args
    }

    #[test]
    fn grub_image_bootlog_token_and_entry_indentation() {
        const UUID: &str = "653602c3-cd42-420e-95ef-4c4033d17b56";
        let tok = "0123456789abcdef0123456789abcdef";
        let rw = grub(&[
            "--root-policy",
            "root-rw",
            "--root-uuid",
            UUID,
            "--bootlog-token",
            tok,
        ]);
        assert_eq!(
            grub_image_cmdline("", &rw).unwrap(),
            format!(
                "narf.disks=root-rw root=UUID={UUID} rootflags=subvol=/@ init=/usr/lib/systemd/systemd systemd.zram=0 narf.bootlog={tok} console=ttyS0 console=tty0"
            )
        );
        let plain = grub(&["--bootlog-token", tok]);
        assert_eq!(
            grub_image_cmdline("", &plain).unwrap(),
            format!("narf.disks=all narf.bootlog={tok} console=ttyS0 console=tty0")
        );
        assert!(grub_image_cmdline(&format!("narf.bootlog={tok}"), &plain).is_err());
        assert!(grub_image_cmdline("", &grub(&["--bootlog-token", "short"])).is_err());
        assert!(grub_image_cmdline("", &grub(&["--bootlog-token", "bad token!"])).is_err());
        // The staged config's unindented module_path is put back under its entry.
        let staged = "timeout: 5\n\n/NARF\n    protocol: multiboot2\n    path: boot():/boot/narf-frame\nmodule_path: boot():/boot/initramfs.cpio\n    module_string: initramfs\n";
        let got = limine_conf_with_cmdline(staged, |cl| grub_image_cmdline(cl, &rw)).unwrap();
        assert!(got.starts_with("timeout: 5\n"));
        assert!(got.contains("\n    module_path: boot():/boot/initramfs.cpio\n"));
        assert!(got.contains(&format!(
            "\n    kernel_cmdline: narf.disks=root-rw root=UUID={UUID}"
        )));
        assert!(!got.lines().any(|l| l.starts_with("module_path")));
    }

    #[test]
    fn grub_image_root_policy_emits_the_installed_root_cmdline() {
        const UUID: &str = "653602c3-cd42-420e-95ef-4c4033d17b56";
        let rw = grub(&["--root-policy", "root-rw", "--root-uuid", UUID]);
        let default = grub(&["--root-uuid", UUID]);
        assert_eq!(
            grub_image_cmdline("", &default).unwrap(),
            grub_image_cmdline("", &rw).unwrap()
        );
        let features = grub_image_build_args(&default).features;
        assert!(features.split(',').any(|f| f == "boot-init"));
        assert!(features.split(',').any(|f| f == "cgroup-all"));
        assert_eq!(
            grub_image_cmdline("", &rw).unwrap(),
            format!(
                "narf.disks=root-rw root=UUID={UUID} rootflags=subvol=/@ init=/usr/lib/systemd/systemd systemd.zram=0 \
                 console=ttyS0 console=tty0"
            )
        );
        let ro = grub(&[
            "--root-policy",
            "root-ro",
            "--root-uuid",
            &UUID.to_ascii_uppercase(),
            "--rootflags",
            "subvol=/@,noatime",
        ]);
        assert_eq!(
            grub_image_cmdline("amdgpu.native_display=1", &ro).unwrap(),
            format!(
                "amdgpu.native_display=1 narf.disks=root-ro root=UUID={UUID} \
                 rootflags=subvol=/@,noatime init=/usr/lib/systemd/systemd systemd.zram=0 console=ttyS0 console=tty0"
            )
        );
        // The normal image uses the writable kernel default.
        assert_eq!(
            grub_image_cmdline("", &grub(&[])).unwrap(),
            "narf.disks=all console=ttyS0 console=tty0"
        );
        // A console= the caller chose replaces the display-first pair.
        assert_eq!(
            grub_image_cmdline("console=ttyS0", &grub(&[])).unwrap(),
            "console=ttyS0 narf.disks=all"
        );
        // A clash or a malformed UUID is an error, not a second policy.
        assert!(grub_image_cmdline("narf.disks=all", &rw).is_err());
        assert!(grub_image_cmdline("root=PARTLABEL=X", &rw).is_err());
        let bad = grub(&["--root-policy", "root-rw", "--root-uuid", "6D89-28C5"]);
        assert!(grub_image_cmdline("", &bad).is_err());
        // The Limine config gets the same line.
        let conf = "/NARF\n    path: boot():/boot/narf-frame\n";
        let got = limine_conf_with_cmdline(conf, |cl| grub_image_cmdline(cl, &rw)).unwrap();
        assert!(got.contains(&format!(
            "kernel_cmdline: narf.disks=root-rw root=UUID={UUID}"
        )));
        // Root policies need a UUID and exclude --allow-all-disks.
        assert!(Cli::try_parse_from([
            "cargo-narf",
            "build",
            "grub-image",
            "--root-policy",
            "root-rw"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "cargo-narf",
            "build",
            "grub-image",
            "--allow-all-disks",
            "--root-policy",
            "root-ro",
            "--root-uuid",
            UUID
        ])
        .is_err());
    }

    #[test]
    fn grub_image_root_policy_builds_the_systemd_pid1_kernel() {
        const UUID: &str = "653602c3-cd42-420e-95ef-4c4033d17b56";
        let ro = grub(&[
            "--features",
            "user-requested",
            "--root-policy",
            "root-ro",
            "--root-uuid",
            UUID,
        ]);
        let features = grub_image_build_args(&ro).features;
        let features: Vec<&str> = features.split(',').collect();
        for expected in [
            "user-requested",
            "boot-init",
            "cgroup-all",
            "firmware-allow-unsigned",
            "container",
        ] {
            assert!(features.contains(&expected), "missing feature {expected}");
        }
        // The distro brings its own network up; the static QEMU autoconfig
        // stays off.
        assert!(!features.contains(&"qemu-net"));
        // Without a root policy the build is exactly what was asked for.
        assert_eq!(
            grub_image_build_args(&grub(&["--features", "user-requested"])).features,
            "user-requested"
        );
    }

    #[test]
    fn grub_image_cmdline_extra_follows_the_policy() {
        const UUID: &str = "653602c3-cd42-420e-95ef-4c4033d17b56";
        let ro = grub(&[
            "--root-policy",
            "root-ro",
            "--root-uuid",
            UUID,
            "--bootlog-token",
            "0123456789abcdef",
            "--cmdline-extra",
            "systemd.unit=multi-user.target  fsck.mode=skip",
        ]);
        assert_eq!(
            grub_image_cmdline("", &ro).unwrap(),
            format!(
                "narf.disks=root-ro root=UUID={UUID} rootflags=subvol=/@ init=/usr/lib/systemd/systemd \
                 systemd.zram=0 narf.bootlog=0123456789abcdef systemd.unit=multi-user.target fsck.mode=skip \
                 console=ttyS0 console=tty0"
            )
        );
        let clash = grub(&[
            "--root-policy",
            "root-ro",
            "--root-uuid",
            UUID,
            "--cmdline-extra",
            "root=/dev/nvme0n1p2",
        ]);
        assert!(grub_image_cmdline("", &clash).is_err());
        // An explicit systemd.zram= choice replaces the default opt-out.
        let zram = grub(&[
            "--root-policy",
            "root-ro",
            "--root-uuid",
            UUID,
            "--cmdline-extra",
            "systemd.zram=1",
        ]);
        let line = grub_image_cmdline("", &zram).unwrap();
        assert!(
            line.contains(" init=/usr/lib/systemd/systemd systemd.zram=1"),
            "{line}"
        );
        let openrc = grub(&[
            "--root-policy",
            "root-ro",
            "--root-uuid",
            UUID,
            "--cmdline-extra",
            "init=/sbin/openrc-init",
        ]);
        let line = grub_image_cmdline("", &openrc).unwrap();
        assert!(line
            .split_whitespace()
            .any(|arg| arg == "init=/sbin/openrc-init"));
        assert!(!line.contains("systemd"));
        let distro = grub(&["--root-uuid", UUID, "--cmdline-extra", "init=/sbin/init"]);
        let line = grub_image_cmdline("", &distro).unwrap();
        assert!(line.split_whitespace().any(|arg| arg == "init=/sbin/init"));
        assert!(!line.contains("systemd"));
        let plain = grub(&["--cmdline-extra", "quiet"]);
        assert_eq!(
            grub_image_cmdline("", &plain).unwrap(),
            "narf.disks=all quiet console=ttyS0 console=tty0"
        );
    }

    #[test]
    fn grub_image_and_installed_root_parse_the_opt_out() {
        let cli = Cli::try_parse_from(["cargo-narf", "build", "grub-image"])
            .expect("grub-image must parse");
        let TopCommand::Build(BuildCmd::GrubImage(args)) = cli.command else {
            panic!("grub-image")
        };
        assert!(!args.allow_all_disks);
        let cli = Cli::try_parse_from(["cargo-narf", "build", "grub-image", "--allow-all-disks"])
            .unwrap();
        let TopCommand::Build(BuildCmd::GrubImage(args)) = cli.command else {
            panic!("grub-image")
        };
        assert!(args.allow_all_disks);
        let cli = Cli::try_parse_from(["cargo-narf", "disk", "disk-write-partitioned"]).unwrap();
        let TopCommand::Disk(DiskCmd::DiskWritePartitioned(args)) = cli.command else {
            panic!("disk-write-partitioned")
        };
        assert!(!args.allow_all_disks);
        assert!(installed_root_limine_conf(&args)
            .contains("kernel_cmdline: quiet root=PARTLABEL=NARF_ROOT narf.disks=all\n"));
    }
}

#[derive(Parser, Clone)]
pub(crate) struct DiskWritePartitionedArgs {
    /// Block device to format (e.g. /dev/sda). Auto-detected USB
    /// when omitted.
    #[arg(long)]
    device: Option<String>,

    /// ESP partition size in MiB. Holds kernel + initramfs +
    /// Limine. With the Linux hybrid model the initramfs now holds
    /// only `--initramfs-firmware` globs (default: nothing), so the
    /// ESP is typically 64–256 MiB — enough for the kernel ELF,
    /// Limine support files, and microcode-only initramfs. Drop to
    /// 64 for a "kernel + init/shell only" minimal build; raise if
    /// you point `--initramfs-firmware` at large GPU blobs.
    #[arg(long, default_value_t = 256)]
    esp_size_mib: u64,

    /// Filesystem for the root partition.
    #[arg(long, value_enum, default_value_t = RootFs::Ext4)]
    root_fs: RootFs,

    /// Partition label for the root partition. The kernel cmdline
    /// installs `root=PARTLABEL=<label>` so this name pins boot
    /// selection. Default "NARF_ROOT" matches the kernel's
    /// recommended convention.
    #[arg(long, default_value = "NARF_ROOT")]
    root_label: String,

    /// Skip the user-confirmation prompt. Use only in automation;
    /// any wrong --device will wipe the wrong disk.
    #[arg(long)]
    yes: bool,

    /// Legacy option: omit the explicit `narf.disks=all` token. Installed
    /// disks are writable by default with or without this option.
    #[arg(long)]
    allow_all_disks: bool,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum RootFs {
    Ext2,
    Ext4,
}

impl RootFs {
    fn mkfs_program(self) -> &'static str {
        match self {
            RootFs::Ext2 => "mkfs.ext2",
            RootFs::Ext4 => "mkfs.ext4",
        }
    }
}

#[derive(Parser, Clone)]
pub(crate) struct DiskWriteArgs {
    /// Block device to burn (e.g. /dev/sda). Auto-detected if omitted —
    /// cargo narf picks the first USB-attached disk it finds.
    #[arg(long)]
    device: Option<String>,

    /// Skip the slow full-device wipe (just dd the ISO over whatever's
    /// there). Use only if you know the USB has no leftover bootable
    /// signatures past the ISO size.
    #[arg(long)]
    no_wipe: bool,

    /// Fast wipe: zero only the first 100 MiB + last 4 MiB of the
    /// device. Covers MBR / GPT primary + backup / EFI ESP /
    /// El Torito boot records — everything firmware looks at to
    /// pick up bootable signatures. Skips the slow middle-of-disk
    /// zero-fill. Default behavior when the device is bigger than
    /// the ISO and fast-wipe gives the same boot-correctness as a
    /// full wipe.
    #[arg(long)]
    fast_wipe: bool,

    /// ISO to burn. Defaults to target/narf-x86_64.iso.
    #[arg(long)]
    iso: Option<String>,
}

#[derive(Parser, Clone)]
pub(crate) struct BuildArgs {
    /// Target architecture.
    #[arg(long, value_enum, default_value_t = Arch::X86_64)]
    arch: Arch,

    /// Board / CPU-baseline selection. `generic` (default) is the
    /// standing per-arch baseline — on aarch64 that includes the
    /// ARMv8.1 LSE atomics (`+lse`). `raspi4b` is the Raspberry Pi 4
    /// (BCM2711, Cortex-A72, ARMv8.0): it builds the same
    /// `aarch64-unknown-none` target WITHOUT `+lse` (explicitly
    /// `-lse`), so compiler atomics lower to load-exclusive /
    /// store-exclusive loops and `cfg(target_feature = "lse")`
    /// fallbacks (the `cas128` LDXP/STXP path, BPF JIT atomics
    /// running interpreted) are selected. Requires
    /// `--arch=aarch64`; conflicts with `--native`. For
    /// `test boot-smoke` the board also selects the QEMU machine:
    /// `raspi4b` boots the flattened arm64 `Image` on
    /// `-machine raspi4b` with an external DTB (see
    /// `raspi4b::boot_smoke`); every other command still boots on
    /// the generic `virt` machine, so the `-lse` baseline can be
    /// exercised there too. `panther` is the Pixel 7 (GS201,
    /// Cortex-X1/A78/A55, ARMv8.2+): same target and `+lse`
    /// baseline, but linked for DRAM at 0x8000_0000
    /// (`KERNEL_LOAD_BASE` 0x8008_0000, physical relocation off),
    /// built into its own target directory, and (non-debug)
    /// built with the size profile (`[profile.panther]`,
    /// opt-level "z") so the packed image fits the 64 MiB
    /// Android boot partition. Requires `--arch=aarch64`;
    /// conflicts with `--native`/`--kasan`.
    #[arg(long, value_enum, default_value_t = Board::Generic)]
    board: Board,

    /// Build in debug mode. Default is `--release` (optimized): NARF under
    /// QEMU with software rendering is slow enough that debug builds make
    /// interactive use (KDE, boots) painful, so release is preferred for all
    /// builds. Pass `--debug` when you need debug assertions / gdb symbols.
    #[arg(long)]
    debug: bool,

    /// Crate to build.
    #[arg(long, default_value = "narf-frame")]
    package: String,

    /// Forward-list of cargo features to enable. Comma-separated.
    #[arg(long, default_value = "")]
    features: String,

    /// TOML driver configuration (design §5.2): a preset name or
    /// a path. A bare word is a preset name resolving to
    /// `configs/<name>.toml` (`all`: every driver in; `minimal`:
    /// always-on core only, net + storage out); an argument
    /// containing `/` or ending in `.toml` is a path, used as-is,
    /// relative to the cwd. The file lists `[drivers.*]` tables
    /// with `"y"` / `"n"` / `"m"` per driver (unspecified defaults
    /// to `"y"`); `"m"` builds the driver's `.ko` with the kernel
    /// ABI of the build and stages it for autoload (§5.6), and is
    /// a hard error for a key with no real-datapath module crate.
    /// `auto` is reserved for the lane-5 test-config generator.
    /// Unioned with `--features`; CI passes names/paths, not
    /// feature vectors.
    #[arg(long, value_name = "NAME-OR-PATH")]
    config: Option<String>,

    /// External kernel composition manifest. The file can live outside this
    /// checkout and select crates as built-ins or loadable modules.
    #[arg(long, value_name = "FILE")]
    composition: Option<PathBuf>,

    /// Add an external crate to the kernel as a built-in. Repeatable; the
    /// manifest may be a Cargo.toml or a package directory.
    #[arg(long = "builtin-crate", value_name = "MANIFEST")]
    builtin_crates: Vec<PathBuf>,

    /// Build and stage an external crate as a loadable module. Repeatable;
    /// use a composition file for signing, domains, and other policy.
    #[arg(long = "module-crate", value_name = "MANIFEST")]
    module_crates: Vec<PathBuf>,

    /// Permit unsigned modules selected by the external composition.
    #[arg(long)]
    allow_unsigned_modules: bool,

    /// QEMU display mode.
    #[arg(long, default_value = "none")]
    display: String,

    /// Virtual GPU backend exposed by QEMU.
    ///
    /// `virtio-2d` is the universally available scanout path. `virgl`
    /// selects QEMU's OpenGL-backed virtio-gpu device; it also requires a
    /// GL-capable display backend such as `--display gtk,gl=on` (or an
    /// EGL-headless backend on hosts that provide one).
    #[arg(long, value_enum, default_value_t = GpuBackend::Auto)]
    gpu_backend: GpuBackend,

    /// Hardware profile to use for QEMU.
    #[arg(long, value_enum, default_value_t = HwProfile::Full)]
    hw_profile: HwProfile,

    /// Host PCI functions to attach to an x86_64 QEMU guest through VFIO.
    /// Repeat for every function in the device's IOMMU group (for example,
    /// a GPU and its HDMI-audio function). The host must already have bound
    /// each function to vfio-pci; cargo narf checks but never rebinds hardware.
    #[arg(long = "passthrough-device", value_name = "BDF")]
    passthrough_devices: Vec<passthrough::Bdf>,

    /// Glob patterns (relative to target/firmware/) for blobs to pack
    /// into the initramfs CPIO. Only firmware matching at least one
    /// glob goes into the initramfs; everything else stages onto the
    /// root partition's /lib/firmware/. May be supplied multiple times.
    ///
    /// Linux convention: initramfs holds only what must be available
    /// BEFORE the root filesystem mounts (CPU microcode, early-FB GPU
    /// firmware, storage-controller quirk blobs). Everything else
    /// lives on the root partition and is registered by the
    /// `firmware-scan-rootfs` initcall AFTER `root-mount-auto`.
    ///
    /// Default (no flags): zero firmware in initramfs; all firmware
    /// goes to the root partition. This keeps the initramfs small
    /// enough for Limine to allocate as a multiboot2 module.
    ///
    /// Example: --initramfs-firmware "amd-ucode/*"
    ///          --initramfs-firmware "intel-ucode/*"
    #[arg(long, value_name = "GLOB")]
    initramfs_firmware: Vec<String>,

    /// Build with Kernel Address Sanitizer (KASAN) for the freed-slab
    /// write-after-free hunt: injects `-Zsanitizer=kernel-address` into the
    /// kernel rustflags and enables the `kasan` cargo feature, so a dangling
    /// write to a poisoned (freed) slab block trips the compiler-emitted
    /// inline shadow check and panics IN the corruptor's frame. x86_64 only.
    #[arg(long, default_value_t = false)]
    kasan: bool,

    /// Build the native profile: maximum optimization for THIS
    /// machine's CPU (`-C target-cpu=native` behind the kernel
    /// SIMD guard, plus `[profile.native]` — opt-level 3,
    /// codegen-units 1; LTO stays off, see Cargo.toml). The
    /// artifact is not reproducible and may not run on older
    /// CPUs; release builds never default to it. The target
    /// `--arch` must match the build host's architecture.
    /// Conflicts with `--debug` and `--kasan`. Expect much
    /// longer builds (single codegen unit per crate).
    #[arg(long, default_value_t = false)]
    native: bool,
}

#[derive(Parser, Clone)]
pub(crate) struct TestArgs {
    #[command(flatten)]
    build: BuildArgs,

    /// Run only kernel tests under these subsystems. Comma-separated;
    /// each is prefix-matched in-kernel (`filesystem` also selects
    /// `filesystem/page_cache`). Empty/absent runs the whole suite.
    #[arg(long)]
    subsystem: Option<String>,

    /// Exclude kernel tests under these subsystems. Comma-separated;
    /// each is prefix-matched in-kernel, exactly like `--subsystem`,
    /// and removes matches from whatever the include filter (or the
    /// whole suite) would have run. CI's primary kernel-test step
    /// passes `--exclude-subsystem drivers/gpu`: the GPU fixtures run
    /// in their own job (see `.github/workflows/ci.yml`).
    #[arg(long)]
    exclude_subsystem: Option<String>,

    /// Run only the in-kernel test phase. Skip the production-init boot and
    /// host-side btrfs interoperability postflight that normally follow it.
    ///
    /// This is intended for secondary CI configuration shards after another
    /// invocation in the same architecture job has already run the complete
    /// postflight. Local and primary CI runs retain the safer default.
    #[arg(long, default_value_t = false)]
    kernel_tests_only: bool,

    /// Run the kernel-test phase as one QEMU boot per subsystem group
    /// instead of a single boot for the whole selection, each boot capped
    /// by `XTASK_QEMU_GROUP_TIMEOUT_SECS` (default 900; see
    /// `kernel_test_group_timeout_secs`).
    ///
    /// The in-kernel harness runs tests as direct synchronous calls, so a
    /// hung test never returns control and no in-guest watchdog can preempt
    /// it: in one boot, a single hang burns the phase's whole 2400 s cap
    /// and every later test's result is lost with it. Split mode contains
    /// the hang to its group — the boot is killed at the group cap, the
    /// in-flight test is reported as a named timeout failure, and the
    /// remaining groups still run and report. Groups are subsystem
    /// prefixes (the affected list, when `--subsystem` is given; a fixed
    /// partition of the suite otherwise), selected with the guest's
    /// existing prefix filters, so coverage is unchanged. The phase-2
    /// boot-smoke and postflight still run once, afterwards.
    #[arg(long, default_value_t = false)]
    split: bool,

    /// Boot this prebuilt kernel ELF instead of building one. This is
    /// the fan-out plumbing (kernel-test scope L1): a build job builds
    /// the kernel-test image once per arch and uploads it, and each
    /// group job downloads it and boots its slice with `--prebuilt`,
    /// so the kernel build is paid once per arch instead of once per
    /// group. The initramfs fixtures (test modules, driver `.ko`s)
    /// are still staged per boot, exactly as today. Requires
    /// `--kernel-tests-only`: phase 2 boots a production image, which
    /// a prebuilt kernel-test ELF is not.
    #[arg(long, value_name = "ELF")]
    prebuilt: Option<PathBuf>,
}

/// Args for `cargo narf ci kernel-test-groups` (fan-out scope L1(b)).
#[derive(clap::Args)]
pub(crate) struct KernelTestGroupsArgs {
    /// Affected subsystem filter from `cargo narf ci affected`
    /// (comma-separated). Empty/absent enumerates the fixed
    /// full-suite partition.
    #[arg(long)]
    subsystems: Option<String>,

    /// Subsystems the primary kernel-test jobs exclude (CI passes
    /// `drivers/gpu`; the GPU fixtures run in their own job).
    /// Affected entries fully covered by an exclusion are dropped:
    /// booting a group whose whole selection is excluded would run
    /// zero tests and report a vacuous pass.
    #[arg(long)]
    exclude_subsystem: Option<String>,
}

/// Args for `cargo narf ci btrfs-postflight`.
#[derive(clap::Args)]
pub(crate) struct BtrfsPostflightArgs {
    /// NARF-written btrfs image to verify with `btrfs check`.
    #[arg(long)]
    image: PathBuf,
}

/// Args for the hidden `cargo narf run net-peer` (see `net_robust::net_peer_main`).
#[derive(Parser, Clone)]
pub(crate) struct NetPeerArgs {
    /// Unix socket QEMU's `-netdev stream` connects to.
    #[arg(long)]
    sock: PathBuf,
    /// Bitmask of namespace phases to serve.
    #[arg(long, default_value_t = 0)]
    mask: u64,
    /// Long-run sizes.
    #[arg(long)]
    long: bool,
}

/// Wave-49 — args for `cargo narf run run-interactive`. Inherits BuildArgs
/// (flatten) so all the usual `--features`, `--release`,
/// `--display`, `--arch` knobs work, plus `--cmd <LINE>` /
/// `--expect <SUBSTR>` for scripted command testing.
#[derive(Parser, Clone)]
pub(crate) struct RunInteractiveArgs {
    #[command(flatten)]
    build: BuildArgs,

    /// Command typed at the shell prompt (no trailing newline —
    /// the harness appends `\n`). Defaults to `echo hello world`
    /// for parity with the Wave-45 echo smoke.
    #[arg(long, default_value = "echo hello world")]
    cmd: String,

    /// Substring asserted on QEMU's serial stdout AFTER the
    /// command is typed. Defaults to `hello world`. For
    /// coreutils: `--cmd "pwd" --expect "/"`,
    /// `--cmd "ls /bin" --expect "cat"`, etc.
    #[arg(long, default_value = "hello world")]
    expect: String,

    /// Re-boot and retry this many times if the boot/echo fails or times
    /// out (each attempt is a fresh QEMU). The reliability primitive for
    /// the flaky-under-TCG cases: a genuine break still fails after all
    /// attempts, a flake passes on retry. Default 0 (no retry).
    #[arg(long, default_value_t = 0)]
    retries: u32,

    /// Boot this already-built kernel binary instead of compiling. Used by
    /// the split per-case `musl-demo` CI jobs: one job builds the kernel,
    /// uploads it, and each case job boots the downloaded artifact — no N×
    /// rebuilds. When set, `--features`/`--package` are ignored (the
    /// prebuilt image already baked them in).
    #[arg(long, value_name = "PATH")]
    prebuilt: Option<String>,
}

/// Args for `cargo narf smoke musl-demo`. Inherits BuildArgs; adds subsystem-group
/// sharding (`--group`/`--list-groups`) and prebuilt-kernel boot so CI can
/// build once and fan the cases out across a handful of parallel jobs by
/// subsystem rather than one slow ~80-case boot.
#[derive(Parser, Clone)]
pub(crate) struct MuslDemoArgs {
    #[command(flatten)]
    build: BuildArgs,

    /// Run only the cases in this subsystem group (see `--list-groups`).
    /// Omitted ⇒ run every group in this invocation (the local full run).
    #[arg(long)]
    group: Option<String>,

    /// Run only these cases, by exact command name (comma-separated, e.g.
    /// `--smoke sigwake_wait_smoke,sigwake_wait_glibc`). Combines with
    /// `--group`; a name that matches no case is an error.
    #[arg(long = "smoke", value_delimiter = ',')]
    smoke: Vec<String>,

    /// Print the JSON array of subsystem groups (the CI matrix consumes
    /// this) and exit without booting.
    #[arg(long)]
    list_groups: bool,

    /// Boot this already-built kernel instead of cross-building. The
    /// per-group CI jobs download the artifact the build job produced and
    /// boot it, so no group re-compiles the kernel.
    #[arg(long, value_name = "PATH")]
    prebuilt: Option<String>,
}

#[derive(Clone, Copy, ValueEnum, Default, Debug)]
pub enum HwProfile {
    /// All supported hardware enabled (Default).
    #[default]
    Full,
    /// Barebones machine (Serial only).
    Minimal,
    /// Only VirtIO devices enabled.
    VirtioOnly,
    /// Only non-VirtIO/Legacy devices enabled.
    LegacyOnly,
}

#[derive(Clone, Copy, ValueEnum, Default, Debug, PartialEq, Eq)]
pub enum GpuBackend {
    /// Prefer VirGL for graphical runs when QEMU provides it, otherwise 2D.
    #[default]
    Auto,
    /// Portable virtio-gpu 2D scanout.
    #[value(name = "virtio-2d")]
    Virtio2d,
    /// VirGL-backed virtio-gpu using the host OpenGL stack.
    Virgl,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Arch {
    #[value(name = "x86_64")]
    X86_64,
    #[value(name = "aarch64")]
    Aarch64,
}

/// Board / CPU-baseline selection (`--board`). The board axis is
/// deliberately separate from [`Arch`]: the Pi is the same
/// `aarch64-unknown-none` target, linker script, and boot path as
/// generic aarch64 — only the CPU feature baseline differs.
/// Daniel's call (2026-12-13, tracker #3565): drop `+lse` for the
/// Pi target; every other aarch64 target is unchanged. `panther`
/// (Pixel 7, #5675) keeps the generic baseline and instead moves
/// the link/load address to its DRAM window; see
/// `kernel_rustflags`.
#[derive(Clone, Copy, ValueEnum, Default, Debug, PartialEq, Eq)]
enum Board {
    /// Standing per-arch baseline (aarch64: ARMv8.1 `+lse`).
    #[default]
    #[value(name = "generic")]
    Generic,
    /// Raspberry Pi 4 (BCM2711, Cortex-A72, ARMv8.0): no LSE.
    #[value(name = "raspi4b")]
    Raspi4b,
    /// Pixel 7 (GS201, Cortex-X1/A78/A55, ARMv8.2+): `+lse`,
    /// DRAM at 0x8000_0000, linked at 0x8008_0000.
    #[value(name = "panther")]
    Panther,
}

impl Board {
    /// The aarch64 LSE target-feature token for this board.
    /// `raspi4b` spells `-lse` explicitly rather than merely
    /// omitting `+lse`, so the baseline is pinned: a future
    /// default-CPU change cannot silently re-enable LSE (and
    /// `cfg(target_feature = "lse")` stays false, selecting the
    /// LL/SC fallbacks).
    fn aarch64_lse_feature(self) -> &'static str {
        match self {
            Board::Generic | Board::Panther => "target-feature=+lse",
            Board::Raspi4b => "target-feature=-lse",
        }
    }
}

/// Board/arch/profile combination rules, pure over its inputs so
/// the rejections are fixture-testable.
fn validate_board(arch: Arch, board: Board, native: bool, kasan: bool) -> Result<()> {
    if board == Board::Raspi4b && arch != Arch::Aarch64 {
        bail!("--board raspi4b is the Cortex-A72 (ARMv8.0) baseline and requires --arch=aarch64");
    }
    if board == Board::Raspi4b && native {
        bail!(
            "--board raspi4b conflicts with --native: target-cpu=native describes              the build host and could re-enable the LSE atomics the Pi target drops"
        );
    }
    if board == Board::Raspi4b && kasan {
        bail!("--board raspi4b conflicts with --kasan (x86_64-only)");
    }
    if board == Board::Panther && arch != Arch::Aarch64 {
        bail!("--board panther is the Pixel 7 (GS201) and requires --arch=aarch64");
    }
    if board == Board::Panther && native {
        bail!(
            "--board panther conflicts with --native: target-cpu=native describes the build host, not the GS201"
        );
    }
    if board == Board::Panther && kasan {
        bail!("--board panther conflicts with --kasan (x86_64-only)");
    }
    Ok(())
}

/// Cargo target directory for one kernel/module build variant.
///
/// The generic, non-KASAN build keeps the historical
/// `target/` layout: packaging scripts, CI artifact uploads, and
/// the LUKS step all name `target/<triple>/<profile>/narf-frame`
/// directly. Variants that change `CARGO_ENCODED_RUSTFLAGS`
/// without changing the triple or profile — the raspi4b `-lse`
/// baseline and the KASAN sanitizer flags — get their own target
/// directory instead of sharing that one.
///
/// Sharing is not free: cargo stores every variant's rlibs at the
/// same `target/<triple>/<profile>/deps/lib<crate>.rlib` paths,
/// so building variant B overwrites variant A's outputs and the
/// next A build finds its fingerprint outputs newer than the
/// fingerprint and recompiles the whole graph. In the boot-smoke
/// CI job that made the aarch64 `iso-boot` leg (generic, after
/// the raspi4b leg) recompile 306 crates in 23m where the same
/// leg on x86_64 — no intervening board flip — recompiled only
/// the 188-crate feature subtree its extra `boot-init` feature
/// pulls in. A per-variant directory keeps each variant's
/// artifacts intact across the flip, so a leg only ever pays
/// for the crates its own feature set actually changes.
fn variant_target_dir(root: &Path, board: Board, kasan: bool) -> PathBuf {
    if kasan {
        root.join("target").join("kasan")
    } else {
        match board {
            Board::Generic => root.join("target"),
            Board::Raspi4b => root.join("target").join("board-raspi4b"),
            Board::Panther => root.join("target").join("board-panther"),
        }
    }
}

fn virtio_gpu_device_arg(backend: GpuBackend) -> String {
    let driver = match backend {
        GpuBackend::Auto => unreachable!("auto GPU backend must be resolved before QEMU args"),
        GpuBackend::Virtio2d => "virtio-gpu-pci",
        GpuBackend::Virgl => "virtio-gpu-gl-pci",
    };
    // Opt-in DRM native context (amdgpu/msm ccmd) so guest Mesa runs its real
    // hardware driver over virtio-gpu (capset 6) instead of classic VirGL GL
    // translation. Requires a host virglrenderer built with the DRM renderer
    // and access to the real render node, plus `blob=on`/`hostmem` for the
    // host-visible command/shared buffers the native context submits through.
    // Off by default: plain VirGL still works on hosts without GPU passthrough.
    let native_ctx =
        backend == GpuBackend::Virgl && std::env::var_os("XTASK_GPU_DRM_NATIVE").is_some();
    let extra = if native_ctx {
        ",blob=on,hostmem=256M,drm_native_context=on"
    } else if backend == GpuBackend::Virgl {
        // Host-visible blob window for classic VirGL too: with `hostmem`
        // the device exposes shmid 0, the kernel advertises
        // VIRTGPU_PARAM_HOST_VISIBLE, and Mesa maps host3d blobs directly
        // instead of bouncing every buffer through TRANSFER ioctls.
        ",blob=on,hostmem=256M"
    } else {
        ""
    };
    format!("{driver},id=vgpu0,disable-legacy=on,disable-modern=off{extra}")
}

fn qemu_supports_device(qemu: &str, device: &str) -> bool {
    let Ok(output) = Command::new(qemu).args(["-device", "help"]).output() else {
        return false;
    };
    output.status.success()
        && (String::from_utf8_lossy(&output.stdout).contains(device)
            || String::from_utf8_lossy(&output.stderr).contains(device))
}

fn resolve_gpu_backend(arch: Arch, display: &str, requested: GpuBackend) -> GpuBackend {
    match requested {
        GpuBackend::Auto
            if display != "none" && qemu_supports_device(arch.qemu_bin(), "virtio-gpu-gl-pci") =>
        {
            eprintln!("cargo narf: GPU auto selected VirGL");
            GpuBackend::Virgl
        }
        GpuBackend::Auto => {
            if display != "none" {
                eprintln!("cargo narf: GPU auto fell back to virtio-gpu 2D");
            }
            GpuBackend::Virtio2d
        }
        explicit => explicit,
    }
}

fn qemu_display_arg(display: &str, backend: GpuBackend) -> String {
    let mut options = display.to_string();

    if options == "gtk" || options.starts_with("gtk,") {
        // The desktop image uses virtio keyboard + tablet devices.  GTK does
        // not hand host input to those devices until it has grabbed the
        // window, which otherwise leaves a visible but non-interactive
        // Wayland desktop until the user knows to press Ctrl-Alt-G.  Grab
        // automatically as the pointer enters the guest instead.
        if !options
            .split(',')
            .any(|part| part.starts_with("grab-on-hover="))
        {
            options.push_str(",grab-on-hover=on");
        }
    }

    if backend == GpuBackend::Virgl
        && options != "none"
        && !options.split(',').any(|part| part.starts_with("gl="))
    {
        options.push_str(",gl=on");
    }

    options
}

/// The default audio sink deliberately discards samples so automated QEMU
/// tests remain hermetic. Interactive desktop runs can opt into the host's
/// PipeWire session with `XTASK_QEMU_AUDIO=pipewire`.
///
/// Keep this a closed set rather than passing arbitrary QEMU fragments from
/// the environment: both HDA and virtio-sound consume the same selected
/// backend, and an invalid value must not turn into an injection path in the
/// machine command line.
fn qemu_audio_backend_from(value: Option<&str>) -> &'static str {
    match value {
        Some("pipewire") => "pipewire",
        _ => "none",
    }
}

fn qemu_audio_backend() -> &'static str {
    qemu_audio_backend_from(std::env::var("XTASK_QEMU_AUDIO").ok().as_deref())
}

fn qemu_audio_device_arg(id: &str) -> String {
    format!("{},id={id}", qemu_audio_backend())
}

#[cfg(test)]
mod gpu_backend_tests {
    use super::*;

    #[test]
    fn default_gpu_backend_is_auto() {
        let cli =
            Cli::try_parse_from(["cargo-narf", "run", "run"]).expect("default CLI must parse");
        let TopCommand::Run(RunCmd::Run(args)) = cli.command else {
            panic!("run subcommand parsed as another variant");
        };
        assert_eq!(args.gpu_backend, GpuBackend::Auto);
        assert_eq!(
            virtio_gpu_device_arg(GpuBackend::Virtio2d),
            "virtio-gpu-pci,id=vgpu0,disable-legacy=on,disable-modern=off"
        );
    }

    #[test]
    fn virgl_gpu_backend_selects_qemu_gl_device() {
        let cli = Cli::try_parse_from(["cargo-narf", "run", "run", "--gpu-backend", "virgl"])
            .expect("virgl CLI must parse");
        let TopCommand::Run(RunCmd::Run(args)) = cli.command else {
            panic!("run subcommand parsed as another variant");
        };
        assert_eq!(args.gpu_backend, GpuBackend::Virgl);
        assert_eq!(
            virtio_gpu_device_arg(args.gpu_backend),
            "virtio-gpu-gl-pci,id=vgpu0,disable-legacy=on,disable-modern=off,blob=on,hostmem=256M"
        );
        assert_eq!(
            qemu_display_arg("gtk", args.gpu_backend),
            "gtk,grab-on-hover=on,gl=on"
        );
        assert_eq!(
            qemu_display_arg("gtk,gl=off", args.gpu_backend),
            "gtk,gl=off,grab-on-hover=on"
        );
        assert_eq!(
            qemu_display_arg("gtk,grab-on-hover=off", GpuBackend::Virtio2d),
            "gtk,grab-on-hover=off"
        );
    }

    #[test]
    fn qemu_audio_is_hermetic_unless_pipewire_is_explicitly_requested() {
        assert_eq!(qemu_audio_backend_from(None), "none");
        assert_eq!(qemu_audio_backend_from(Some("none")), "none");
        assert_eq!(qemu_audio_backend_from(Some("unexpected")), "none");
        assert_eq!(qemu_audio_backend_from(Some("pipewire")), "pipewire");
    }

    #[test]
    fn a_passed_through_gpu_is_the_only_display() {
        let args: Vec<String> = [
            "-vga",
            "std",
            "-device",
            "virtio-gpu-pci,id=vgpu0",
            "-device",
            "bochs-display,id=bochs0",
            "-device",
            "virtio-vga-gl,id=vgpu1",
            "-device",
            "nvme,drive=nvm0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            without_emulated_display(args),
            ["-device", "nvme,drive=nvm0", "-vga", "none"]
        );
    }

    #[test]
    fn host_cpu_keeps_q35_bars_inside_narf_mappings() {
        for cpu in ["max", "host", "host,-x2apic", "host,host-phys-bits=on"] {
            assert_eq!(
                Arch::clamp_cpu_phys_bits(cpu.to_string()),
                format!("{cpu},phys-bits=40,host-phys-bits-limit=40")
            );
        }
        for (cpu, bits) in [("host,phys-bits=39", 39), ("max,phys-bits=40", 40)] {
            assert_eq!(
                Arch::clamp_cpu_phys_bits(cpu.to_string()),
                format!("{cpu},host-phys-bits-limit={bits}")
            );
        }
        for cpu in [
            "host,host-phys-bits-limit=42",
            "host,phys-bits=39,host-phys-bits-limit=39",
            "max,phys-bits=40,host-phys-bits-limit=40",
            "EPYC-Rome",
        ] {
            assert_eq!(Arch::clamp_cpu_phys_bits(cpu.to_string()), cpu);
        }
    }

    #[test]
    fn passthrough_devices_are_repeatable_typed_boot_options() {
        let cli = Cli::try_parse_from([
            "cargo-narf",
            "run",
            "run",
            "--passthrough-device",
            "03:00.0",
            "--passthrough-device",
            "0000:03:00.1",
        ])
        .expect("valid PCI functions must parse");
        let TopCommand::Run(RunCmd::Run(args)) = cli.command else {
            panic!("run subcommand parsed as another variant");
        };
        assert_eq!(
            args.passthrough_devices,
            [
                passthrough::Bdf("0000:03:00.0".into()),
                passthrough::Bdf("0000:03:00.1".into()),
            ]
        );

        assert!(Cli::try_parse_from([
            "cargo-narf",
            "run",
            "run",
            "--passthrough-device",
            "not-a-bdf"
        ])
        .is_err());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SerialMarkerMatch {
    None,
    Success,
    Failure,
}

fn classify_serial_marker(
    line: &str,
    success_marker: Option<&str>,
    failure_marker: Option<&str>,
) -> SerialMarkerMatch {
    // Failure wins when callers accidentally choose overlapping markers: a
    // negative diagnostic must never be hidden by a broader success token.
    if failure_marker.is_some_and(|marker| line.contains(marker)) {
        SerialMarkerMatch::Failure
    } else if success_marker.is_some_and(|marker| line.contains(marker)) {
        SerialMarkerMatch::Success
    } else {
        SerialMarkerMatch::None
    }
}

fn emit_serial_line(writer: &mut impl Write, line: &str) {
    // A tmux/PTY consumer can transiently return EAGAIN when a noisy distro
    // boot fills its host-side buffer. `println!` panics on that error and,
    // under this workspace's panic=abort profile, used to kill cargo narf and its
    // QEMU child. The in-memory capture remains authoritative; mirroring to
    // the interactive console is best-effort.
    let _ = writeln!(writer, "{line}");
}

#[cfg(test)]
mod systemd_marker_tests {
    use super::*;

    fn systemd_pid1_features(net_check: bool) -> Vec<String> {
        let cli = Cli::try_parse_from([
            "cargo-narf",
            "run",
            "systemd-pid1",
            "--features",
            "user-requested",
        ])
        .expect("systemd-pid1 CLI must parse");
        let TopCommand::Run(RunCmd::SystemdPid1(mut args)) = cli.command else {
            panic!("systemd-pid1 subcommand parsed as another variant");
        };
        configure_distro_pid1_build(&mut args, net_check);
        args.features.split(',').map(str::to_string).collect()
    }

    #[test]
    fn systemd_pid1_build_leaves_network_to_the_distro() {
        let features = systemd_pid1_features(false);
        for expected in [
            "user-requested",
            "boot-init",
            "cgroup-all",
            "firmware-allow-unsigned",
            "container",
        ] {
            assert!(
                features.iter().any(|f| f == expected),
                "missing feature {expected}"
            );
        }
        // NetworkManager must find eth0 down and unconfigured, as on Linux
        // booted without `ip=`; a statically configured interface is adopted
        // as external and never DHCP'd.
        assert!(
            !features.iter().any(|f| f == "qemu-net"),
            "a distro boot must not statically configure the NIC"
        );
    }

    #[test]
    fn systemd_pid1_net_check_enables_qemu_network() {
        let features = systemd_pid1_features(true);
        assert!(features.iter().any(|f| f == "qemu-net"));
    }

    #[test]
    fn systemd_pid1_cmdline_threads_flags_without_duplicates() {
        assert_eq!(
            systemd_pid1_cmdline("", None),
            "init=/usr/lib/systemd/systemd"
        );
        assert_eq!(
            systemd_pid1_cmdline("console=ttyS0", None),
            "console=ttyS0 init=/usr/lib/systemd/systemd"
        );
        // Caller already asked for PID 1 — don't double the token.
        assert_eq!(
            systemd_pid1_cmdline("init=/usr/lib/systemd/systemd", None),
            "init=/usr/lib/systemd/systemd"
        );
        // An explicit OpenRC init is left alone — no systemd init= added.
        assert_eq!(
            systemd_pid1_cmdline("init=/sbin/openrc-init", None),
            "init=/sbin/openrc-init"
        );
        assert_eq!(
            systemd_pid1_cmdline("", Some(18080)),
            "init=/usr/lib/systemd/systemd narf_net_check narf_net_check_port=18080"
        );
        // A caller-pinned port wins over the listener's.
        assert_eq!(
            systemd_pid1_cmdline("narf_net_check_port=7 narf_net_check", Some(18080)),
            "narf_net_check_port=7 narf_net_check init=/usr/lib/systemd/systemd"
        );
    }

    struct WouldBlockWriter;

    impl Write for WouldBlockWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn classifies_optional_systemd_integration_markers() {
        assert_eq!(
            classify_serial_marker(
                "NARF_UDEV_SEAT_PASS card0 master-of-seat CanGraphical=yes",
                Some("NARF_UDEV_SEAT_PASS"),
                Some("NARF_UDEV_SEAT_FAIL"),
            ),
            SerialMarkerMatch::Success,
        );
        assert_eq!(
            classify_serial_marker(
                "NARF_UDEV_SEAT_FAIL missing=/run/udev/data/c226:0",
                Some("NARF_UDEV_SEAT_PASS"),
                Some("NARF_UDEV_SEAT_FAIL"),
            ),
            SerialMarkerMatch::Failure,
        );
        assert_eq!(
            classify_serial_marker("ordinary systemd output", None, None),
            SerialMarkerMatch::None,
        );
    }

    #[test]
    fn failure_marker_wins_when_markers_overlap() {
        assert_eq!(
            classify_serial_marker("seat-fail", Some("seat"), Some("seat-fail")),
            SerialMarkerMatch::Failure,
        );
    }

    #[test]
    fn serial_console_backpressure_is_nonfatal() {
        emit_serial_line(&mut WouldBlockWriter, "noisy guest line");
    }
}

impl Arch {
    fn triple(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64-unknown-none",
            Arch::Aarch64 => "aarch64-unknown-none",
        }
    }

    fn qemu_bin(self) -> &'static str {
        match self {
            Arch::X86_64 => "qemu-system-x86_64",
            Arch::Aarch64 => "qemu-system-aarch64",
        }
    }

    /// Keep q35's automatic high-MMIO placement within the intended 1 TiB
    /// window for `max` and `host`. KVM's host physical-width passthrough can
    /// override `phys-bits`, so it needs the matching host limit as well.
    /// Without it, a live `host,phys-bits=40` VM reported 48 effective bits
    /// and placed the GPU BAR near 14 TiB. Explicit `phys-bits` receives its
    /// matching limit; an explicit host limit or named model stays unchanged.
    fn clamp_cpu_phys_bits(cpu: String) -> String {
        if !matches!(cpu.split(',').next(), Some("max" | "host"))
            || cpu
                .split(',')
                .any(|option| option.starts_with("host-phys-bits-limit="))
        {
            return cpu;
        }
        match cpu
            .split(',')
            .find_map(|option| option.strip_prefix("phys-bits="))
        {
            Some(bits) => format!("{cpu},host-phys-bits-limit={bits}"),
            None => format!("{cpu},phys-bits=40,host-phys-bits-limit=40"),
        }
    }

    fn qemu_args(
        self,
        kernel: &Path,
        display: &str,
        profile: HwProfile,
        gpu_backend: GpuBackend,
        extra_bootargs: &str,
    ) -> Result<Vec<String>> {
        let kernel_path = kernel;
        let kernel = kernel.display().to_string();
        let gpu_backend = resolve_gpu_backend(self, display, gpu_backend);
        let display = qemu_display_arg(display, gpu_backend);
        Ok(match self {
            Arch::X86_64 => {
                // QEMU CPU model can be overridden to exercise the
                // xAPIC fallback path (no x2APIC) and/or the
                // InitialCount LAPIC arm path (no TSC-deadline) —
                // matches Renoir's BIOS behavior where x2APIC is
                // refused. Example:
                //   NARF_QEMU_CPU="max,-x2apic,-tsc-deadline"
                let cpu = Self::clamp_cpu_phys_bits(
                    std::env::var("NARF_QEMU_CPU").unwrap_or_else(|_| "max".into()),
                );
                // `NARF_QEMU_SMP` shrinks the vCPU count and drops the
                // 2-socket HMAT/NUMA topology that assumes 16 CPUs.
                // Bringing up + emulating 16 APs under TCG (no KVM, as on
                // CI) dominates boot time, and a user-program smoke like
                // musl-demo needs neither many CPUs nor NUMA — set e.g.
                // `NARF_QEMU_SMP=2` there to cut boot time substantially.
                // Unset (default) keeps the full layout the kernel NUMA
                // tests expect, so other jobs and local runs are unchanged.
                let smp = std::env::var("NARF_QEMU_SMP").ok();
                // Total guest RAM in MiB. Default 1024 (512/NUMA node).
                // The kernel-test suite sits near the buddy margin and a
                // DMA-heavy smoke can crash QEMU when a node is pressured;
                // CI ups this (e.g. NARF_QEMU_MEM_MB=2048) for headroom
                // without slowing local runs. Must be even — the two NUMA
                // nodes each get half.
                let mem_mb = qemu_guest_mem_mb();
                let node_mem_mb = mem_mb / 2;
                // Optional virtio-mem region used by the NUMA memory-hotplug
                // smoke. The backend is address-space capacity, not initial
                // RAM; half starts plugged so both online and later host
                // resize operations have room to move.
                let virtio_mem_mb = std::env::var("NARF_QEMU_VIRTIO_MEM_MB")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|m| *m >= 4 && *m % 2 == 0);
                let iommu = x86_qemu_iommu();
                let mut args = vec![
                    "-machine".into(),
                    format!(
                        "{}{}",
                        if smp.is_some() { "q35" } else { "q35,hmat=on" },
                        if iommu.is_some() {
                            ",kernel-irqchip=split"
                        } else {
                            ""
                        }
                    ),
                    "-cpu".into(),
                    cpu,
                    "-smp".into(),
                    smp.clone().unwrap_or_else(|| "16,sockets=2,cores=8".into()),
                    "-m".into(),
                    // Default 1 GiB (512 MiB per NUMA node below). The
                    // kernel-test suite runs ~5129 smokes on the slab/buddy
                    // and sits near the margin; a DMA-heavy smoke (e.g. nvme
                    // multi-queue / virtio-snd) then crashes QEMU host-side
                    // when a node is pressured. CI raises NARF_QEMU_MEM_MB
                    // for headroom; locally the default keeps boot fast.
                    virtio_mem_mb.map_or_else(
                        || format!("{mem_mb}M"),
                        |hotplug| {
                            format!(
                                "{mem_mb}M,slots=2,maxmem={}M",
                                mem_mb.saturating_add(hotplug)
                            )
                        },
                    ),
                ];
                // The IOMMU goes in before every other device (QEMU wants it
                // created first so the PCI devices sit behind it).
                if let Some(device) = iommu {
                    args.push("-device".into());
                    args.push(device.into());
                }
                // Accelerator selection. QEMU's built-in default is TCG
                // (pure emulation) even when /dev/kvm is present — it does
                // NOT auto-select KVM. Emulation runs ~10-20x slower and
                // silently invalidates any perf comparison (a pure-userspace
                // control stressor reads ~0.05x instead of ~1.0x), so default
                // to `kvm` whenever /dev/kvm is usable. CI runners have no
                // /dev/kvm and correctly fall through to TCG.
                // `XTASK_QEMU_ACCEL` overrides verbatim — e.g.
                // `XTASK_QEMU_ACCEL=tcg` forces emulation (to exercise the
                // xAPIC/InitialCount fallback paths), and
                // `XTASK_QEMU_ACCEL=tcg,thread=multi` runs each vCPU on its
                // own host thread so a BSP spinning on an AP's IPI ack
                // doesn't starve the AP under TCG.
                let accel = std::env::var("XTASK_QEMU_ACCEL").ok().or_else(|| {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open("/dev/kvm")
                        .ok()
                        .map(|_| "kvm".to_string())
                });
                if let Some(accel) = accel {
                    args.push("-accel".into());
                    args.push(accel);
                }
                // Diagnostic escape hatch: append arbitrary QEMU args,
                // whitespace-separated. E.g. `NARF_QEMU_EXTRA="-gdb tcp::1234"`
                // attaches a gdb stub for hang debugging without touching
                // the kernel binary (so the .text layout — and the
                // marginal-buddy DMA probe it can tip — is unchanged).
                if let Ok(extra) = std::env::var("NARF_QEMU_EXTRA") {
                    for tok in extra.split_whitespace() {
                        args.push(tok.to_string());
                    }
                }
                if smp.is_none() {
                    args.extend_from_slice(&[
                    "-numa".into(),    "node,nodeid=0,cpus=0-7,memdev=mem0,initiator=0".into(),
                    "-numa".into(),    "node,nodeid=1,cpus=8-15,memdev=mem1,initiator=1".into(),
                    "-object".into(),  format!("memory-backend-ram,id=mem0,size={node_mem_mb}M"),
                    "-object".into(),  format!("memory-backend-ram,id=mem1,size={node_mem_mb}M"),
                    "-numa".into(),    "hmat-lb,initiator=0,target=0,hierarchy=memory,data-type=access-latency,latency=10".into(),
                    "-numa".into(),    "hmat-lb,initiator=0,target=1,hierarchy=memory,data-type=access-latency,latency=20".into(),
                    "-numa".into(),    "hmat-lb,initiator=1,target=0,hierarchy=memory,data-type=access-latency,latency=20".into(),
                    "-numa".into(),    "hmat-lb,initiator=1,target=1,hierarchy=memory,data-type=access-latency,latency=10".into(),
                    "-numa".into(),    "hmat-lb,initiator=0,target=0,hierarchy=memory,data-type=access-bandwidth,bandwidth=10G".into(),
                    "-numa".into(),    "hmat-lb,initiator=0,target=1,hierarchy=memory,data-type=access-bandwidth,bandwidth=5G".into(),
                    "-numa".into(),    "hmat-lb,initiator=1,target=0,hierarchy=memory,data-type=access-bandwidth,bandwidth=5G".into(),
                    "-numa".into(),    "hmat-lb,initiator=1,target=1,hierarchy=memory,data-type=access-bandwidth,bandwidth=10G".into(),
                    // SLIT distance matrix (System Locality Information
                    // Table). local=10, remote=20 — Linux's
                    // LOCAL_DISTANCE / REMOTE_DISTANCE. Populates the
                    // guest's SLIT so node_distance() is validatable
                    // end-to-end (kernel-test numa_distance_smoke).
                    "-numa".into(),    "dist,src=0,dst=0,val=10".into(),
                    "-numa".into(),    "dist,src=0,dst=1,val=20".into(),
                    "-numa".into(),    "dist,src=1,dst=0,val=20".into(),
                    "-numa".into(),    "dist,src=1,dst=1,val=10".into(),
                    ]);
                }
                if let Some(hotplug) = virtio_mem_mb {
                    args.extend_from_slice(&[
                        "-object".into(),
                        format!("memory-backend-ram,id=narf-vmem0,size={hotplug}M"),
                        "-device".into(),
                        format!(
                            "virtio-mem-pci,id=narf-vmem0,memdev=narf-vmem0,node={},requested-size={}M,block-size=2M,disable-legacy=on,disable-modern=off",
                            if smp.is_none() { 1 } else { 0 },
                            hotplug / 2,
                        ),
                    ]);
                }
                args.extend_from_slice(&[
                    "-serial".into(),
                    "stdio".into(),
                    "-display".into(),
                    display.clone(),
                    "-no-reboot".into(),
                    "-device".into(),
                    "isa-debug-exit,iobase=0xf4,iosize=0x04".into(),
                ]);
                // `XTASK_QEMU_SNAPSHOT=1` opens every `-drive` copy-on-write:
                // writes land in an ephemeral host overlay and the base images
                // stay read-only-shared, so N VMs can boot the SAME rootfs disk
                // at once WITHOUT tripping QEMU's image write-lock (the "second
                // VM emits 0 serial lines" failure). Lets the hunt fan out
                // across many concurrent 16-CPU VMs to cut time-to-repro. SLIRP
                // user-net binds no host ports by default, so nothing else
                // collides; opt-in QMP/hostfwd/COM2 paths must still be
                // per-instance if used.
                if std::env::var("XTASK_QEMU_SNAPSHOT").as_deref() == Ok("1") {
                    args.push("-snapshot".into());
                }
                // `NARF_QEMU_COM2_FILE=<path>` routes a *second* serial (COM2,
                // 0x2F8) to a host file. Appended AFTER `-serial stdio` so QEMU
                // assigns it COM2 (stdio stays COM1, the console). The kernel's
                // fatal-trap core dumper (frame trap.rs `mod kcore`) streams an
                // ELF core out 0x2F8, so a kernel crash under this run leaves an
                // analyzable core at <path> for offline gdb. Off unless set.
                if let Ok(path) = std::env::var("NARF_QEMU_COM2_FILE") {
                    args.push("-serial".into());
                    args.push(format!("file:{path}"));
                }
                // `XTASK_QEMU_QMP=<path>` exposes a QMP control socket so a host
                // tool can drive QEMU (e.g. `screendump` to capture what the
                // guest is scanning out). Off unless the env var is set.
                if let Ok(sock) = std::env::var("XTASK_QEMU_QMP") {
                    args.push("-qmp".into());
                    args.push(format!("unix:{sock},server,nowait"));
                }

                let virtio = matches!(profile, HwProfile::Full | HwProfile::VirtioOnly);
                let legacy = matches!(profile, HwProfile::Full | HwProfile::LegacyOnly);

                args.extend(idle_bridge_fixture_qemu_args(Arch::X86_64.qemu_bin()));

                if legacy {
                    args.extend_from_slice(&[
                        "-drive".into(),
                        format!(
                            "if=none,id=nvm0,format=raw,file={}",
                            nvme_image_path().display()
                        ),
                        "-device".into(),
                        "nvme,drive=nvm0,serial=narf".into(),
                    ]);
                    args.extend(second_nvme_qemu_args());
                    let n1 = legacy_qemu_netdev(profile);
                    // The legacy NIC model (`e1000` by default, `igb`
                    // under `XTASK_QEMU_IGB=1` — QEMU's 82576, 0x10C9 —
                    // so the advanced-descriptor igb driver can be
                    // exercised on the same `n1` backend; the emulated
                    // 82576 drives the identical datapath as the i210).
                    // `XTASK_QEMU_VMXNET3=1` swaps it for QEMU's
                    // `vmxnet3` (0x07B0) instead, so the vmxnet3
                    // datapath + publication smoke runs on the same
                    // backend.
                    // [`legacy_nic_model`] is the single source of truth:
                    // the second NIC below always matches it.
                    let legacy_nic_dev = format!("{},netdev=n1", legacy_nic_model());
                    args.extend_from_slice(&[
                        "-netdev".into(),
                        n1,
                        "-device".into(),
                        legacy_nic_dev,
                    ]);
                    // A second NIC of the same model on its own netdev
                    // `n2` (issue #1632); see [`second_legacy_nic_qemu_args`].
                    args.extend(second_legacy_nic_qemu_args());
                    args.extend_from_slice(&[
                        "-drive".into(),
                        format!(
                            "if=none,id=sata0,format=raw,file={}",
                            ahci_image_path().display()
                        ),
                        "-device".into(),
                        "ide-hd,drive=sata0,bus=ide.0".into(),
                    ]);
                    args.extend_from_slice(&["-device".into(), "qemu-xhci,id=xhci0".into()]);
                    // Boot-protocol keyboard hanging off the xHCI
                    // controller so the `usb-hid-keyboard` initcall has
                    // something to attach to. With this in place the
                    // QEMU smoke harness exercises the full
                    // xHCI → HID-boot-keyboard → narf_input pipeline.
                    args.extend_from_slice(&["-device".into(), "usb-kbd,bus=xhci0.0".into()]);
                    // `XTASK_QEMU_USB_SERIAL_SOCKET=<path>`: an FTDI FT232BM
                    // (`usb-serial`, 0403:6001) whose serial line is a host
                    // unix socket the caller is already listening on. Used by
                    // `ftdi-module-serial-smoke`; absent otherwise.
                    if let Ok(sock) = std::env::var("XTASK_QEMU_USB_SERIAL_SOCKET") {
                        args.extend_from_slice(&[
                            "-chardev".into(),
                            format!("socket,id=usbser0,path={sock},server=off"),
                            "-device".into(),
                            "usb-serial,bus=xhci0.0,chardev=usbser0,always-plugged=on".into(),
                        ]);
                    }
                    // `XTASK_QEMU_USB_STORAGE_IMG=<file>`: a Bulk-Only
                    // Transport stick (`usb-storage`) serving that raw image.
                    // Used by `usb-storage-module-block-smoke`; absent otherwise.
                    if let Ok(img) = std::env::var("XTASK_QEMU_USB_STORAGE_IMG") {
                        args.extend_from_slice(&[
                            "-drive".into(),
                            format!("if=none,id=usbstick0,format=raw,file={img}"),
                            "-device".into(),
                            "usb-storage,bus=xhci0.0,drive=usbstick0".into(),
                        ]);
                    }
                    if gpu_backend != GpuBackend::Virgl {
                        args.extend_from_slice(&[
                            "-device".into(),
                            "bochs-display,id=bochs0".into(),
                        ]);
                    }
                    // Separate HDA and VirtIO audio sinks. Sharing one QEMU
                    // mixer lets an idle VirtIO voice stall HDA DMA after a
                    // VirtIO playback test, making audio tests order-dependent.
                    args.extend_from_slice(&[
                        "-audiodev".into(),
                        qemu_audio_device_arg("hda0"),
                        "-device".into(),
                        "intel-hda".into(),
                        "-device".into(),
                        "hda-duplex,audiodev=hda0".into(),
                    ]);
                }

                if virtio {
                    // A graphical virtio-only fixture must expose virtio-gpu
                    // as its sole display adapter. Leaving QEMU's default
                    // Bochs VGA attached gives KWin two DRM devices; on VirGL
                    // it can associate card0's render path with the 1234:1111
                    // fallback instead of 1af4:1050, and on 2D QEMU presents
                    // the legacy VGA text console rather than Plasma's
                    // virtio-gpu scanout. Full + 2D deliberately retains its
                    // legacy display fixture coverage.
                    if gpu_backend == GpuBackend::Virgl
                        || (matches!(profile, HwProfile::VirtioOnly) && display != "none")
                    {
                        args.extend_from_slice(&["-vga".into(), "none".into()]);
                    }
                    args.extend_from_slice(&[
                        "-drive".into(),
                        format!(
                            "if=none,id=vblk0,format=raw,file={}",
                            virtio_blk_image_path().display()
                        ),
                        "-device".into(),
                        "virtio-blk-pci,drive=vblk0,disable-legacy=on,disable-modern=off".into(),
                    ]);
                    // Optional host→guest port forward for the off-box
                    // network smoke: `XTASK_QEMU_HOSTFWD=tcp:127.0.0.1:H-:G`
                    // makes QEMU's user-mode backend forward host port H to
                    // guest port G so a host client can reach a guest server.
                    // `XTASK_QEMU_TAP=<ifname>` uses a real host tap backend
                    // instead of SLIRP — the host reaches the guest directly at
                    // its static IP (10.0.2.15), no hostfwd. Needs the tap
                    // pre-created + up (e.g. `ip tuntap add tap0 mode tap`,
                    // `ip addr add 10.0.2.2/24 dev tap0`, `ip link set tap0 up`).
                    // For NARF-over-real-NIC bring-up + perf free of the
                    // single-threaded-SLIRP confound (task #127).
                    // XTASK_QEMU_QUEUES=N (tap only) requests N virtio-net queue
                    // pairs (multi-queue / RSS). The tap must be created with
                    // the multi_queue flag (`ip tuntap add ... multi_queue`);
                    // the netdev gets `queues=N` and the device `mq=on` plus
                    // 2N+2 MSI-X vectors (2/pair + control + config).
                    // Bumped to ≥2 for a multi_queue tap (QEMU can't open
                    // it single-queue → silent no-serial boot failure).
                    let queues: usize = effective_qemu_queues();
                    let n0 = match std::env::var("XTASK_QEMU_TAP") {
                        Ok(tap) if !tap.is_empty() => {
                            let q = if queues > 1 {
                                format!(",queues={queues}")
                            } else {
                                String::new()
                            };
                            format!("tap,id=n0,ifname={tap},script=no,downscript=no{q}")
                        }
                        _ => match std::env::var("XTASK_QEMU_HOSTFWD") {
                            Ok(fwd) if !fwd.is_empty() => format!("user,id=n0,hostfwd={fwd}"),
                            _ => "user,id=n0".into(),
                        },
                    };
                    let dev = if queues > 1 {
                        format!(
                            "virtio-net-pci,netdev=n0,tx=timer,disable-legacy=on,disable-modern=off,mq=on,vectors={}",
                            2 * queues + 2
                        )
                    } else {
                        "virtio-net-pci,netdev=n0,tx=timer,disable-legacy=on,disable-modern=off"
                            .into()
                    };
                    args.extend_from_slice(&["-netdev".into(), n0, "-device".into(), dev]);
                    // Optional wire capture for debugging: `XTASK_QEMU_NETDUMP=<path>`
                    // pcaps every frame on netdev n0 (the hostfwd NIC).
                    if let Ok(path) = std::env::var("XTASK_QEMU_NETDUMP") {
                        if !path.is_empty() {
                            args.extend_from_slice(&[
                                "-object".into(),
                                format!("filter-dump,id=netdump0,netdev=n0,file={path}"),
                            ]);
                        }
                    }
                    args.extend_from_slice(&[
                        "-object".into(),
                        "rng-random,id=rng0,filename=/dev/urandom".into(),
                        "-device".into(),
                        "virtio-rng-pci,rng=rng0,disable-legacy=on,disable-modern=off".into(),
                    ]);
                    // virtio-balloon bring-up (feature negotiation +
                    // queue programming) SIGSEGVs some QEMU builds —
                    // notably the qemu-system-x86 packaged on GitHub
                    // Actions' ubuntu-latest — even though it works on
                    // current upstream/local QEMU. A guest cannot fix a
                    // host crash, so let CI opt the device out via
                    // XTASK_QEMU_NO_BALLOON; the balloon smokes then
                    // `Skip` (no device present) and init skips the
                    // probe. Local/dev runs keep it for live coverage.
                    if std::env::var_os("XTASK_QEMU_NO_BALLOON").is_none() {
                        args.extend_from_slice(&[
                            "-device".into(),
                            "virtio-balloon-pci,disable-legacy=on,disable-modern=off".into(),
                        ]);
                    }
                    // `XTASK_QEMU_NO_VIRTIO_INPUT=1` drops the virtio
                    // keyboard/tablet so QEMU routes input to the q35 i8042
                    // PS/2 kbd+mouse (which weston discovers via the udev DB).
                    if std::env::var_os("XTASK_QEMU_NO_VIRTIO_INPUT").is_none() {
                        args.extend_from_slice(&[
                            "-device".into(),
                            "virtio-keyboard-pci,disable-legacy=on,disable-modern=off".into(),
                        ]);
                        // Absolute-pointing tablet so /dev/input/event* covers
                        // EV_ABS (ABS_X/ABS_Y) alongside the keyboard's EV_KEY.
                        args.extend_from_slice(&[
                            "-device".into(),
                            "virtio-tablet-pci,disable-legacy=on,disable-modern=off".into(),
                        ]);
                    }
                    args.extend_from_slice(&["-device".into(), virtio_gpu_device_arg(gpu_backend)]);
                    args.extend_from_slice(&["-audiodev".into(), qemu_audio_device_arg("snd0")]);
                    args.extend_from_slice(&[
                        "-device".into(),
                        "virtio-sound-pci,audiodev=snd0,disable-legacy=on,disable-modern=off"
                            .into(),
                    ]);
                    // Last, so the devices above keep their slots.
                    args.extend(virtio_crypto_qemu_args(Arch::X86_64.qemu_bin()));
                }

                // Optional kernel cmdline (multiboot2 `-append`). Used to
                // pass runtime knobs the kernel parses from
                // `narf_boot::cmdline()` — e.g. `mt_echo_threads=N` for the
                // mt-echo benchmark — without rebuilding the kernel.
                let append_parts = [
                    std::env::var("XTASK_QEMU_APPEND").unwrap_or_default(),
                    extra_bootargs.to_string(),
                    btrfs_smoke_bootarg().to_string(),
                ];
                let append = qemu_append(&[
                    append_parts[0].clone(),
                    append_parts[1].clone(),
                    append_parts[2].clone(),
                    iommu_pt_bootarg(&append_parts, iommu.is_some()).to_string(),
                ])?;
                if !append.is_empty() {
                    args.push("-append".into());
                    args.push(append);
                }
                if let Some(ird) = TEST_INITRD.lock().ok().and_then(|g| g.clone()) {
                    // x86_64 needs no device-tree dance: the blob arrives as a
                    // multiboot2 module, which `bare_main` already stages.
                    args.push("-initrd".into());
                    args.push(ird.display().to_string());
                }
                args.push("-kernel".into());
                args.push(kernel);
                args
            }
            Arch::Aarch64 => {
                let mut args = vec![
                    "-machine".into(),
                    aarch64_virt_machine(aarch64_gic_version(), aarch64_acpi_off()),
                    "-cpu".into(),
                    "max".into(),
                    "-smp".into(),
                    aarch64_smp(),
                    "-m".into(),
                    // Same knob as the x86_64 arm: `NARF_QEMU_MEM_MB`
                    // (default 1024), capped by `aarch64_guest_mem_mb` at
                    // the 1 GiB the kernel's linear map covers. The hardcoded
                    // 512M starved the kernel-test suite — the frame pool
                    // drains cumulatively per group boot until alloc panics
                    // (#2278). The dumped DTB below describes the same size;
                    // without that the guest still saw 512 MiB.
                    format!("{}M", aarch64_guest_mem_mb()),
                    "-serial".into(),
                    "stdio".into(),
                    "-display".into(),
                    display.clone(),
                    "-no-reboot".into(),
                    "-semihosting".into(),
                ];

                // Same diagnostic escape hatch the x86_64 arm has: append
                // arbitrary QEMU args, whitespace-separated. Notably
                // `NARF_QEMU_EXTRA="-device virtio-rng-device"` populates one
                // of the `virt` machine's virtio-mmio transports, which exist
                // in the DTB but sit empty by default — the only way to
                // exercise `VirtioMmioDevice::probe`, since every virtio
                // device in the standard flavours arrives over PCI instead.
                if let Ok(extra) = std::env::var("NARF_QEMU_EXTRA") {
                    for tok in extra.split_whitespace() {
                        args.push(tok.to_string());
                    }
                }

                let virtio = matches!(profile, HwProfile::Full | HwProfile::VirtioOnly);
                let legacy = matches!(profile, HwProfile::Full | HwProfile::LegacyOnly);

                if legacy {
                    args.extend_from_slice(&[
                        "-drive".into(),
                        format!(
                            "if=none,id=nvm0,format=raw,file={}",
                            nvme_image_path().display()
                        ),
                        "-device".into(),
                        "nvme,drive=nvm0,serial=narf".into(),
                    ]);
                    args.extend(second_nvme_qemu_args());
                    let n1 = legacy_qemu_netdev(profile);
                    // The legacy NIC model (`e1000` by default, `igb`
                    // under `XTASK_QEMU_IGB=1` — QEMU's 82576, 0x10C9 —
                    // so the advanced-descriptor igb driver can be
                    // exercised on the same `n1` backend; the emulated
                    // 82576 drives the identical datapath as the i210).
                    // `XTASK_QEMU_VMXNET3=1` swaps it for QEMU's
                    // `vmxnet3` (0x07B0) instead, so the vmxnet3
                    // datapath + publication smoke runs on the same
                    // backend.
                    // [`legacy_nic_model`] is the single source of truth:
                    // the second NIC below always matches it.
                    let legacy_nic_dev = format!("{},netdev=n1", legacy_nic_model());
                    args.extend_from_slice(&[
                        "-netdev".into(),
                        n1,
                        "-device".into(),
                        legacy_nic_dev,
                    ]);
                    // A second NIC of the same model on its own netdev
                    // `n2` (issue #1632); see [`second_legacy_nic_qemu_args`].
                    args.extend(second_legacy_nic_qemu_args());
                }

                if virtio {
                    args.extend_from_slice(&[
                        "-drive".into(),
                        format!(
                            "if=none,id=vblk0,format=raw,file={}",
                            virtio_blk_image_path().display()
                        ),
                        "-device".into(),
                        "virtio-blk-pci,drive=vblk0,disable-legacy=on,disable-modern=off".into(),
                    ]);
                    // Optional host→guest port forward for the off-box
                    // network smoke: `XTASK_QEMU_HOSTFWD=tcp:127.0.0.1:H-:G`
                    // makes QEMU's user-mode backend forward host port H to
                    // guest port G so a host client can reach a guest server.
                    // `XTASK_QEMU_TAP=<ifname>` uses a real host tap backend
                    // instead of SLIRP — the host reaches the guest directly at
                    // its static IP (10.0.2.15), no hostfwd. Needs the tap
                    // pre-created + up (e.g. `ip tuntap add tap0 mode tap`,
                    // `ip addr add 10.0.2.2/24 dev tap0`, `ip link set tap0 up`).
                    // For NARF-over-real-NIC bring-up + perf free of the
                    // single-threaded-SLIRP confound (task #127).
                    // XTASK_QEMU_QUEUES=N (tap only) requests N virtio-net queue
                    // pairs (multi-queue / RSS). The tap must be created with
                    // the multi_queue flag (`ip tuntap add ... multi_queue`);
                    // the netdev gets `queues=N` and the device `mq=on` plus
                    // 2N+2 MSI-X vectors (2/pair + control + config).
                    // Bumped to ≥2 for a multi_queue tap (QEMU can't open
                    // it single-queue → silent no-serial boot failure).
                    let queues: usize = effective_qemu_queues();
                    let n0 = match std::env::var("XTASK_QEMU_TAP") {
                        Ok(tap) if !tap.is_empty() => {
                            let q = if queues > 1 {
                                format!(",queues={queues}")
                            } else {
                                String::new()
                            };
                            format!("tap,id=n0,ifname={tap},script=no,downscript=no{q}")
                        }
                        _ => match std::env::var("XTASK_QEMU_HOSTFWD") {
                            Ok(fwd) if !fwd.is_empty() => format!("user,id=n0,hostfwd={fwd}"),
                            _ => "user,id=n0".into(),
                        },
                    };
                    let dev = if queues > 1 {
                        format!(
                            "virtio-net-pci,netdev=n0,tx=timer,disable-legacy=on,disable-modern=off,mq=on,vectors={}",
                            2 * queues + 2
                        )
                    } else {
                        "virtio-net-pci,netdev=n0,tx=timer,disable-legacy=on,disable-modern=off"
                            .into()
                    };
                    args.extend_from_slice(&["-netdev".into(), n0, "-device".into(), dev]);
                    // Optional wire capture for debugging: `XTASK_QEMU_NETDUMP=<path>`
                    // pcaps every frame on netdev n0 (the hostfwd NIC).
                    if let Ok(path) = std::env::var("XTASK_QEMU_NETDUMP") {
                        if !path.is_empty() {
                            args.extend_from_slice(&[
                                "-object".into(),
                                format!("filter-dump,id=netdump0,netdev=n0,file={path}"),
                            ]);
                        }
                    }
                    args.extend_from_slice(&[
                        "-object".into(),
                        "rng-random,id=rng0,filename=/dev/urandom".into(),
                        "-device".into(),
                        "virtio-rng-pci,rng=rng0,disable-legacy=on,disable-modern=off".into(),
                    ]);
                    // virtio-balloon bring-up (feature negotiation +
                    // queue programming) SIGSEGVs some QEMU builds —
                    // notably the qemu-system-x86 packaged on GitHub
                    // Actions' ubuntu-latest — even though it works on
                    // current upstream/local QEMU. A guest cannot fix a
                    // host crash, so let CI opt the device out via
                    // XTASK_QEMU_NO_BALLOON; the balloon smokes then
                    // `Skip` (no device present) and init skips the
                    // probe. Local/dev runs keep it for live coverage.
                    if std::env::var_os("XTASK_QEMU_NO_BALLOON").is_none() {
                        args.extend_from_slice(&[
                            "-device".into(),
                            "virtio-balloon-pci,disable-legacy=on,disable-modern=off".into(),
                        ]);
                    }
                    // `XTASK_QEMU_NO_VIRTIO_INPUT=1` drops the virtio
                    // keyboard/tablet so QEMU routes input to the q35 i8042
                    // PS/2 kbd+mouse (which weston discovers via the udev DB).
                    if std::env::var_os("XTASK_QEMU_NO_VIRTIO_INPUT").is_none() {
                        args.extend_from_slice(&[
                            "-device".into(),
                            "virtio-keyboard-pci,disable-legacy=on,disable-modern=off".into(),
                        ]);
                        // Absolute-pointing tablet so /dev/input/event* covers
                        // EV_ABS (ABS_X/ABS_Y) alongside the keyboard's EV_KEY.
                        args.extend_from_slice(&[
                            "-device".into(),
                            "virtio-tablet-pci,disable-legacy=on,disable-modern=off".into(),
                        ]);
                    }
                    args.extend_from_slice(&["-device".into(), virtio_gpu_device_arg(gpu_backend)]);
                    args.extend_from_slice(&["-audiodev".into(), qemu_audio_device_arg("snd0")]);
                    args.extend_from_slice(&[
                        "-device".into(),
                        "virtio-sound-pci,audiodev=snd0,disable-legacy=on,disable-modern=off"
                            .into(),
                    ]);
                    // Last, so the devices above keep their slots.
                    args.extend(virtio_crypto_qemu_args(Arch::Aarch64.qemu_bin()));
                }

                // The kernel command line reaches aarch64 through the DEVICE
                // TREE, not through `-append`. This arm hands the blob over
                // with a generic `loader` device — opaque bytes at a fixed
                // address — and QEMU only injects `-append` into a device tree
                // it builds itself or receives via `-dtb`. So `-append` alone
                // was silently dropped here and `narf_boot::cmdline()` read
                // empty on this arch.
                //
                // `qemu_virt_dtb_path_with_cmdline` therefore bakes the string
                // into `/chosen/bootargs` when it generates the blob, which is
                // where `boot/src/aarch64` already parses it from.
                let append_parts = [
                    std::env::var("XTASK_QEMU_APPEND").unwrap_or_default(),
                    extra_bootargs.to_string(),
                    btrfs_smoke_bootarg().to_string(),
                ];
                // No SMMU on the `virt` machine as configured here:
                // the harness opts into identity DMA by name.
                let append = qemu_append(&[
                    append_parts[0].clone(),
                    append_parts[1].clone(),
                    append_parts[2].clone(),
                    iommu_pt_bootarg(&append_parts, false).to_string(),
                ])?;
                let initrd = TEST_INITRD.lock().ok().and_then(|g| g.clone());
                let template = qemu_virt_dtb_path_with_cmdline(&append, initrd.as_deref());
                // The DTB sits immediately above the kernel image's
                // PT_LOAD/BSS extents (`dtb_load_addr`): the kernel has
                // grown past the old fixed address (0x4f000000), so a
                // fixed DTB overlaps the kernel's segment 3 and QEMU
                // refuses to start. The guest finds the DTB by scanning
                // low RAM for the FDT magic, so the address is dynamic.
                // The initrd goes above the DTB's 1 MiB reservation.
                let dtb_load = aarch64_initrd::dtb_load_addr(kernel_path)?;
                let (dtb, initrd_addr) = if let Some(ird) = initrd.as_deref() {
                    let (path, address) =
                        aarch64_initrd::place(kernel_path, &template, ird, dtb_load)?;
                    (path, Some(address))
                } else {
                    (template, None)
                };
                args.extend_from_slice(&[
                    "-device".into(),
                    format!(
                        "loader,file={},addr={:#x},force-raw=on",
                        dtb.display(),
                        dtb_load
                    ),
                ]);

                // The Rust placement helper checks the real ELF's PT_LOAD
                // memory extents, including BSS, then updates both chosen
                // properties. The loader uses that exact validated address.
                if let (Some(ird), Some(addr)) = (initrd.as_deref(), initrd_addr) {
                    args.extend_from_slice(&[
                        "-device".into(),
                        format!(
                            "loader,file={},addr={:#x},force-raw=on",
                            ird.display(),
                            addr
                        ),
                    ]);
                }

                // Passed as well, harmlessly: it is what a `-dtb`-style boot
                // would use, and keeping it means a future switch away from the
                // generic loader needs no change here. The DTB above is the
                // transport that actually works today.
                if !append.is_empty() {
                    args.push("-append".into());
                    args.push(append);
                }
                args.push("-kernel".into());
                args.push(kernel);
                args
            }
        })
    }
}

/// Initramfs to hand the guest, if any.
///
/// A static for the same reason `KERNEL_TEST_DISK` is one: `qemu_args`
/// resolves it in-process, and on aarch64 it has to reach the device-tree
/// generation — the guest finds its initramfs through `/chosen`, so the DTB
/// must declare where the blob lands before the args naming that blob exist.
static TEST_INITRD: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Path to a cached QEMU `virt` device tree, optionally carrying a kernel
/// command line in `/chosen/bootargs`.
///
/// The aarch64 boot path hands the kernel this blob via
/// `-device loader,file=...,force-raw=on` — i.e. as opaque bytes at a fixed
/// address. QEMU only injects `-append` into a device tree it *builds* (or one
/// given via `-dtb`), so with a generic-loader blob the command line was
/// silently dropped and `narf_boot::cmdline()` read empty on aarch64. The
/// visible symptom was `cargo narf test test --subsystem <name>` filtering nothing
/// there: the kernel never saw `test_subsystem=`, took `run_all_and_exit()`,
/// ran the whole suite, and still reported success.
///
/// Fixed by letting QEMU do the work it is already doing — the blob is produced
/// by `-machine ...,dumpdtb=`, so passing `-append` to *that* invocation makes
/// QEMU write `/chosen/bootargs` into the dump. Blobs are cached per command
/// line (hashed into the filename) because the cmdline varies per run and a
/// single cached path would serve a stale one.
fn qemu_virt_dtb_path_with_cmdline(cmdline: &str, initrd: Option<&Path>) -> PathBuf {
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    // Distinct file per command line. An empty cmdline keeps the historical
    // name so existing callers and any cached artifact stay valid.
    // The initramfs is part of the key: QEMU writes `linux,initrd-end` from
    // the blob's SIZE, so two runs with different modules must not share a
    // cached tree that points at the wrong end address.
    let initrd_len = initrd
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    // GICv2 trees get their own names: the dumped tree describes the
    // interrupt controller, so a v3 blob must never be loaded into a v2
    // machine (or vice versa). v3 keeps the historical names.
    let gic = match (aarch64_gic_version(), aarch64_acpi_off()) {
        ("2", true) => "-gicv2-acpioff",
        ("2", false) => "-gicv2",
        (_, true) => "-acpioff",
        _ => "",
    };
    // The dumped tree's /memory node is the guest's RAM size, so the size is
    // part of the name too; 512 MiB keeps the historical names.
    let mem_mb = aarch64_guest_mem_mb();
    let mem = if mem_mb == 512 {
        String::new()
    } else {
        format!("-{mem_mb}M")
    };
    // So is the vCPU count (`/cpus`); the default 2 keeps the old names.
    let smp = aarch64_smp();
    let mem = if smp == "2" {
        mem
    } else {
        let tag: String = smp
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("{mem}-smp{tag}")
    };
    let path = if cmdline.is_empty() && initrd_len == 0 {
        root.join("target").join(format!("qemu-virt{gic}{mem}.dtb"))
    } else {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in cmdline.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        for b in initrd_len.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        root.join("target")
            .join(format!("qemu-virt{gic}{mem}-{h:016x}.dtb"))
    };
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = Command::new("qemu-system-aarch64")
            .arg("-machine")
            .arg(format!(
                "{},dumpdtb={}",
                aarch64_virt_machine(aarch64_gic_version(), aarch64_acpi_off()),
                path.display()
            ))
            .args(if cmdline.is_empty() && initrd.is_none() {
                // `-append ""` is not the same as omitting it: QEMU still
                // creates an empty `/chosen/bootargs`, which is harmless but
                // makes the two cache entries differ for no reason.
                Vec::new()
            } else {
                // `-kernel` is required, not incidental: QEMU refuses with
                // "-append only allowed with -kernel option", so without one
                // the dump never runs and the loader below points at a file
                // that does not exist.
                //
                // It must NOT be the real kernel. `dumpdtb` does not exit
                // early enough to skip image loading, and handing QEMU the
                // 231 MB narf-frame ELF makes it **segfault** (exit 139) — the
                // dump silently never happens, which is exactly how this looked
                // the first time. A 4 KiB zero-filled raw image is accepted as
                // a bare aarch64 boot image, produces the same device tree, and
                // costs nothing. (An ELF stub is rejected outright with
                // "image is from incompatible architecture".)
                let stub = root.join("target").join("dtb-append-stub.img");
                if !stub.exists() {
                    let _ = std::fs::write(&stub, [0u8; 4096]);
                }
                let mut v = vec!["-kernel".to_string(), stub.display().to_string()];
                if !cmdline.is_empty() {
                    v.push("-append".to_string());
                    v.push(cmdline.to_string());
                }
                // Passing the real initramfs here is what makes QEMU write
                // `/chosen/linux,initrd-{start,end}` into the dumped tree.
                // The guest reads the chosen start/end properties; the generic
                // loader and native placement helper agree on one address,
                // initially chosen by QEMU. The Rust placement helper later
                // moves it above the real ELF memory extent when necessary.
                if let Some(ird) = initrd {
                    v.push("-initrd".to_string());
                    v.push(ird.display().to_string());
                }
                v
            })
            .arg("-cpu")
            .arg("max")
            .arg("-smp")
            .arg(&smp)
            .arg("-m")
            .arg(format!("{mem_mb}M"))
            .arg("-display")
            .arg("none")
            .arg("-no-reboot")
            .arg("-drive")
            .arg(format!(
                "if=none,id=nvm0,format=raw,file={}",
                nvme_image_path().display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvm0,serial=narf")
            .arg("-drive")
            .arg(format!(
                "if=none,id=vblk0,format=raw,file={}",
                virtio_blk_image_path().display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=vblk0")
            .arg("-netdev")
            .arg("user,id=n0")
            .arg("-device")
            .arg("virtio-net-pci,netdev=n0,tx=timer")
            .arg("-netdev")
            .arg("user,id=n1")
            .arg("-device")
            .arg("e1000,netdev=n1")
            .arg("-object")
            .arg("rng-random,id=rng0,filename=/dev/urandom")
            .arg("-device")
            .arg("virtio-rng-pci,rng=rng0")
            .status();
    }
    path
}

/// `NARF_QEMU_IOMMU=intel|amd`: boot the x86_64 guest behind an emulated
/// VT-d or AMD-Vi with interrupt remapping and x2APIC destinations, which
/// the kernel turns on (and devices interrupt through). Both need the
/// split irqchip (IOAPIC in QEMU, LAPIC in KVM). AMD-Vi also needs
/// `dma-remap=on`: without it QEMU 10.2 does not translate emulated devices'
/// DMA through the page tables, so a DMA fault can never be provoked. Unset
/// or empty: no IOMMU. Any other value is rejected loudly rather than
/// silently ignored.
fn x86_qemu_iommu() -> Option<&'static str> {
    match std::env::var("NARF_QEMU_IOMMU").ok()?.trim() {
        "" => None,
        "intel" => Some("intel-iommu,intremap=on,eim=on"),
        "amd" => Some("amd-iommu,intremap=on,xtsup=on,dma-remap=on"),
        other => panic!("NARF_QEMU_IOMMU={other}: expected `intel` or `amd`"),
    }
}

/// DMA entry is fail-closed in the kernel: translated by default,
/// `Blocked` when no IOMMU backend comes up, identity only under
/// the explicit `iommu=pt` opt-in. A QEMU guest with no emulated
/// IOMMU (the default x86_64 boot, every aarch64 `virt` boot here)
/// therefore gets the opt-in from the harness, by name, in the
/// boot log — unless the caller already pinned an IOMMU policy
/// token, which is never overridden (a caller asking for
/// translation on a no-IOMMU guest gets the fail-closed boot they
/// asked to see).
fn iommu_pt_bootarg(parts: &[String], emulated_iommu: bool) -> &'static str {
    if emulated_iommu {
        return "";
    }
    let pinned = parts
        .iter()
        .flat_map(|p| p.split_whitespace())
        .any(|t| t.starts_with("iommu=") || t.starts_with("iommu.passthrough="));
    if pinned {
        ""
    } else {
        "iommu=pt"
    }
}

/// `-smp` for the aarch64 kernel-test `virt` boot and its DTB dump, whose
/// `/cpus` must describe the same CPUs: `NARF_QEMU_SMP` verbatim (as on
/// x86_64), else 2. More than 8 CPUs needs GICv3 (the default); QEMU's
/// virt board takes up to 512 with it.
fn aarch64_smp() -> String {
    std::env::var("NARF_QEMU_SMP")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "2".into())
}

/// GIC architecture version for every aarch64 QEMU `virt` invocation
/// (kernel boot, DTB dump, UEFI boot). Default `3`; `NARF_GIC_VERSION=2`
/// boots the GICv2 backend (`interrupts::aarch64::gic`), which is how the
/// GICv2 path real Qualcomm IPQ SoCs take is exercised under QEMU. Any
/// other value is rejected loudly rather than silently testing v3.
fn aarch64_gic_version() -> &'static str {
    match std::env::var("NARF_GIC_VERSION").as_deref() {
        Err(_) | Ok("") | Ok("3") => "3",
        Ok("2") => "2",
        Ok(other) => panic!("NARF_GIC_VERSION={other:?}: expected 2 or 3"),
    }
}

/// `NARF_QEMU_ACPI_OFF=1`: boot QEMU `virt` with `acpi=off`, so the
/// guest sees no ACPI tables and must enumerate from the Devicetree
/// alone (issue #1048's programme endpoint). The dumped DTB is
/// generated under the same machine string, so the tree the guest
/// receives is the ACPI-absent one, not a cached ACPI-on tree.
fn aarch64_acpi_off() -> bool {
    matches!(
        std::env::var("NARF_QEMU_ACPI_OFF").as_deref(),
        Ok("1") | Ok("true")
    )
}

/// The aarch64 QEMU `virt` machine string, shared by the kernel boot
/// and the DTB dump so both describe the same machine.
fn aarch64_virt_machine(gic_version: &str, acpi_off: bool) -> String {
    format!(
        "virt,gic-version={gic_version},mte=on,highmem-ecam=off{}",
        if acpi_off { ",acpi=off" } else { "" }
    )
}

/// The plain device tree, with no kernel command line.
fn qemu_virt_dtb_path() -> PathBuf {
    qemu_virt_dtb_path_with_cmdline("", None)
}

fn ahci_image_path() -> PathBuf {
    // `NARF_SATA_IMG` puts the SATA disk somewhere else, so that two QEMUs in
    // one worktree do not both open (and lock) the same file. Created like
    // the default when absent.
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    let path = std::env::var_os("NARF_SATA_IMG")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target").join("narf-sata.img"));
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut buf = vec![0u8; 1024 * 1024];
        for (i, b) in buf.iter_mut().enumerate().take(512usize) {
            *b = (i as u8).wrapping_mul(0x6D) ^ 0x42;
        }
        let _ = std::fs::write(&path, &buf);
    }
    path
}

/// Set true by the kernel-test runner (`run_cmd_inner` when the build carries
/// the `kernel-test` feature). When set, `virtio_blk_image_path` returns the
/// dedicated test disk (`narf-vblk-test.img`) instead of the Alpine-rootfs
/// path (`narf-vblk.img`), so the two consumers never clobber each other:
/// the kernel-test wants a tiny ext2 placeholder with the 0x97 LBA-0 pattern
/// (and NOT a full rootfs, so it isn't auto-root-mounted at `/`), while
/// musl-demo/stress-ng/oci want the real Alpine rootfs.
static KERNEL_TEST_DISK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Dedicated kernel-test disk: a minimal ext2 + 0x97 sector-0 pattern, kept
/// at its own path so the Alpine rootfs at `narf-vblk.img` is never touched.
/// Idempotent (regenerated when the bytes differ) — safe because nothing else
/// uses this path.
fn virtio_blk_test_image_path() -> PathBuf {
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    let path = root.join("target").join("narf-vblk-test.img");
    let img = build_ext2_disk_image(b"hello.txt", b"hello from disk\n");
    let stale = std::fs::read(&path).map(|b| b != img).unwrap_or(true);
    if stale {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, &img);
    }
    path
}

fn virtio_blk_image_path() -> PathBuf {
    if KERNEL_TEST_DISK.load(std::sync::atomic::Ordering::Relaxed) {
        return virtio_blk_test_image_path();
    }
    // `NARF_VBLK_IMG` selects an alternate rootfs disk verbatim — the
    // Alpine image at `narf-vblk.img` is the default, but a distro
    // bring-up (e.g. `target/narf-fedora-vblk.img`, built by
    // `REGEN_fedora_kde_rootfs.sh`) wants its own disk without
    // displacing the one every musl-demo / redis / oci case reads.
    // Must already exist; we never synthesize an override path.
    if let Some(p) = std::env::var_os("NARF_VBLK_IMG") {
        return PathBuf::from(p);
    }
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    let path = root.join("target").join("narf-vblk.img");
    // CREATE-ONLY — do NOT overwrite an existing image. This path is shared:
    // `REGEN_alpine_rootfs.sh` builds the real ~28 MiB Alpine rootfs here for
    // the musl-demo / stress-ng / oci chroot tests, and cargo narf "uses it
    // verbatim when it already exists". Only when it's ABSENT do we drop a
    // minimal ext2 placeholder containing `/hello.txt` (so the boot's
    // `mnt-mount-ext2` initcall has something to mount at /mnt, plus a seeded
    // `(i*0x97)&0xFF` pattern at LBA 0 for the kernel-test raw-sector smokes).
    // An always-regenerate variant clobbers the Alpine rootfs on every
    // kernel-test run and breaks musl-demo.
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let img = build_ext2_disk_image(b"hello.txt", b"hello from disk\n");
        let _ = std::fs::write(&path, &img);
    }
    path
}

/// Build a minimal single-group ext2 image. 1 KiB blocks, 64 blocks
/// total (64 KiB), one regular file at root. Layout mirrors the test
/// fixture in drivers/fs/ext2/src/tests.rs::build_ext2_image so it
/// rides the same mount + read paths.
fn build_ext2_disk_image(file_name: &[u8], file_data: &[u8]) -> Vec<u8> {
    const BS: usize = 1024;
    const TOTAL_BLOCKS: u32 = 64;
    const INODES_PER_GROUP: u32 = 32;
    const INODE_SIZE: u16 = 128;
    const BLOCKS_PER_GROUP: u32 = 64;
    const FT_DIR: u8 = 2;
    const FT_REG: u8 = 1;

    let mut img = vec![0u8; BS * TOTAL_BLOCKS as usize];

    fn put_u16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    // Superblock at byte 1024.
    {
        let sb = &mut img[1024..2048];
        put_u32(sb, 0, INODES_PER_GROUP);
        put_u32(sb, 4, TOTAL_BLOCKS);
        put_u32(sb, 20, 1); // s_first_data_block
        put_u32(sb, 24, 0); // s_log_block_size → 1024
        put_u32(sb, 32, BLOCKS_PER_GROUP);
        put_u32(sb, 40, INODES_PER_GROUP);
        put_u16(sb, 56, 0xEF53);
        put_u32(sb, 76, 1); // s_rev_level
        put_u16(sb, 88, INODE_SIZE);
    }

    // Block group descriptor at block 2.
    let gdt_off = 2 * BS;
    put_u32(&mut img, gdt_off, 3); // bg_block_bitmap
    put_u32(&mut img, gdt_off + 4, 4); // bg_inode_bitmap
    put_u32(&mut img, gdt_off + 8, 5); // bg_inode_table
    put_u16(&mut img, gdt_off + 12, 0);
    put_u16(&mut img, gdt_off + 14, 0);
    put_u16(&mut img, gdt_off + 16, 1);

    // Block bitmap (block 3): mark blocks 0..=10 used.
    let bm_off = 3 * BS;
    img[bm_off] = 0xFF;
    img[bm_off + 1] = 0x07;

    // Inode bitmap (block 4): inodes 1, 2, 12 used.
    let ibm_off = 4 * BS;
    img[ibm_off] = 0b0000_0011;
    img[ibm_off + 1] = 0b0000_1000;

    // Inode table (blocks 5..=8).
    let itab_off = 5 * BS;

    // Root inode (#2) at table index 1.
    let root_off = itab_off + INODE_SIZE as usize;
    put_u16(&mut img, root_off, 0x4000 | 0o755);
    put_u32(&mut img, root_off + 4, BS as u32);
    put_u32(&mut img, root_off + 28, (BS / 512) as u32);
    put_u32(&mut img, root_off + 40, 9);

    // File inode (#12) at table index 11.
    let file_off = itab_off + 11 * INODE_SIZE as usize;
    put_u16(&mut img, file_off, 0x8000 | 0o644);
    put_u32(&mut img, file_off + 4, file_data.len() as u32);
    put_u32(
        &mut img,
        file_off + 28,
        file_data.len().div_ceil(512) as u32,
    );
    if !file_data.is_empty() {
        put_u32(&mut img, file_off + 40, 10);
    }

    // Root directory data block (9).
    let root_data = 9 * BS;
    let mut cursor = 0usize;
    // "." → 2
    {
        let off = root_data + cursor;
        put_u32(&mut img, off, 2);
        put_u16(&mut img, off + 4, 12);
        img[off + 6] = 1;
        img[off + 7] = FT_DIR;
        img[off + 8] = b'.';
        cursor += 12;
    }
    // ".." → 2
    {
        let off = root_data + cursor;
        put_u32(&mut img, off, 2);
        put_u16(&mut img, off + 4, 12);
        img[off + 6] = 2;
        img[off + 7] = FT_DIR;
        img[off + 8] = b'.';
        img[off + 9] = b'.';
        cursor += 12;
    }
    // file → 12, fills rest of block.
    {
        let off = root_data + cursor;
        let remaining = BS - cursor;
        put_u32(&mut img, off, 12);
        put_u16(&mut img, off + 4, remaining as u16);
        img[off + 6] = file_name.len() as u8;
        img[off + 7] = FT_REG;
        img[off + 8..off + 8 + file_name.len()].copy_from_slice(file_name);
    }

    // File data block (10).
    if !file_data.is_empty() {
        let data_off = 10 * BS;
        img[data_off..data_off + file_data.len()].copy_from_slice(file_data);
    }

    // Seed sector 0 (bytes 0..512) with the virtio-blk read-pattern the
    // driver smoke tests assert: byte i == (i * 0x97) mod 256. This is
    // ext2 boot-block padding (the superblock starts at byte 1024), so
    // it doesn't disturb the filesystem the /mnt mount reads — it just
    // gives the raw-sector-read tests a known pattern at LBA 0.
    for (i, b) in img[0..512].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x97);
    }

    img
}

/// Reconstruct a full disk image from a committed `NARFBTR1` sparse fixture
/// (see `drivers/fs/btrfs/testdata/regen_fixture.sh`). The output is written as
/// a sparse file (holes read as zeros), so a 128 MiB logical image costs only
/// its non-zero payload on disk. Idempotent: skips when the target already has
/// the right length. No external tools — CI-safe.
fn reconstruct_sparse_fixture(sparse_rel: &str, out: &Path) {
    use std::io::{Seek, SeekFrom, Write};
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    let sparse = match std::fs::read(root.join(sparse_rel)) {
        Ok(b) => b,
        Err(_) => return,
    };
    if sparse.len() < 20 || &sparse[0..8] != b"NARFBTR1" {
        return;
    }
    let total = u64::from_le_bytes(sparse[8..16].try_into().unwrap());
    // Always rebuild to a pristine image: the btrfs boot smoke *mutates* this
    // disk (write + create/unlink), so a size check can't tell a clean fixture
    // from an already-modified one. Reconstruction is cheap (a ~110 KiB sparse
    // payload into a sparse-backed 16 MiB file).
    if let Some(parent) = out.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(mut f) = std::fs::File::create(out) else {
        return;
    };
    let _ = f.set_len(total);
    let n_runs = u32::from_le_bytes(sparse[16..20].try_into().unwrap()) as usize;
    let mut p = 20usize;
    for _ in 0..n_runs {
        let off = u64::from_le_bytes(sparse[p..p + 8].try_into().unwrap());
        let len = u64::from_le_bytes(sparse[p + 8..p + 16].try_into().unwrap()) as usize;
        p += 16;
        if f.seek(SeekFrom::Start(off)).is_ok() {
            let _ = f.write_all(&sparse[p..p + len]);
        }
        p += len;
    }
}

/// After a kernel-test run, verify that the btrfs image NARF wrote to on nvme0
/// (via the boot-time `btrfs-write-smoke`) is still consistent by running host
/// `btrfs check`. This turns the NARF↔Linux write-interop guarantee into a
/// CI-enforced invariant. Best-effort: skips when the image is absent (no
/// kernel-test disk) or `btrfs-progs` is not installed; fails when a present
/// `btrfs check` reports errors.
fn verify_btrfs_write_interop() -> Result<()> {
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    // The boot-smoke phase's image, then the one the kernel-test phase wrote.
    for name in ["narf-nvme-btrfs.img", "narf-nvme-btrfs-kernel-test.img"] {
        verify_btrfs_image(&root.join("target").join(name))?;
    }
    Ok(())
}

fn verify_btrfs_image(img: &Path) -> Result<()> {
    if !img.exists() {
        return Ok(());
    }
    if std::process::Command::new("btrfs")
        .arg("--version")
        .output()
        .is_err()
    {
        println!("cargo narf: skipping btrfs write-interop check (btrfs-progs not found)");
        return Ok(());
    }
    println!(
        "cargo narf: verifying NARF-written btrfs image {} with `btrfs check`...",
        img.display()
    );
    let out = std::process::Command::new("btrfs")
        .arg("check")
        .arg(img)
        .output()
        .context("failed to run `btrfs check`")?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() && combined.contains("no error found") {
        println!("cargo narf: btrfs write-interop OK — NARF-written image is `btrfs check` clean");
        verify_btrfs_block_group_tree(img)
    } else {
        eprintln!("{combined}");
        bail!("`btrfs check` reported errors on the NARF-written image (write-interop regression)");
    }
}

/// On a BLOCK_GROUP_TREE image, cross-check with btrfs-progs that every chunk
/// has its BLOCK_GROUP_ITEM in tree 11 and the extent tree holds none.
/// No-op for images without the feature.
fn verify_btrfs_block_group_tree(img: &Path) -> Result<()> {
    let dump = |args: &[&str]| -> Result<String> {
        let out = std::process::Command::new("btrfs")
            .args(["inspect-internal"])
            .args(args)
            .arg(img)
            .output()
            .context("failed to run `btrfs inspect-internal`")?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let sb = dump(&["dump-super"])?;
    let compat_ro = sb
        .lines()
        .find_map(|line| line.strip_prefix("compat_ro_flags"))
        .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    if compat_ro & (1 << 3) == 0 {
        return Ok(());
    }
    let count = |text: &str, needle: &str| text.matches(needle).count();
    let bgt = dump(&["dump-tree", "-t", "11"])?;
    let chunks = dump(&["dump-tree", "-t", "3"])?;
    let extent = dump(&["dump-tree", "-t", "2"])?;
    let (bg_items, chunk_items) = (
        count(&bgt, "BLOCK_GROUP_ITEM"),
        count(&chunks, "CHUNK_ITEM"),
    );
    if bg_items == 0 || bg_items != chunk_items || count(&extent, "BLOCK_GROUP_ITEM") != 0 {
        eprintln!("{bgt}");
        bail!(
            "block-group tree mismatch: {bg_items} BLOCK_GROUP_ITEMs in tree 11, \
             {chunk_items} chunks, extent tree must hold none"
        );
    }
    println!(
        "cargo narf: block-group tree OK — {bg_items} block groups in tree 11 match the chunk tree"
    );
    Ok(())
}

/// The kernel's btrfs read/write smokes mutate whichever btrfs volume they
/// find, so they run only with `narf.btrfs_smoke`, which cargo narf passes solely
/// when it serves its own disposable `narf-nvme-btrfs.img` on nvme0.
fn btrfs_smoke_bootarg() -> &'static str {
    // A caller-supplied image (`XTASK_BTRFS_NVME_IMAGE`) is not xtask's
    // disposable fixture: the boot-time read/write smokes stay off it.
    if std::env::var_os("XTASK_BTRFS_NVME_IMAGE").is_some() {
        return "";
    }
    if KERNEL_TEST_DISK.load(std::sync::atomic::Ordering::Relaxed) {
        "narf.btrfs_smoke"
    } else {
        ""
    }
}

fn nvme_image_path() -> PathBuf {
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    // During a kernel-test run, serve a real laptop-style btrfs image on nvme0
    // so the boot-time `btrfs-disk-smoke` initcall exercises the driver against
    // real (QEMU NVMe) hardware. Nothing consumes nvme0's content otherwise.
    if KERNEL_TEST_DISK.load(std::sync::atomic::Ordering::Relaxed) {
        let path = root.join("target").join("narf-nvme-btrfs.img");
        // A 96 MiB btrfs image with a free-space tree (`space_cache=v2`), a second
        // superblock copy (the 64 MiB mirror), AND a deliberately-fragmented data
        // block group whose free space is tracked with a `FREE_SPACE_BITMAP`. So
        // the boot-time btrfs read/write smokes exercise the driver across the
        // board — free-space-tree maintenance in both extent and bitmap form,
        // chunk growth, and updating every superblock mirror in lockstep — on real
        // NVMe hardware, and the written image stays mountable + `btrfs check`-clean
        // for a real Linux kernel. Verify manually with `mount -o loop` + `btrfs
        // check`.
        //
        // `XTASK_BTRFS_NVME_FIXTURE=bgt` serves the block-group-tree fixture
        // instead (the host CachyOS root's feature set: compat_ro 0xb,
        // non-mixed 4K/16K, zstd, @-subvolumes), so the same write smoke and
        // `btrfs check` postflight cover BLOCK_GROUP_TREE writes.
        // `XTASK_BTRFS_NVME_IMAGE=<file>` serves a sparse copy of a raw
        // btrfs image instead (a large real-world tree, e.g. the CachyOS
        // root partition); the original is never written.
        if let Some(src) = std::env::var_os("XTASK_BTRFS_NVME_IMAGE") {
            let _ = std::fs::remove_file(&path);
            let _ = std::process::Command::new("cp")
                .args(["--reflink=auto", "--sparse=always"])
                .arg(&src)
                .arg(&path)
                .status();
            return path;
        }
        let fixture = match std::env::var("XTASK_BTRFS_NVME_FIXTURE").as_deref() {
            Ok("bgt") => "drivers/fs/btrfs/testdata/fixture-bgt.img.sparse",
            _ => "drivers/fs/btrfs/testdata/fixture-bitmap.img.sparse",
        };
        reconstruct_sparse_fixture(fixture, &path);
        return path;
    }
    // `NARF_NVME_IMG` selects an alternate NVMe disk verbatim (e.g. the
    // CachyOS-layout root image `cargo narf smoke cachyos-root-smoke` builds).
    // Must already exist; we never synthesize an override path.
    if let Some(p) = std::env::var_os("NARF_NVME_IMG") {
        return PathBuf::from(p);
    }
    let path = root.join("target").join("narf-nvme.img");
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // 1 MiB FAT12 with NARF.TXT in the root. Mirrors
        // `drivers/fs/fat/src/tests.rs::build_fat12_image` so the
        // boot-time `root-mount-from-nvme` initcall can complete
        // against this image in QEMU.
        let img = build_fat12_nvme_image(2048, b"narf\n");
        let _ = std::fs::write(&path, &img);
    }
    path
}

/// QEMU arguments for a second NVMe controller (`serial=narf2`), added only
/// to kernel-test runs: the multi-controller smokes (`drivers/nvme/multi`)
/// probe it as `nvme1` and check data integrity, distinct identity and
/// per-controller teardown against two real controllers. Interactive and
/// distro runs keep a single NVMe disk.
///
/// `NARF_NVME2_IMG` attaches the named image as that second controller on any
/// run (`cachyos-root-smoke` puts the root there, behind a decoy on the
/// first, like the host's two NVMe disks).
/// Kernel-test fixture: one endpoint no driver binds (`edu`), alone behind
/// a PCIe root port. Every other test device sits on the root bus, so
/// without it nothing exercises the bridge half of bus-master enabling
/// (`smoke_pci_bus_master_enables_upstream_bridge`) — the path whose
/// absence left a physical NIC's DMA and MSI-X blocked at its switch port.
/// Omitted outside kernel tests and on QEMU builds lacking either model.
fn idle_bridge_fixture_qemu_args(qemu: &str) -> Vec<String> {
    if !KERNEL_TEST_DISK.load(std::sync::atomic::Ordering::Relaxed)
        || !qemu_supports_device(qemu, "\"pcie-root-port\"")
        || !qemu_supports_device(qemu, "\"edu\"")
    {
        return Vec::new();
    }
    vec![
        "-device".into(),
        "pcie-root-port,id=narf_idle_rp,chassis=31,slot=31".into(),
        "-device".into(),
        "edu,bus=narf_idle_rp".into(),
    ]
}

/// Kernel-test fixture: a virtio-crypto device on QEMU's builtin
/// cryptodev backend, for the `drivers/virtio/crypto` smokes (probe,
/// sessions, the registered algorithms' self-tests and fuzzing against
/// the generic code). The builtin backend implements the CIPHER service
/// (AES-CBC advertised) and, when QEMU links a crypto library with raw
/// RSA, AKCIPHER. Added to kernel-test runs and to any run with
/// `XTASK_QEMU_VIRTIO_CRYPTO=1`; `XTASK_QEMU_NO_VIRTIO_CRYPTO=1` drops it
/// (the smokes then skip). Omitted on QEMU builds without the model.
fn virtio_crypto_qemu_args(qemu: &str) -> Vec<String> {
    virtio_crypto_qemu_args_from(
        KERNEL_TEST_DISK.load(std::sync::atomic::Ordering::Relaxed),
        std::env::var_os("XTASK_QEMU_VIRTIO_CRYPTO").is_some_and(|v| v == "1"),
        std::env::var_os("XTASK_QEMU_NO_VIRTIO_CRYPTO").is_some(),
        || qemu_supports_device(qemu, "\"virtio-crypto-pci\""),
    )
}

fn virtio_crypto_qemu_args_from(
    kernel_test: bool,
    opt_in: bool,
    opt_out: bool,
    supported: impl FnOnce() -> bool,
) -> Vec<String> {
    if opt_out || !(kernel_test || opt_in) || !supported() {
        return Vec::new();
    }
    vec![
        "-object".into(),
        "cryptodev-backend-builtin,id=cryptodev0".into(),
        "-device".into(),
        "virtio-crypto-pci,cryptodev=cryptodev0,disable-legacy=on,disable-modern=off".into(),
    ]
}

#[cfg(test)]
mod virtio_crypto_fixture_tests {
    use super::virtio_crypto_qemu_args_from;

    #[test]
    fn kernel_tests_get_the_device() {
        let a = virtio_crypto_qemu_args_from(true, false, false, || true);
        assert_eq!(
            a,
            [
                "-object",
                "cryptodev-backend-builtin,id=cryptodev0",
                "-device",
                "virtio-crypto-pci,cryptodev=cryptodev0,disable-legacy=on,disable-modern=off",
            ]
        );
    }

    #[test]
    fn other_runs_only_on_request() {
        assert!(virtio_crypto_qemu_args_from(false, false, false, || true).is_empty());
        assert_eq!(
            virtio_crypto_qemu_args_from(false, true, false, || true).len(),
            4
        );
    }

    #[test]
    fn opt_out_and_missing_model_drop_it() {
        assert!(virtio_crypto_qemu_args_from(true, true, true, || true).is_empty());
        assert!(virtio_crypto_qemu_args_from(true, false, false, || false).is_empty());
        // The QEMU probe is not run when the device is not wanted.
        assert!(virtio_crypto_qemu_args_from(false, false, false, || panic!()).is_empty());
    }
}

fn second_nvme_qemu_args() -> Vec<String> {
    let path = match std::env::var_os("NARF_NVME2_IMG") {
        Some(path) => PathBuf::from(path),
        None if KERNEL_TEST_DISK.load(std::sync::atomic::Ordering::Relaxed) => nvme2_image_path(),
        None => return Vec::new(),
    };
    // `NARF_NVME2_FORMAT=qcow2` for an overlay (`cachyos-root-smoke --disk`).
    let format = std::env::var("NARF_NVME2_FORMAT").unwrap_or_else(|_| "raw".into());
    vec![
        "-drive".into(),
        format!("if=none,id=nvm1,format={format},file={}", path.display()),
        "-device".into(),
        "nvme,drive=nvm1,serial=narf2".into(),
    ]
}

/// IEEE 802.3 CRC-32 (the GPT header / entry-array checksum).
fn gpt_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A GPT disk image (protective MBR, primary + backup headers with valid
/// CRCs, 128-entry array) of `sectors` 512-byte sectors holding one Linux
/// filesystem partition from LBA 2048 to the last usable LBA, with
/// partition GUID `part_guid` (on-disk byte order) and name `name`.
fn build_gpt_image(sectors: u64, part_guid: [u8; 16], name: &str) -> Vec<u8> {
    const SECTOR: usize = 512;
    let mut img = vec![0u8; sectors as usize * SECTOR];
    let last = sectors - 1;
    let entries_lbas = 32u64;
    let last_usable = last - 1 - entries_lbas;
    // Protective MBR.
    img[446 + 4] = 0xEE;
    img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    img[446 + 12..446 + 16].copy_from_slice(&((last).min(0xFFFF_FFFF) as u32).to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;
    // Entry 0.
    let mut entries = vec![0u8; 128 * 128];
    entries[0..16].copy_from_slice(&[
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ]);
    entries[16..32].copy_from_slice(&part_guid);
    entries[32..40].copy_from_slice(&2048u64.to_le_bytes());
    entries[40..48].copy_from_slice(&last_usable.to_le_bytes());
    for (i, u) in name.encode_utf16().take(36).enumerate() {
        entries[56 + 2 * i..58 + 2 * i].copy_from_slice(&u.to_le_bytes());
    }
    let entries_crc = gpt_crc32(&entries);
    let header = |current: u64, backup: u64, entries_lba: u64| {
        let mut h = vec![0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&current.to_le_bytes());
        h[32..40].copy_from_slice(&backup.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(b"NARF-NVME2-DISK!");
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = gpt_crc32(&h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };
    let primary = header(1, last, 2);
    img[SECTOR..SECTOR + 92].copy_from_slice(&primary);
    img[2 * SECTOR..2 * SECTOR + entries.len()].copy_from_slice(&entries);
    let backup_entries = (last - entries_lbas) as usize * SECTOR;
    img[backup_entries..backup_entries + entries.len()].copy_from_slice(&entries);
    let backup = header(last, 1, last - entries_lbas);
    img[last as usize * SECTOR..last as usize * SECTOR + 92].copy_from_slice(&backup);
    img
}

/// Disposable 16 MiB disk behind the kernel-test run's second NVMe
/// controller: a GPT with one partition, so the second controller is
/// partition-scanned too. Rewritten every run (the smokes write to it).
fn nvme2_image_path() -> PathBuf {
    let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
    let path = root.join("target").join("narf-nvme2.img");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let img = build_gpt_image(16 * 1024 * 1024 / 512, *b"narf-nvme2-part1", "narf-nvme2");
    let _ = std::fs::write(&path, &img);
    path
}

/// Minimal FAT12 image — two FAT copies, single-root-dir-sector, one
/// file (`NARF.TXT`) at cluster 2. Layout per Microsoft FATGEN §3.
///
/// Each FAT copy is sized to map every data cluster the volume has
/// (FATGEN §3.5: 1.5 bytes per FAT12 entry, two reserved entries). A
/// one-sector FAT maps only 341 entries, while this 1 MiB volume has ~2000
/// clusters, so a file allocated past cluster 340 had its chain written over
/// the second FAT copy and then the root directory. Linux refuses to mount
/// such a volume at all (`fat_fill_super`: "count of clusters too big").
fn build_fat12_nvme_image(total_sectors: u32, data: &[u8]) -> Vec<u8> {
    const LBS: usize = 512;
    let mut img = vec![0u8; LBS * total_sectors as usize];
    // Upper bound: every sector a data cluster, plus the two reserved
    // entries, at 3 bytes per pair of entries.
    let fat_sz = ((total_sectors as usize + 2) * 3).div_ceil(2).div_ceil(LBS);

    // BPB
    img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    img[3..11].copy_from_slice(b"NARFFAT ");
    img[11..13].copy_from_slice(&(LBS as u16).to_le_bytes());
    img[13] = 1;
    img[14..16].copy_from_slice(&1u16.to_le_bytes());
    img[16] = 2;
    img[17..19].copy_from_slice(&16u16.to_le_bytes());
    img[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
    img[21] = 0xF8;
    img[22..24].copy_from_slice(&(fat_sz as u16).to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;

    // FAT 1 + FAT 2 — entry 0 media, entry 1 EOC, entry 2 EOC.
    for lba in [1usize, 1 + fat_sz] {
        let fat = &mut img[lba * LBS..lba * LBS + LBS];
        fat12_set(fat, 0, 0xFF8);
        fat12_set(fat, 1, 0xFFF);
        if !data.is_empty() {
            fat12_set(fat, 2, 0xFFF);
        }
    }

    if !data.is_empty() {
        let root_lba = 1 + 2 * fat_sz;
        let entry = &mut img[root_lba * LBS..root_lba * LBS + 32];
        entry[0..11].copy_from_slice(b"NARF    TXT");
        entry[11] = 0x20;
        entry[26..28].copy_from_slice(&2u16.to_le_bytes());
        entry[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let data_lba = root_lba + 1;
        img[data_lba * LBS..data_lba * LBS + data.len()].copy_from_slice(data);
    }
    img
}

#[cfg(test)]
mod fat12_nvme_image_tests {
    use super::*;

    /// The FAT must map every data cluster: `fat_fill_super` rejects a
    /// volume whose cluster count exceeds what its FAT can address, and a
    /// driver that mounts it anyway chains clusters into whatever follows
    /// the FAT.
    #[test]
    fn fat_covers_every_data_cluster() {
        let img = build_fat12_nvme_image(2048, b"narf\n");
        let u16_at = |o: usize| u16::from_le_bytes([img[o], img[o + 1]]) as usize;
        let (bps, rsvd, nfats) = (u16_at(11), u16_at(14), img[16] as usize);
        let (root_ents, total, fat_sz) = (u16_at(17), u16_at(19), u16_at(22));
        let root_secs = (root_ents * 32).div_ceil(bps);
        let clusters = total - rsvd - nfats * fat_sz - root_secs;
        assert!(clusters < 4085, "must stay FAT12");
        assert!(
            fat_sz * bps * 2 / 3 >= clusters + 2,
            "FAT maps too few clusters"
        );
        // NARF.TXT sits right after the root directory and is readable there.
        let data = (rsvd + nfats * fat_sz + root_secs) * bps;
        assert_eq!(&img[data..data + 5], b"narf\n");
    }
}

/// Build a FAT16 disk image at `out_path` populated with `/init`
/// and `/shell` (cargo-built on demand from the userspace crates).
/// Used by `iso-boot` so the kernel's `frame::boot_userspace_init`
/// disk-load path takes over from the baked
/// `narf_verification::*_ELF` fallback.
///
/// Requires mtools (`mformat`/`mcopy`) on the host. Returns an error
/// when mtools is missing or any sub-step fails — the caller falls
/// back to the legacy single-file FAT12 fixture.
fn build_userspace_disk_image(workspace: &Path, out_path: &Path) -> Result<()> {
    // mtools presence — check with `which`. mformat exits non-zero
    // when invoked with no args, so a quick which is the cleanest
    // probe.
    if Command::new("which")
        .arg("mformat")
        .output()
        .ok()
        .and_then(|o| if o.status.success() { Some(()) } else { None })
        .is_none()
    {
        bail!("mtools (mformat) not on PATH");
    }
    if Command::new("which")
        .arg("mcopy")
        .output()
        .ok()
        .and_then(|o| if o.status.success() { Some(()) } else { None })
        .is_none()
    {
        bail!("mtools (mcopy) not on PATH");
    }

    let init_elf = build_user_binary(workspace, "userspace/init", "init", "init.ld")?;
    let shell_elf = build_user_binary(workspace, "userspace/shell", "shell", "shell.ld")?;

    // 16 MiB raw image — comfortable headroom for a few-hundred-KiB
    // pair of user binaries plus future additions, well below FAT16's
    // 2 GiB cap, well above the FAT16 minimum (~4 MiB after BPB
    // overhead).
    const IMG_BYTES: usize = 16 * 1024 * 1024;
    if let Some(parent) = out_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(out_path, vec![0u8; IMG_BYTES])
        .with_context(|| format!("failed to allocate {} byte image", IMG_BYTES))?;

    // mformat -i <img> -F :: builds a FAT32; -F omits and lets
    // mformat pick FAT16 when the image is too small for FAT32's
    // 65525-cluster minimum. -v narf labels the volume.
    let status = Command::new("mformat")
        .arg("-i")
        .arg(out_path)
        .arg("-v")
        .arg("NARF")
        .arg("::")
        .status()
        .context("failed to spawn mformat")?;
    if !status.success() {
        bail!("mformat failed with {status}");
    }

    // mcopy -i <img> <src> ::/<dst> — drop the binaries at the FAT
    // root. Lowercase `init` / `shell` matches what the kernel's
    // `try_load_from_root("init"/"shell")` looks up.
    for (src, dst) in [(&init_elf, "init"), (&shell_elf, "shell")] {
        let status = Command::new("mcopy")
            .arg("-i")
            .arg(out_path)
            .arg(src)
            .arg(format!("::/{}", dst))
            .status()
            .context("failed to spawn mcopy")?;
        if !status.success() {
            bail!("mcopy {} failed with {status}", src.display());
        }
    }

    Ok(())
}

/// Build a single user-space binary the same way verification/build.rs
/// builds init/shell — same triple (x86_64-unknown-none),
/// same linker script + code-model=large rustflag — into a
/// dedicated target dir under target/iso-boot-userbins/. Returns
/// the path to the produced ELF.
fn build_user_binary(
    workspace: &Path,
    crate_dir: &str,
    bin_name: &str,
    linker_script_name: &str,
) -> Result<PathBuf> {
    let crate_path = workspace.join(crate_dir);
    let linker_script = crate_path.join(linker_script_name);
    let target_dir = workspace
        .join("target")
        .join("iso-boot-userbins")
        .join(bin_name);
    let triple = "x86_64-unknown-none";

    // CARGO_ENCODED_RUSTFLAGS uses 0x1f (unit separator) between
    // entries — verification/build.rs does the same. Keeps the
    // separate `-C link-arg=-T...` and `-C relocation-model=static`
    // flags from being parsed as a single shell-style string.
    let rustflags = [
        "-C".to_string(),
        format!("link-arg=-T{}", linker_script.display()),
        "-C".to_string(),
        "relocation-model=static".to_string(),
        "-C".to_string(),
        "code-model=large".to_string(),
    ]
    .join("\x1f");

    let status = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .arg("build")
        .arg("--release")
        .arg("--target")
        .arg(triple)
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("-Zbuild-std=core")
        .arg("-Zbuild-std-features=")
        .current_dir(&crate_path)
        .env("CARGO_ENCODED_RUSTFLAGS", &rustflags)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .status()
        .with_context(|| format!("failed to spawn cargo build for {}", bin_name))?;
    if !status.success() {
        bail!("cargo build for {} failed with {status}", bin_name);
    }

    let bin = target_dir.join(triple).join("release").join(bin_name);
    if !bin.exists() {
        bail!(
            "expected output {} missing after cargo build",
            bin.display()
        );
    }
    Ok(bin)
}

/// Encode a CPIO newc (`070701`) archive containing `entries` plus
/// the mandatory `TRAILER!!!` sentinel. Each entry is `(name,
/// data)`; names appear at the archive's root (no leading `/`),
/// matching what `narf_filesystem::Initramfs::from_cpio` expects.
///
/// Format reference (POSIX 1003.1-1988 + the de-facto cpio newc
/// addendum used by Linux + BSD initramfs tooling):
///   <https://www.kernel.org/doc/Documentation/early-userspace/buffer-format.txt>
///
/// 110-byte ASCII-hex header per entry followed by NUL-terminated
/// name (padded to 4-byte boundary including the 110-byte header)
/// + file data (padded to 4-byte boundary). Inode + nlink + mtime are
/// fixed because we only build deterministic archives — anything
/// else would invalidate ISO checksums on rebuilds.
fn encode_cpio_newc_with_modes(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    fn pad_to_4(out: &mut Vec<u8>) {
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    fn write_hex8(out: &mut Vec<u8>, v: u32) {
        // ASCII uppercase hex, exactly 8 chars, zero-padded.
        let s = format!("{:08X}", v);
        out.extend_from_slice(s.as_bytes());
    }
    fn write_entry(out: &mut Vec<u8>, ino: u32, mode: u32, name: &str, data: &[u8]) {
        let name_bytes = name.as_bytes();
        let namesize = (name_bytes.len() + 1) as u32; // +1 for NUL
        out.extend_from_slice(b"070701");
        write_hex8(out, ino); // c_ino
        write_hex8(out, mode); // c_mode
        write_hex8(out, 0); // c_uid
        write_hex8(out, 0); // c_gid
        write_hex8(out, 1); // c_nlink
        write_hex8(out, 0); // c_mtime
        write_hex8(out, data.len() as u32); // c_filesize
        write_hex8(out, 0); // c_devmajor
        write_hex8(out, 0); // c_devminor
        write_hex8(out, 0); // c_rdevmajor
        write_hex8(out, 0); // c_rdevminor
        write_hex8(out, namesize); // c_namesize (incl. NUL)
        write_hex8(out, 0); // c_check (always 0 for newc)
        out.extend_from_slice(name_bytes);
        out.push(0); // NUL
        pad_to_4(out);
        out.extend_from_slice(data);
        pad_to_4(out);
    }
    let mut out = Vec::with_capacity(
        entries
            .iter()
            .map(|(n, d, _)| 110 + n.len() + 4 + d.len() + 4)
            .sum::<usize>()
            + 256,
    );
    for (i, (name, data, mode)) in entries.iter().enumerate() {
        // Inode 0 is reserved for the trailer; start at 1.
        write_entry(&mut out, (i + 1) as u32, *mode, name, data);
    }
    // TRAILER!!! sentinel — type fields all zero, name is the
    // literal "TRAILER!!!" (10 bytes + NUL = 11), no data.
    write_entry(&mut out, 0, 0, "TRAILER!!!", &[]);
    out
}

/// Encode regular, non-executable files. Most initramfs payloads are firmware,
/// modules, or configuration data; callers that stage programs must opt into
/// executable mode through [`encode_cpio_newc_with_modes`].
fn encode_cpio_newc(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let entries = entries
        .iter()
        .map(|(name, data)| (*name, *data, 0o100644))
        .collect::<Vec<_>>();
    encode_cpio_newc_with_modes(&entries)
}

/// [`encode_cpio_newc`] for the initramfs of a bootable image, which has the
/// programs too: at the top, in `bin`, and the ELF interpreter in `lib`. Those
/// are executable.
fn encode_boot_initramfs(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let is_program =
        |name: &str| !name.contains('/') || name.starts_with("bin/") || name.starts_with("lib/ld-");
    let entries = entries
        .iter()
        .map(|(name, data)| {
            let mode = if is_program(name) { 0o100755 } else { 0o100644 };
            (*name, *data, mode)
        })
        .collect::<Vec<_>>();
    encode_cpio_newc_with_modes(&entries)
}

/// Parse `XTASK_STAGE_BIN=/host/path[:guest/path]` for `run-interactive`.
///
/// The boot-init fixture mounts baked filesystems over a handful of rootfs
/// paths, most notably `/bin`. A staged initramfs entry below one of those
/// paths exists in the archive but is unreachable after boot, which used to
/// look like an ELF-loader failure. Default programs to the unshadowed
/// `/usr/bin` directory and reject explicit destinations that cannot be seen.
fn parse_stage_bin_spec(spec: &str) -> Result<(String, String)> {
    if spec.is_empty() {
        bail!("XTASK_STAGE_BIN must not be empty");
    }
    let (host, guest) = match spec.split_once(':') {
        Some((host, guest)) => (host.to_string(), guest.to_string()),
        None => {
            let name = Path::new(spec)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "staged".into());
            (spec.to_string(), format!("usr/bin/{name}"))
        }
    };
    if host.is_empty() {
        bail!("XTASK_STAGE_BIN host path must not be empty");
    }

    let guest = guest.trim_start_matches('/').to_string();
    if guest.is_empty()
        || guest
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        bail!("XTASK_STAGE_BIN guest path must be a normalized non-empty path");
    }

    const SHADOWED: &[&str] = &["bin", "etc", "lib", "usr/lib", "oci"];
    if let Some(prefix) = SHADOWED
        .iter()
        .find(|prefix| guest == **prefix || guest.starts_with(&format!("{prefix}/")))
    {
        bail!(
            "XTASK_STAGE_BIN guest path /{guest} is hidden by boot-init's /{prefix} mount; use /usr/bin for staged programs"
        );
    }

    Ok((host, guest))
}

#[cfg(test)]
mod cpio_tests {
    use super::*;

    fn first_mode(archive: &[u8]) -> u32 {
        assert_eq!(&archive[..6], b"070701");
        u32::from_str_radix(core::str::from_utf8(&archive[14..22]).unwrap(), 16).unwrap()
    }

    #[test]
    fn default_entries_are_regular_data_files() {
        let archive = encode_cpio_newc(&[("firmware/blob", b"data")]);
        assert_eq!(first_mode(&archive), 0o100644);
    }

    #[test]
    fn explicitly_executable_entries_keep_their_mode() {
        let archive = encode_cpio_newc_with_modes(&[("bin/tool", b"elf", 0o100755)]);
        assert_eq!(first_mode(&archive), 0o100755);
    }

    #[test]
    fn boot_initramfs_programs_are_executable() {
        for (name, mode) in [
            ("init", 0o100755),
            ("bin/cat", 0o100755),
            ("lib/ld-musl-x86_64.so.1", 0o100755),
            ("lib/modules/narf_test_module.ko", 0o100644),
            ("lib/firmware/blob", 0o100644),
        ] {
            let archive = encode_boot_initramfs(&[(name, b"data")]);
            assert_eq!(first_mode(&archive), mode, "{name}");
        }
    }

    #[test]
    fn staged_binary_defaults_to_visible_usr_bin() {
        let (host, guest) = parse_stage_bin_spec("/tmp/tool").unwrap();
        assert_eq!(host, "/tmp/tool");
        assert_eq!(guest, "usr/bin/tool");
    }

    #[test]
    fn staged_binary_rejects_shadowed_boot_mount() {
        let error = parse_stage_bin_spec("/tmp/tool:/bin/tool").unwrap_err();
        assert!(error.to_string().contains("hidden by boot-init"));
    }
}

fn fat12_set(fat: &mut [u8], idx: u32, val: u16) {
    let off = (idx + idx / 2) as usize;
    let v = val & 0x0FFF;
    if idx % 2 == 0 {
        fat[off] = (v & 0xFF) as u8;
        fat[off + 1] = (fat[off + 1] & 0xF0) | (((v >> 8) & 0x0F) as u8);
    } else {
        fat[off] = (fat[off] & 0x0F) | (((v << 4) & 0xF0) as u8);
        fat[off + 1] = ((v >> 4) & 0xFF) as u8;
    }
}

/// True if the tap netdev `tap` was created with `IFF_MULTI_QUEUE`
/// (flag 0x0100 in `/sys/class/net/<tap>/tun_flags`). QEMU rejects a
/// single-queue open of such a tap ("could not configure /dev/net/tun:
/// Invalid argument") — which surfaces as a guest that never boots (no
/// serial). The harness can't open a multi_queue tap with one queue, so
/// it must request ≥2.
fn tap_is_multi_queue(tap: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{tap}/tun_flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .map(|flags| flags & 0x0100 != 0)
        .unwrap_or(false)
}

/// Select the backend for the legacy/e1000 netdev (`n1`). A dedicated
/// `XTASK_QEMU_LEGACY_TAP` always wins. In a `legacy-only` fixture the generic
/// `XTASK_QEMU_TAP` is unambiguous and is accepted as a convenient fallback;
/// in the full fixture it remains owned by virtio-net (`n0`) so two emulated
/// NICs never accidentally open the same single-queue tap.
fn legacy_qemu_netdev(profile: HwProfile) -> String {
    let dedicated_tap = std::env::var("XTASK_QEMU_LEGACY_TAP")
        .ok()
        .filter(|tap| !tap.is_empty());
    let generic_tap = if matches!(profile, HwProfile::LegacyOnly) {
        std::env::var("XTASK_QEMU_TAP")
            .ok()
            .filter(|tap| !tap.is_empty())
    } else {
        None
    };
    // net-smoke's namespace peer: a unix stream socket relayed to a tap in
    // an unprivileged network namespace.
    if let Some(path) = std::env::var("XTASK_QEMU_LEGACY_STREAM")
        .ok()
        .filter(|p| !p.is_empty())
    {
        return format!("stream,id=n1,server=off,addr.type=unix,addr.path={path}");
    }
    let hostfwd = std::env::var("XTASK_QEMU_LEGACY_HOSTFWD")
        .ok()
        .filter(|fwd| !fwd.is_empty());
    legacy_qemu_netdev_from(
        dedicated_tap.as_deref().or(generic_tap.as_deref()),
        hostfwd.as_deref(),
    )
}

fn legacy_qemu_netdev_from(tap: Option<&str>, hostfwd: Option<&str>) -> String {
    match tap {
        Some(tap) => format!("tap,id=n1,ifname={tap},script=no,downscript=no"),
        None => match hostfwd {
            Some(fwd) => format!("user,id=n1,hostfwd={fwd}"),
            None => "user,id=n1".into(),
        },
    }
}

/// The legacy NIC model for this boot: QEMU's `igb` (82576, 0x10C9)
/// under `XTASK_QEMU_IGB=1`, otherwise QEMU's default `e1000`
/// (82540EM). Single source of truth for the first (`n1`) and second
/// (`n2`) legacy NICs, so the pair is always same-family (issue
/// #1632): a later model switch composes with the second NIC by
/// extending this function, not by re-checking env at each call site.
fn legacy_nic_model() -> &'static str {
    legacy_nic_model_from(
        std::env::var("XTASK_QEMU_VMXNET3")
            .map(|v| v == "1")
            .unwrap_or(false),
        std::env::var("XTASK_QEMU_IGB")
            .map(|v| v == "1")
            .unwrap_or(false),
    )
}

fn legacy_nic_model_from(vmxnet3: bool, igb: bool) -> &'static str {
    if vmxnet3 {
        "vmxnet3"
    } else if igb {
        "igb"
    } else {
        "e1000"
    }
}

/// `-netdev`/`-device` args attaching a second legacy NIC of the
/// same model as the first, on its own user-mode netdev `n2` (issue
/// #1632). `XTASK_QEMU_SECOND_NIC=1` is the switch; empty unless
/// set, so the default single-NIC layout is unchanged. QEMU
/// auto-assigns each NIC a distinct MAC when none is given (first
/// 52:54:00:12:34:56, counting the last octet upward — verified
/// against local QEMU 8.2.2 `info network`), so the two instances
/// probe as distinct devices with distinct MACs and the #795
/// multi-instance fixtures can bind both. The second NIC is
/// user-mode only: no TAP/hostfwd selection (a second tap would
/// need a second host interface).
fn second_legacy_nic_qemu_args() -> Vec<String> {
    second_legacy_nic_qemu_args_from(
        std::env::var("XTASK_QEMU_SECOND_NIC")
            .map(|v| v == "1")
            .unwrap_or(false),
        legacy_nic_model(),
    )
}

fn second_legacy_nic_qemu_args_from(enabled: bool, model: &str) -> Vec<String> {
    if !enabled {
        return Vec::new();
    }
    vec![
        "-netdev".into(),
        "user,id=n2".into(),
        "-device".into(),
        format!("{model},netdev=n2"),
    ]
}

#[cfg(test)]
mod second_nic_tests {
    use super::*;

    #[test]
    fn legacy_nic_model_defaults_to_e1000_and_switches_select_vmxnet3_then_igb() {
        assert_eq!(legacy_nic_model_from(false, false), "e1000");
        assert_eq!(legacy_nic_model_from(false, true), "igb");
        assert_eq!(legacy_nic_model_from(true, false), "vmxnet3");
        // vmxnet3 wins when both switches are set.
        assert_eq!(legacy_nic_model_from(true, true), "vmxnet3");
    }

    #[test]
    fn second_nic_args_are_empty_unless_enabled() {
        assert!(second_legacy_nic_qemu_args_from(false, "e1000").is_empty());
        assert!(second_legacy_nic_qemu_args_from(false, "igb").is_empty());
    }

    #[test]
    fn second_nic_args_attach_the_same_model_on_netdev_n2() {
        assert_eq!(
            second_legacy_nic_qemu_args_from(true, "e1000"),
            ["-netdev", "user,id=n2", "-device", "e1000,netdev=n2"]
        );
        assert_eq!(
            second_legacy_nic_qemu_args_from(true, "igb"),
            ["-netdev", "user,id=n2", "-device", "igb,netdev=n2"]
        );
    }
}

/// Effective virtio-net queue-pair count for the current netdev config.
/// Honors `XTASK_QEMU_QUEUES` (>1), but forces a minimum of 2 when
/// `XTASK_QEMU_TAP` names a `multi_queue` tap (see [`tap_is_multi_queue`]).
/// A single-queue tap or SLIRP stays at 1.
fn effective_qemu_queues() -> usize {
    let requested = std::env::var("XTASK_QEMU_QUEUES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 1)
        .unwrap_or(1);
    let multi_queue_tap = std::env::var("XTASK_QEMU_TAP")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|tap| tap_is_multi_queue(&tap))
        .unwrap_or(false);
    if multi_queue_tap {
        requested.max(2)
    } else {
        requested
    }
}

fn workspace_root() -> Result<PathBuf> {
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        if !manifest.is_empty() {
            let root = Path::new(&manifest)
                .parent()
                .ok_or_else(|| anyhow!("manifest dir has no parent"))?
                .parent()
                .ok_or_else(|| anyhow!("manifest dir has no grandparent"))?
                .to_path_buf();
            return Ok(root);
        }
    }
    // The prebuilt CI binary is invoked directly as `cargo-narf`, not
    // through cargo, so CARGO_MANIFEST_DIR is unset. It still runs inside
    // a checkout: find the root from GITHUB_WORKSPACE or the cwd.
    if let Ok(github_workspace) = std::env::var("GITHUB_WORKSPACE") {
        if let Some(root) = workspace_root_from(Path::new(&github_workspace)) {
            return Ok(root);
        }
    }
    let cwd = std::env::current_dir().context("cannot read current directory")?;
    workspace_root_from(&cwd).ok_or_else(|| {
        anyhow!(
            "CARGO_MANIFEST_DIR not set and no NARF checkout found from {} — \
             run via `cargo narf` or from inside the checkout",
            cwd.display()
        )
    })
}

/// The checkout root at or above `start`, identified by the cargo-narf
/// manifest under it. `None` when `start` is outside a checkout.
fn workspace_root_from(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| {
            dir.join("Cargo.toml").is_file() && dir.join("build/cargo-narf/Cargo.toml").is_file()
        })
        .map(Path::to_path_buf)
}

#[cfg(test)]
mod workspace_root_tests {
    use super::*;

    #[test]
    fn finds_root_from_nested_dir_and_rejects_outside() {
        let base = std::env::temp_dir().join(format!(
            "narf-workspace-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let nested = base.join("build/cargo-narf/src");
        std::fs::create_dir_all(&nested).expect("create nested");
        std::fs::write(base.join("Cargo.toml"), "").expect("root manifest");
        std::fs::write(base.join("build/cargo-narf/Cargo.toml"), "").expect("tool manifest");
        assert_eq!(workspace_root_from(&nested), Some(base.clone()));
        assert_eq!(workspace_root_from(&base), Some(base.clone()));
        let outside = base.join("elsewhere");
        std::fs::create_dir_all(&outside).expect("create outside");
        // A lone Cargo.toml without the cargo-narf manifest is no checkout:
        // remove the markers and the same tree no longer resolves.
        std::fs::remove_file(base.join("build/cargo-narf/Cargo.toml")).expect("remove marker");
        assert_eq!(workspace_root_from(&nested), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Args for `cargo narf build build-module`.
#[derive(clap::Args)]
pub(crate) struct BuildModuleArgs {
    /// Target architecture.
    #[arg(long, value_enum, default_value_t = Arch::X86_64)]
    arch: Arch,

    /// Board / CPU-baseline selection, matching the kernel the
    /// module will load into: `raspi4b` drops `+lse` exactly as
    /// the Pi kernel build does, so a `.ko` never carries LSE
    /// atomics the Cortex-A72 cannot execute. See `BuildArgs`.
    #[arg(long, value_enum, default_value_t = Board::Generic)]
    board: Board,

    /// Module crate to build.
    #[arg(long, default_value = "narf-test-module")]
    package: String,

    /// Cargo manifest containing the module package. May be outside the NARF
    /// checkout; omitted for an in-tree workspace package.
    #[arg(long, value_name = "MANIFEST")]
    manifest_path: Option<PathBuf>,

    /// Cargo features to enable for the module build (comma-separated or
    /// repeated). A dual-build driver crate builds as a `.ko` with
    /// `--no-default-features --features module`.
    #[arg(long, value_delimiter = ',')]
    features: Vec<String>,

    /// Do not enable the crate's default features. Paired with
    /// `--features module` for a dual-build driver crate, so the `builtin`
    /// default (which pulls real kernel crates) is dropped and the module
    /// links against KSYMTAB instead.
    #[arg(long)]
    no_default_features: bool,

    /// Where to write the `.ko`. Defaults to
    /// `target/<triple>/release/<package>.ko`.
    #[arg(long)]
    out: Option<PathBuf>,

    /// Stamp this kernel ABI hash into the module's `.modinfo`, replacing
    /// whatever `kernel_abi=` the source declared. Accepts `0x...` or bare
    /// hex.
    ///
    /// The loader refuses a module whose hash does not match the running
    /// kernel's, and that hash is derived from the kernel's export table —
    /// so it is not knowable when the module crate is written. Read it from
    /// a running kernel with `cat /sys/kernel/abi_hash` and pass it here.
    #[arg(long)]
    kernel_abi: Option<String>,

    /// Extra symvers files (`name crc` per line) supplying expected CRCs
    /// for symbols provided by other modules (inter-module imports).
    /// Repeatable; the kernel's own table always comes from
    /// `modules/src/kabi.rs` and is written to
    /// `target/<triple>/kabi.symvers` on every build. An undefined
    /// symbol absent from every table fails the build naming it.
    #[arg(long, value_name = "PATH")]
    symvers: Vec<PathBuf>,

    /// Wrap the final ABI-stamped ELF in NARF's bounded LZ4 module envelope.
    /// The default output suffix becomes `.ko.lz4` unless `--out` is given.
    #[arg(long)]
    compress: bool,

    /// Detached Ed25519 signature (64 raw bytes) over
    /// BLAKE3(the exact raw ELF or compressed envelope written before the
    /// signature trailer).
    #[arg(long, requires = "public_key")]
    signature: Option<PathBuf>,

    /// Ed25519 public key (32 raw bytes). Its SHA-256 fingerprint is stored
    /// in the fixed NARF module trailer.
    #[arg(long, requires = "signature")]
    public_key: Option<PathBuf>,

    /// Detached ML-DSA-65 signature (3309 raw bytes, FIPS 204 pure
    /// ML-DSA) over the exact module bytes written before the trailer,
    /// with the context string `narf-module-v2`. Alone or together with
    /// `--signature` (dual signature).
    #[arg(long, requires = "mldsa_public_key")]
    mldsa_signature: Option<PathBuf>,

    /// ML-DSA-65 public key: 1952 raw bytes, or the DER
    /// SubjectPublicKeyInfo `openssl pkey -pubout -outform DER` writes.
    #[arg(long, requires = "mldsa_signature")]
    mldsa_public_key: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct AttachModuleSignatureArgs {
    /// Raw `.ko` or compressed `.ko.lz4` to update in place.
    #[arg(long)]
    module: PathBuf,
    /// Detached Ed25519 signature (64 raw bytes) over BLAKE3(module bytes).
    #[arg(
        long,
        requires = "public_key",
        required_unless_present = "mldsa_signature"
    )]
    signature: Option<PathBuf>,
    /// Ed25519 public key (32 raw bytes).
    #[arg(long, requires = "signature")]
    public_key: Option<PathBuf>,
    /// Detached ML-DSA-65 signature (3309 raw bytes) over the module bytes
    /// with the context string `narf-module-v2`. With `--signature` too,
    /// the trailer carries both (dual signature).
    #[arg(long, requires = "mldsa_public_key")]
    mldsa_signature: Option<PathBuf>,
    /// ML-DSA-65 public key: 1952 raw bytes or a DER SubjectPublicKeyInfo.
    #[arg(long, requires = "mldsa_signature")]
    mldsa_public_key: Option<PathBuf>,
}

/// Overwrite the `kernel_abi=0x........` value inside a `.ko`'s `.modinfo`.
///
/// The field is fixed-width hex, so this is an in-place patch of eight bytes
/// — no section has to grow and no offset moves. Scoped to the `.modinfo`
/// section rather than done over the whole file so a matching byte string in
/// debug info or a string literal cannot be hit by accident.
fn stamp_kernel_abi(ko: &Path, value: u32) -> Result<()> {
    let mut bytes = std::fs::read(ko).with_context(|| format!("read {}", ko.display()))?;
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        bail!("{} is not an ELF object", ko.display());
    }
    let u16at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32at =
        |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let u64at = |b: &[u8], o: usize| {
        u64::from_le_bytes([
            b[o],
            b[o + 1],
            b[o + 2],
            b[o + 3],
            b[o + 4],
            b[o + 5],
            b[o + 6],
            b[o + 7],
        ]) as usize
    };

    let shoff = u64at(&bytes, 0x28);
    let shentsize = u16at(&bytes, 0x3A);
    let shnum = u16at(&bytes, 0x3C);
    let shstrndx = u16at(&bytes, 0x3E);
    if shoff == 0 || shnum == 0 || shstrndx >= shnum {
        bail!("{}: unusable section header table", ko.display());
    }
    let strtab_off = u64at(&bytes, shoff + shstrndx * shentsize + 0x18);

    let mut target: Option<(usize, usize)> = None;
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        let name_off = strtab_off + u32at(&bytes, sh);
        let name_end = bytes[name_off..]
            .iter()
            .position(|b| *b == 0)
            .map(|n| name_off + n)
            .unwrap_or(name_off);
        if &bytes[name_off..name_end] == b".modinfo" {
            target = Some((u64at(&bytes, sh + 0x18), u64at(&bytes, sh + 0x20)));
            break;
        }
    }
    let Some((off, size)) = target else {
        bail!("{}: no .modinfo section to stamp", ko.display());
    };

    const KEY: &[u8] = b"kernel_abi=0x";
    let region = &bytes[off..off + size];
    let Some(at) = region
        .windows(KEY.len())
        .position(|w| w == KEY)
        .map(|p| off + p + KEY.len())
    else {
        bail!(
            "{}: .modinfo has no `kernel_abi=0x` field to stamp",
            ko.display()
        );
    };
    if at + 8 > off + size {
        bail!("{}: `kernel_abi=` value is truncated", ko.display());
    }
    let replacement = format!("{value:08x}");
    bytes[at..at + 8].copy_from_slice(replacement.as_bytes());
    std::fs::write(ko, &bytes).with_context(|| format!("write {}", ko.display()))?;
    Ok(())
}

// Module signature trailers: the host half of `modules/src/sign.rs`.
const MODULE_TRAILER_MAGIC: &[u8; 4] = b"NRFM";
const MODULE_TRAILER_VERSION: u16 = 1;
const MODULE_TRAILER_ALG_ED25519_BLAKE3: u16 = 1;
const MODULE_TRAILER_VERSION_2: u16 = 2;
const MODULE_TRAILER_ALG_MLDSA65: u16 = 2;
const MODULE_TRAILER_ALG_ED25519_MLDSA65: u16 = 3;
/// FIPS 204 context string of module ML-DSA signatures.
const MODULE_MLDSA_CONTEXT: &[u8] = b"narf-module-v2";
const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// DER SubjectPublicKeyInfo header of an ML-DSA-65 key (RFC 9881:
/// id-ml-dsa-65, 2.16.840.1.101.3.4.3.18, absent parameters).
const MLDSA65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const MODULE_COMPRESSION_MAGIC: &[u8; 8] = b"NRFCMOD\0";
const MODULE_COMPRESSION_VERSION: u16 = 1;
const MODULE_COMPRESSION_LZ4: u16 = 1;
const MODULE_COMPRESSION_HEADER_LEN: usize = 24;
const MAX_MODULE_FILE_BYTES: usize = 32 * 1024 * 1024;
const LZ4_MIN_MATCH: usize = 4;

fn push_lz4_len(out: &mut Vec<u8>, mut len: usize) {
    while len >= 255 {
        out.push(255);
        len -= 255;
    }
    out.push(len as u8);
}

/// Window an LZ4 match may reach back: the block format's offset is a `u16`.
const LZ4_MAX_OFFSET: usize = 65_535;
/// The last match must start at least this many bytes before the end.
const LZ4_MFLIMIT: usize = 12;
/// The block must end in at least this many literals.
const LZ4_LAST_LITERALS: usize = 5;
/// Hash-chain candidates examined per position. A build-time encoder can
/// afford a deep search.
const LZ4_CHAIN_DEPTH: usize = 64;
const LZ4_HASH_BITS: u32 = 16;

fn lz4_hash(input: &[u8], at: usize) -> usize {
    let v = u32::from_le_bytes([input[at], input[at + 1], input[at + 2], input[at + 3]]);
    (v.wrapping_mul(2_654_435_761) >> (32 - LZ4_HASH_BITS)) as usize
}

fn push_lz4_sequence(out: &mut Vec<u8>, literals: &[u8], offset: usize, match_len: usize) {
    let token_at = out.len();
    out.push(0);
    if literals.len() >= 15 {
        out[token_at] = 0xf0;
        push_lz4_len(out, literals.len() - 15);
    } else {
        out[token_at] = (literals.len() as u8) << 4;
    }
    out.extend_from_slice(literals);
    out.extend_from_slice(&(offset as u16).to_le_bytes());
    let match_code = match_len - LZ4_MIN_MATCH;
    if match_code >= 15 {
        out[token_at] |= 0x0f;
        push_lz4_len(out, match_code - 15);
    } else {
        out[token_at] |= match_code as u8;
    }
}

/// Host-side LZ4 block encoder for module artifacts.
///
/// A greedy hash-chain match finder over the full 64 KiB window. It used
/// to recognise only byte runs (offset 1), which left code, string tables
/// and relocation records — nearly every byte of a module — uncompressed.
/// The output is standard LZ4 block format; the kernel decodes it with its
/// bounded, fully general decoder (`narf_memory::compress::lz4_decode`,
/// which takes any offset and copies overlapping matches byte by byte).
/// The encoder stays in cargo narf so the build tool needs no kernel crate and
/// no external `lz4` binary.
fn lz4_encode_module(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 255 + 16);
    let mut anchor = 0usize;
    // A match ends at least LZ4_LAST_LITERALS bytes before the end and
    // starts at least LZ4_MFLIMIT before it; a shorter block is all literals.
    let match_limit = input.len().saturating_sub(LZ4_LAST_LITERALS);
    let match_start_limit = input.len().saturating_sub(LZ4_MFLIMIT);
    // `head[hash]` is the newest position with that hash; `prev[pos % W]`
    // links each position to the previous one with the same hash.
    let mut head = vec![u32::MAX; 1 << LZ4_HASH_BITS];
    let mut prev = vec![u32::MAX; LZ4_MAX_OFFSET + 1];
    let window = prev.len();
    let mut inserted = 0usize;
    let mut cursor = 0usize;

    while cursor < match_start_limit {
        // Index every position before `cursor`, then search its chain.
        while inserted < cursor {
            let h = lz4_hash(input, inserted);
            prev[inserted % window] = head[h];
            head[h] = inserted as u32;
            inserted += 1;
        }

        let mut best_len = 0usize;
        let mut best_pos = 0usize;
        let mut candidate = head[lz4_hash(input, cursor)];
        for _ in 0..LZ4_CHAIN_DEPTH {
            if candidate == u32::MAX {
                break;
            }
            let pos = candidate as usize;
            if cursor - pos > LZ4_MAX_OFFSET {
                break;
            }
            // Cheap reject: a longer match must also agree at `best_len`.
            if input[pos + best_len] == input[cursor + best_len] {
                let mut len = 0usize;
                while cursor + len < match_limit && input[pos + len] == input[cursor + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_pos = pos;
                    if cursor + len >= match_limit {
                        break;
                    }
                }
            }
            candidate = prev[pos % window];
        }

        if best_len < LZ4_MIN_MATCH {
            cursor += 1;
            continue;
        }
        push_lz4_sequence(
            &mut out,
            &input[anchor..cursor],
            cursor - best_pos,
            best_len,
        );
        cursor += best_len;
        anchor = cursor;
    }

    let literal_len = input.len() - anchor;
    if literal_len >= 15 {
        out.push(0xf0);
        push_lz4_len(&mut out, literal_len - 15);
    } else {
        out.push((literal_len as u8) << 4);
    }
    out.extend_from_slice(&input[anchor..]);
    out
}

fn compress_module(ko: &Path) -> Result<()> {
    let plain = std::fs::read(ko).with_context(|| format!("read {}", ko.display()))?;
    if plain.is_empty() || plain.len() > MAX_MODULE_FILE_BYTES {
        bail!(
            "module ELF must be 1..={MAX_MODULE_FILE_BYTES} bytes before compression, got {}",
            plain.len()
        );
    }
    let compressed = lz4_encode_module(&plain);
    if compressed.len() > MAX_MODULE_FILE_BYTES {
        bail!(
            "compressed module exceeds {MAX_MODULE_FILE_BYTES}-byte input bound: {}",
            compressed.len()
        );
    }

    let plain_len = u32::try_from(plain.len()).context("module ELF length does not fit u32")?;
    let compressed_len =
        u32::try_from(compressed.len()).context("compressed module length does not fit u32")?;
    let mut envelope = Vec::with_capacity(MODULE_COMPRESSION_HEADER_LEN + compressed.len());
    envelope.extend_from_slice(MODULE_COMPRESSION_MAGIC);
    envelope.extend_from_slice(&MODULE_COMPRESSION_VERSION.to_le_bytes());
    envelope.extend_from_slice(&MODULE_COMPRESSION_LZ4.to_le_bytes());
    envelope.extend_from_slice(&(MODULE_COMPRESSION_HEADER_LEN as u32).to_le_bytes());
    envelope.extend_from_slice(&plain_len.to_le_bytes());
    envelope.extend_from_slice(&compressed_len.to_le_bytes());
    envelope.extend_from_slice(&compressed);
    std::fs::write(ko, envelope).with_context(|| format!("write compressed {}", ko.display()))?;
    Ok(())
}

fn verify_ed25519_module(
    payload: &[u8],
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<()> {
    let digest = blake3::hash(payload);
    let key = ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .map_err(|_| anyhow!("invalid Ed25519 public key"))?;
    key.verify_strict(
        digest.as_bytes(),
        &ed25519_dalek::Signature::from_bytes(signature),
    )
    .map_err(|_| anyhow!("detached module signature does not match payload and public key"))
}

fn verify_mldsa65_module(payload: &[u8], signature: &[u8], public_key: &[u8]) -> Result<()> {
    if public_key.len() != MLDSA65_PUBLIC_KEY_LEN {
        bail!(
            "ML-DSA-65 public key must be {MLDSA65_PUBLIC_KEY_LEN} bytes, got {}",
            public_key.len()
        );
    }
    if signature.len() != MLDSA65_SIGNATURE_LEN {
        bail!(
            "ML-DSA-65 signature must be {MLDSA65_SIGNATURE_LEN} bytes, got {}",
            signature.len()
        );
    }
    narf_crypto::mldsa::verify(
        narf_crypto::mldsa::ParamSet::MlDsa65,
        public_key,
        payload,
        MODULE_MLDSA_CONTEXT,
        signature,
    )
    .map_err(|_| {
        anyhow!(
            "detached ML-DSA-65 module signature does not match payload and public key \
             (signed with context string `narf-module-v2`?)"
        )
    })
}

/// Append the trailer for the signatures given — version 1 for Ed25519
/// alone, version 2 when an ML-DSA-65 signature is present — after
/// checking every one of them against the payload.
fn attach_module_signatures(
    payload: &mut Vec<u8>,
    ed25519: Option<(&[u8; 64], &[u8; 32])>,
    mldsa65: Option<(&[u8], &[u8])>,
) -> Result<()> {
    use sha2::Digest;
    if let Some((signature, public_key)) = ed25519 {
        verify_ed25519_module(payload, signature, public_key)?;
    }
    if let Some((signature, public_key)) = mldsa65 {
        verify_mldsa65_module(payload, signature, public_key)?;
    }
    let start = payload.len();
    if let Some((signature, public_key)) = ed25519 {
        payload.extend_from_slice(signature);
        payload.extend_from_slice(&sha2::Sha256::digest(public_key));
    }
    let Some((signature, public_key)) = mldsa65 else {
        if ed25519.is_none() {
            bail!("no module signature to attach");
        }
        payload.extend_from_slice(&MODULE_TRAILER_VERSION.to_le_bytes());
        payload.extend_from_slice(&MODULE_TRAILER_ALG_ED25519_BLAKE3.to_le_bytes());
        payload.extend_from_slice(MODULE_TRAILER_MAGIC);
        return Ok(());
    };
    payload.extend_from_slice(signature);
    payload.extend_from_slice(&sha2::Sha256::digest(public_key));
    let alg = if ed25519.is_some() {
        MODULE_TRAILER_ALG_ED25519_MLDSA65
    } else {
        MODULE_TRAILER_ALG_MLDSA65
    };
    let trailer_len = (payload.len() - start + 4 + 2 + 2 + 4) as u32;
    payload.extend_from_slice(&trailer_len.to_le_bytes());
    payload.extend_from_slice(&MODULE_TRAILER_VERSION_2.to_le_bytes());
    payload.extend_from_slice(&alg.to_le_bytes());
    payload.extend_from_slice(MODULE_TRAILER_MAGIC);
    Ok(())
}

/// An ML-DSA-65 public key file: raw, or a DER SubjectPublicKeyInfo.
fn read_mldsa65_public_key(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("read module ML-DSA public key {}", path.display()))?;
    if bytes.len() == MLDSA65_PUBLIC_KEY_LEN {
        return Ok(bytes);
    }
    if let Some(raw) = bytes.strip_prefix(&MLDSA65_SPKI_PREFIX[..]) {
        if raw.len() == MLDSA65_PUBLIC_KEY_LEN {
            return Ok(raw.to_vec());
        }
    }
    bail!(
        "module ML-DSA public key {} must be {MLDSA65_PUBLIC_KEY_LEN} raw bytes or an \
         ML-DSA-65 DER SubjectPublicKeyInfo, got {} bytes",
        path.display(),
        bytes.len()
    )
}

/// Signature files for [`sign_module`]: Ed25519, ML-DSA-65, or both.
#[derive(Default)]
struct ModuleSignatureFiles<'a> {
    /// Ed25519 signature and public key.
    ed25519: Option<(&'a Path, &'a Path)>,
    /// ML-DSA-65 signature and public key.
    mldsa65: Option<(&'a Path, &'a Path)>,
}

impl<'a> ModuleSignatureFiles<'a> {
    fn new(
        signature: Option<&'a PathBuf>,
        public_key: Option<&'a PathBuf>,
        mldsa_signature: Option<&'a PathBuf>,
        mldsa_public_key: Option<&'a PathBuf>,
    ) -> Result<Self> {
        let pair = |sig: Option<&'a PathBuf>, key: Option<&'a PathBuf>, what: &str| match (sig, key)
        {
            (Some(sig), Some(key)) => Ok(Some((sig.as_path(), key.as_path()))),
            (None, None) => Ok(None),
            _ => Err(anyhow!(
                "{what} signature and public key must be supplied together"
            )),
        };
        Ok(Self {
            ed25519: pair(signature, public_key, "Ed25519")?,
            mldsa65: pair(mldsa_signature, mldsa_public_key, "ML-DSA-65")?,
        })
    }

    fn is_empty(&self) -> bool {
        self.ed25519.is_none() && self.mldsa65.is_none()
    }

    fn describe(&self) -> &'static str {
        match (self.ed25519.is_some(), self.mldsa65.is_some()) {
            (true, true) => "Ed25519 + ML-DSA-65",
            (false, true) => "ML-DSA-65",
            _ => "Ed25519",
        }
    }
}

fn sign_module(ko: &Path, files: &ModuleSignatureFiles<'_>) -> Result<()> {
    if files.is_empty() {
        bail!("no module signature given");
    }
    let ed25519 = match files.ed25519 {
        Some((signature, public_key)) => {
            let signature_bytes = std::fs::read(signature)
                .with_context(|| format!("read module signature {}", signature.display()))?;
            let public_key_bytes = std::fs::read(public_key)
                .with_context(|| format!("read module public key {}", public_key.display()))?;
            let signature: [u8; 64] = signature_bytes.try_into().map_err(|bytes: Vec<u8>| {
                anyhow!("module signature must be 64 raw bytes, got {}", bytes.len())
            })?;
            let public_key: [u8; 32] = public_key_bytes.try_into().map_err(|bytes: Vec<u8>| {
                anyhow!(
                    "module public key must be 32 raw bytes, got {}",
                    bytes.len()
                )
            })?;
            Some((signature, public_key))
        }
        None => None,
    };
    let mldsa65 = match files.mldsa65 {
        Some((signature, public_key)) => {
            let signature_bytes = std::fs::read(signature)
                .with_context(|| format!("read module ML-DSA signature {}", signature.display()))?;
            Some((signature_bytes, read_mldsa65_public_key(public_key)?))
        }
        None => None,
    };
    let mut image = std::fs::read(ko).with_context(|| format!("read {}", ko.display()))?;
    if image.ends_with(MODULE_TRAILER_MAGIC) {
        bail!(
            "{} already has a NARF module signature trailer",
            ko.display()
        );
    }
    attach_module_signatures(
        &mut image,
        ed25519.as_ref().map(|(s, k)| (s, k)),
        mldsa65.as_ref().map(|(s, k)| (&s[..], &k[..])),
    )?;
    std::fs::write(ko, image).with_context(|| format!("write signed {}", ko.display()))?;
    Ok(())
}

#[cfg(test)]
mod module_signature_tests {
    use super::*;
    use ed25519_dalek::Signer;

    fn decode_lz4(input: &[u8], expected: usize) -> Option<Vec<u8>> {
        let mut output = Vec::with_capacity(expected);
        let mut cursor = 0usize;
        while cursor < input.len() {
            let token = *input.get(cursor)?;
            cursor += 1;
            let mut literal_len = (token >> 4) as usize;
            if literal_len == 15 {
                loop {
                    let extra = *input.get(cursor)? as usize;
                    cursor += 1;
                    literal_len = literal_len.checked_add(extra)?;
                    if extra != 255 {
                        break;
                    }
                }
            }
            let literal_end = cursor.checked_add(literal_len)?;
            output.extend_from_slice(input.get(cursor..literal_end)?);
            cursor = literal_end;
            if cursor == input.len() {
                break;
            }
            let offset =
                u16::from_le_bytes([*input.get(cursor)?, *input.get(cursor + 1)?]) as usize;
            cursor += 2;
            if offset == 0 || offset > output.len() {
                return None;
            }
            let mut match_len = (token & 0x0f) as usize;
            if match_len == 15 {
                loop {
                    let extra = *input.get(cursor)? as usize;
                    cursor += 1;
                    match_len = match_len.checked_add(extra)?;
                    if extra != 255 {
                        break;
                    }
                }
            }
            match_len += LZ4_MIN_MATCH;
            for _ in 0..match_len {
                let byte = output[output.len() - offset];
                output.push(byte);
            }
        }
        (output.len() == expected).then_some(output)
    }

    #[test]
    fn signature_trailer_authenticates_exact_module_payload() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]);
        let public = key.verifying_key().to_bytes();
        let mut image = b"module payload".to_vec();
        let signature = key.sign(blake3::hash(&image).as_bytes()).to_bytes();
        attach_module_signatures(&mut image, Some((&signature, &public)), None).unwrap();

        let trailer = &image[b"module payload".len()..];
        assert_eq!(trailer.len(), 104);
        assert_eq!(&trailer[..64], &signature);
        assert_eq!(&trailer[100..], MODULE_TRAILER_MAGIC);

        let mut changed = b"changed payload".to_vec();
        assert!(attach_module_signatures(&mut changed, Some((&signature, &public)), None).is_err());
    }

    /// The ML-DSA-65 test key: FIPS 204 KeyGen from the seed `00..1f`.
    fn mldsa_seed() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    fn mldsa_pk() -> Vec<u8> {
        narf_crypto::mldsa::public_key(narf_crypto::mldsa::ParamSet::MlDsa65, &mldsa_seed())
            .unwrap()
    }

    fn mldsa_sign(payload: &[u8], ctx: &[u8]) -> Vec<u8> {
        narf_crypto::mldsa::sign(
            narf_crypto::mldsa::ParamSet::MlDsa65,
            &mldsa_seed(),
            payload,
            ctx,
            &narf_crypto::mldsa::DETERMINISTIC,
        )
        .unwrap()
    }

    fn sha3_hex(bytes: &[u8]) -> String {
        narf_crypto::sha3::sha3_256(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The deterministic module signature agrees with OpenSSL 3.5
    /// (`openssl pkeyutl -sign -rawin -pkeyopt deterministic:1
    /// -pkeyopt context-string:narf-module-v2` over "abc" with the key
    /// from `-pkeyopt hexseed:000102…1f`), pinned by SHA3-256; the
    /// kernel smoke `modules/sign` pins the same values.
    #[test]
    fn mldsa65_module_signature_matches_openssl() {
        let pk = mldsa_pk();
        assert_eq!(
            sha3_hex(&pk),
            "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f"
        );
        let sig = mldsa_sign(b"abc", MODULE_MLDSA_CONTEXT);
        assert_eq!(
            sha3_hex(&sig),
            "ab81d228a530931b4610e66985e818cdab578b0dc4e0ee3cac33ca5e90e04ea0"
        );
    }

    fn v2_tail(trailer: &[u8]) -> (u32, u16, u16) {
        let n = trailer.len();
        (
            u32::from_le_bytes(trailer[n - 12..n - 8].try_into().unwrap()),
            u16::from_le_bytes(trailer[n - 8..n - 6].try_into().unwrap()),
            u16::from_le_bytes(trailer[n - 6..n - 4].try_into().unwrap()),
        )
    }

    #[test]
    fn mldsa65_trailer_layout_and_verification() {
        use sha2::Digest;
        let pk = mldsa_pk();
        let payload = b"module payload".to_vec();
        let sig = mldsa_sign(&payload, MODULE_MLDSA_CONTEXT);
        let mut image = payload.clone();
        attach_module_signatures(&mut image, None, Some((&sig, &pk))).unwrap();

        let trailer = &image[payload.len()..];
        assert_eq!(trailer.len(), MLDSA65_SIGNATURE_LEN + 32 + 12);
        assert_eq!(&trailer[..MLDSA65_SIGNATURE_LEN], &sig[..]);
        assert_eq!(
            &trailer[MLDSA65_SIGNATURE_LEN..MLDSA65_SIGNATURE_LEN + 32],
            &sha2::Sha256::digest(&pk)[..]
        );
        assert_eq!(
            v2_tail(trailer),
            (
                trailer.len() as u32,
                MODULE_TRAILER_VERSION_2,
                MODULE_TRAILER_ALG_MLDSA65
            )
        );
        assert!(trailer.ends_with(MODULE_TRAILER_MAGIC));

        // Another payload, another context, a short signature, a
        // wrong-length key: refused before anything is appended.
        let mut other = b"changed payload".to_vec();
        assert!(attach_module_signatures(&mut other, None, Some((&sig, &pk))).is_err());
        assert_eq!(other, b"changed payload");
        let no_ctx = mldsa_sign(&payload, b"");
        let mut image = payload.clone();
        assert!(attach_module_signatures(&mut image, None, Some((&no_ctx, &pk))).is_err());
        assert!(attach_module_signatures(&mut image, None, Some((&sig[1..], &pk))).is_err());
        assert!(attach_module_signatures(&mut image, None, Some((&sig, &pk[1..]))).is_err());
        assert!(attach_module_signatures(&mut image, None, None).is_err());
        assert_eq!(image, payload);
    }

    #[test]
    fn dual_trailer_layout_and_verification() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]);
        let public = key.verifying_key().to_bytes();
        let payload = b"module payload".to_vec();
        let ed = key.sign(blake3::hash(&payload).as_bytes()).to_bytes();
        let pk = mldsa_pk();
        let sig = mldsa_sign(&payload, MODULE_MLDSA_CONTEXT);
        let mut image = payload.clone();
        attach_module_signatures(&mut image, Some((&ed, &public)), Some((&sig, &pk))).unwrap();

        let trailer = &image[payload.len()..];
        assert_eq!(trailer.len(), 64 + 32 + MLDSA65_SIGNATURE_LEN + 32 + 12);
        assert_eq!(&trailer[..64], &ed);
        assert_eq!(&trailer[96..96 + MLDSA65_SIGNATURE_LEN], &sig[..]);
        assert_eq!(
            v2_tail(trailer),
            (
                trailer.len() as u32,
                MODULE_TRAILER_VERSION_2,
                MODULE_TRAILER_ALG_ED25519_MLDSA65
            )
        );

        // Either signature wrong fails the whole attach.
        let mut bad_ed = ed;
        bad_ed[0] ^= 1;
        let mut image = payload.clone();
        assert!(
            attach_module_signatures(&mut image, Some((&bad_ed, &public)), Some((&sig, &pk)))
                .is_err()
        );
        let mut bad_pq = sig.clone();
        bad_pq[10] ^= 1;
        assert!(
            attach_module_signatures(&mut image, Some((&ed, &public)), Some((&bad_pq, &pk)))
                .is_err()
        );
        assert_eq!(image, payload);
    }

    #[test]
    fn sign_module_reads_files_and_refuses_double_signing() {
        let dir = std::env::temp_dir().join(format!(
            "narf-module-mldsa-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ko = dir.join("m.ko");
        let payload = b"\x7fELF module bytes".to_vec();
        std::fs::write(&ko, &payload).unwrap();
        let pk = mldsa_pk();
        let sig_path = dir.join("m.ko.mldsa");
        std::fs::write(&sig_path, mldsa_sign(&payload, MODULE_MLDSA_CONTEXT)).unwrap();
        // The public key as OpenSSL writes it: DER SubjectPublicKeyInfo.
        let pk_path = dir.join("pk.der");
        let mut der = MLDSA65_SPKI_PREFIX.to_vec();
        der.extend_from_slice(&pk);
        std::fs::write(&pk_path, &der).unwrap();
        assert_eq!(read_mldsa65_public_key(&pk_path).unwrap(), pk);
        let bad_path = dir.join("bad.der");
        std::fs::write(&bad_path, &der[1..]).unwrap();
        assert!(read_mldsa65_public_key(&bad_path).is_err());

        let files = ModuleSignatureFiles {
            ed25519: None,
            mldsa65: Some((&sig_path, &pk_path)),
        };
        assert_eq!(files.describe(), "ML-DSA-65");
        sign_module(&ko, &files).unwrap();
        let signed = std::fs::read(&ko).unwrap();
        assert_eq!(
            signed.len(),
            payload.len() + MLDSA65_SIGNATURE_LEN + 32 + 12
        );
        assert!(sign_module(&ko, &files).is_err(), "signed twice");
        assert!(sign_module(&ko, &ModuleSignatureFiles::default()).is_err());
        let half = PathBuf::from("x");
        assert!(ModuleSignatureFiles::new(None, None, Some(&half), None).is_err());
        assert!(ModuleSignatureFiles::new(Some(&half), None, None, None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attach_module_signature_cli_accepts_each_form() {
        use clap::Parser;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: AttachModuleSignatureArgs,
        }
        let ed = [
            "x",
            "--module",
            "m",
            "--signature",
            "s",
            "--public-key",
            "k",
        ];
        let pq = [
            "x",
            "--module",
            "m",
            "--mldsa-signature",
            "s",
            "--mldsa-public-key",
            "k",
        ];
        assert!(Cli::try_parse_from(ed).is_ok());
        assert!(Cli::try_parse_from(pq).is_ok());
        assert!(Cli::try_parse_from(ed.iter().chain(&pq[3..])).is_ok());
        assert!(Cli::try_parse_from(["x", "--module", "m"]).is_err());
        assert!(Cli::try_parse_from(["x", "--module", "m", "--mldsa-signature", "s"]).is_err());
    }

    #[test]
    fn compressed_envelope_is_bounded_lz4_and_round_trips() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "narf-module-compress-{}-{}.ko",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let plain = vec![0x5a; 128 * 1024];
        std::fs::write(&path, &plain).unwrap();
        compress_module(&path).unwrap();
        let envelope = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(&envelope[..8], MODULE_COMPRESSION_MAGIC);
        assert_eq!(
            u32::from_le_bytes(envelope[16..20].try_into().unwrap()) as usize,
            plain.len()
        );
        let compressed_len = u32::from_le_bytes(envelope[20..24].try_into().unwrap()) as usize;
        assert_eq!(
            envelope.len(),
            MODULE_COMPRESSION_HEADER_LEN + compressed_len
        );
        assert!(compressed_len < plain.len());
        let decoded = decode_lz4(&envelope[MODULE_COMPRESSION_HEADER_LEN..], plain.len()).unwrap();
        assert_eq!(decoded, plain);
    }

    /// Walk an LZ4 block's sequences and check the end-of-block rules the
    /// reference decoder relies on: the last match starts at least
    /// 12 bytes before the end and the block ends in at least
    /// 5 literals. Spelled as numbers, not the encoder's constants, so a
    /// wrong constant fails here instead of moving the check with it.
    fn assert_lz4_end_rules(block: &[u8], plain_len: usize) {
        let mut cursor = 0usize;
        let mut produced = 0usize;
        let mut last_match_start = None;
        loop {
            let token = block[cursor];
            cursor += 1;
            let mut literal_len = (token >> 4) as usize;
            if literal_len == 15 {
                loop {
                    let extra = block[cursor] as usize;
                    cursor += 1;
                    literal_len += extra;
                    if extra != 255 {
                        break;
                    }
                }
            }
            cursor += literal_len;
            produced += literal_len;
            if cursor == block.len() {
                if last_match_start.is_some() {
                    assert!(literal_len >= 5, "block ends in a match");
                }
                break;
            }
            cursor += 2;
            let mut match_len = (token & 0x0f) as usize;
            if match_len == 15 {
                loop {
                    let extra = block[cursor] as usize;
                    cursor += 1;
                    match_len += extra;
                    if extra != 255 {
                        break;
                    }
                }
            }
            last_match_start = Some(produced);
            produced += match_len + LZ4_MIN_MATCH;
        }
        assert_eq!(produced, plain_len);
        if let Some(start) = last_match_start {
            assert!(start + 12 <= plain_len, "last match starts too late");
        }
    }

    /// Module-shaped input: code-like repeated phrases at varying distances
    /// (some beyond the 64 KiB window), a pseudo-random stretch that does not
    /// compress, and zero padding.
    fn module_like(len: usize) -> Vec<u8> {
        let phrases: [&[u8]; 4] = [
            b"\x48\x89\xe5\x41\x57\x41\x56\x53\x48\x83\xec\x28",
            b"_ZN26narf_drivers_wireless_rtl7rtlwifi",
            b"\0\0\0\0\0\0\0\0\x02\0\0\0\x0b\0\0\0",
            b"kernel_abi=0x00000000\0license=GPL\0",
        ];
        let mut state = 0x9e37_79b9_u32;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            match state % 7 {
                0..=3 => out.extend_from_slice(phrases[(state >> 8) as usize % 4]),
                4 => out.extend(std::iter::repeat_n(0, (state >> 8) as usize % 300)),
                _ => out.extend_from_slice(&state.to_le_bytes()),
            }
        }
        out.truncate(len);
        out
    }

    #[test]
    fn lz4_encoder_round_trips_and_keeps_end_of_block_rules() {
        let mut inputs: Vec<Vec<u8>> = (0..40).map(|n| vec![0u8; n]).collect();
        inputs.extend((0..40).map(module_like));
        inputs.extend([
            module_like(4096),
            module_like(200_000),
            vec![0xa5; 70_000],
            (0..=255u8).cycle().take(300_000).collect(),
        ]);
        for plain in &inputs {
            let block = lz4_encode_module(plain);
            let decoded = decode_lz4(&block, plain.len())
                .unwrap_or_else(|| panic!("{}-byte input did not decode", plain.len()));
            assert_eq!(&decoded, plain);
            assert_lz4_end_rules(&block, plain.len());
        }
    }

    #[test]
    fn lz4_encoder_finds_matches_beyond_byte_runs() {
        // A repeating 251-byte period has no runs at all; the run-only encoder
        // this replaced left it at full size.
        let plain: Vec<u8> = (0..251u32)
            .map(|i| (i * 97 % 251) as u8)
            .cycle()
            .take(1 << 20)
            .collect();
        assert!(lz4_encode_module(&plain).len() < plain.len() / 50);
        let shaped = module_like(1 << 20);
        assert!(lz4_encode_module(&shaped).len() < shaped.len() / 2);
    }
}

/// Pick a linker that can do `-r` on either target's objects.
///
/// The host `ld` is built for one architecture and refuses a foreign object
/// with "file in wrong format", so an aarch64 module cannot be linked with it
/// on an x86_64 host. LLD is architecture-neutral — it infers the target from
/// the inputs — and `rust-lld` ships with the pinned toolchain's `llvm-tools`
/// component, so preferring it means no cross-binutils to install. `ld.lld`
/// from a system LLVM is an equally good fallback; plain `ld` is last, and
/// works only for a native-arch module.
fn module_linker(root: &Path) -> Result<(String, Vec<String>)> {
    let _ = root;
    // `rust-lld` needs an explicit flavor; the `ld.lld` alias implies GNU.
    if let Ok(sysroot) = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into()))
        .arg("--print")
        .arg("sysroot")
        .output()
    {
        if sysroot.status.success() {
            let base = PathBuf::from(String::from_utf8_lossy(&sysroot.stdout).trim().to_string());
            for host in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
                let candidate = base
                    .join("lib")
                    .join("rustlib")
                    .join(host)
                    .join("bin")
                    .join("rust-lld");
                if candidate.exists() {
                    return Ok((
                        candidate.to_string_lossy().into_owned(),
                        vec!["-flavor".into(), "gnu".into()],
                    ));
                }
            }
        }
    }
    for candidate in ["ld.lld", "lld"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Ok((candidate.to_string(), Vec::new()));
        }
    }
    Ok(("ld".to_string(), Vec::new()))
}

/// Linker script for the module's `ld -r`: fold rustc's per-function and
/// per-object sections back into one section per kind.
///
/// rustc compiles with function and data sections, so every function lands
/// in its own `.text.<mangled name>`, every constant in its own
/// `.rodata..Lanon.<hash>.<n>`, and each of those carries its own
/// `.rela.<name>`, section symbol and section header. Section GC needs that
/// granularity, but it has done its job by the time the output is written:
/// the names alone made `.shstrtab` the largest part of a driver `.ko`
/// (5.3 MiB of rtl.ko), ahead of the 64 bytes of header and 24 of section
/// symbol per section. With the output sections named here, GC still runs
/// per input section, and the survivors are concatenated — the same merge
/// Linux applies to clang-LTO modules in `scripts/module.lds.S`.
///
/// The loader is indifferent to the grouping: it places every `SHF_ALLOC`
/// `PROGBITS`/`NOBITS` section by its flags, applies each `SHT_RELA` to the
/// section its `sh_info` names, and resolves symbols by section index plus
/// value — all of which `ld -r` rewrites consistently. Sections a pattern
/// does not name keep their own output section under their own name; that
/// is how `.modinfo` (read by name), `.narf_kparams` (read by name) and
/// `narf.tests` stay distinct.
///
/// Mergeable strings and constants (`.rodata.str1.1`, `.rodata.cst16`) are
/// collected ahead of `.rodata` so `SHF_MERGE`/`SHF_STRINGS`, which an
/// output section takes as the union of its inputs, never mark ordinary
/// read-only data. `.data.rel.ro` stays apart from `.data`: both are
/// writable to the loader today, but it is what a future `ro_after_init`
/// region would seal. An input section goes to the first description whose
/// pattern matches it, which is what the order here relies on.
const MODULE_LINK_SCRIPT: &str = "\
SECTIONS
{
  .text : { *(.text .text.*) }
  .rodata.str : { *(.rodata.str[0-9]*) }
  .rodata.cst : { *(.rodata.cst[0-9]*) }
  .rodata : { *(.rodata .rodata.*) }
  .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.*) }
}
";

/// Build a module crate into the single relocatable object the loader wants.
///
/// A module crate is `crate-type = ["staticlib"]`, which produces an
/// **archive** — not a loadable object. Three things have to happen to it:
///
///  1. Root the link at the crate's own members. The archive also contains
///     every `core`, `alloc` and `compiler_builtins` object the linker might
///     have wanted; linking all of them would produce a multi-megabyte module
///     out of a hundred bytes of driver, so they are only offered lazily
///     (see below).
///  2. `ld -r` them together. Besides combining the members, this **merges
///     same-named sections** — which matters more than it sounds, because
///     rustc emits one `.modinfo` section per `#[link_section]` static
///     (seven for the reference module) and Linux's module build relies on
///     exactly this merge. The loader tolerates the un-merged form too, but
///     a `.ko` should be the merged one.
///  3. Merge the per-function and per-object sections as well, with
///     [`MODULE_LINK_SCRIPT`], so the object carries a handful of sections
///     instead of one per function.
///
/// A module that calls out-of-line code in `core`, `alloc`,
/// `compiler_builtins` or a dependency crate (a kernel-free library such as
/// `narf-module-rt`) gets that code through the archive itself: it is passed
/// to the link *after* the crate's own members, so the linker extracts only
/// the members that define a still-undefined symbol, transitively — the
/// usual archive semantics, which LLD and GNU ld apply under `-r` too. A
/// module whose only undefined symbols are KABI exports pulls nothing (no
/// archive member defines a `narf_*` export), so its object is unchanged.
/// The link runs with section GC rooted at every global the crate's own
/// objects define, so of an extracted member only the sections the crate
/// reaches survive. Anything the closure cannot satisfy is left undefined
/// and caught by the `nm -u` gate below.
fn build_module(args: &BuildModuleArgs, root: &Path) -> Result<PathBuf> {
    validate_board(args.arch, args.board, false, false)?;
    let triple = args.arch.triple();
    // Board rustflags variant: keep its rlibs out of the generic
    // target dir so alternating generic/raspi4b module builds do
    // not thrash each other's artifacts (see `variant_target_dir`).
    let target_dir = variant_target_dir(root, args.board, false);
    let package_manifest = args
        .manifest_path
        .clone()
        .unwrap_or_else(|| root.join("Cargo.toml"));
    let package = composition::resolve_package(&package_manifest, Some(&args.package))?;
    let stem = package.lib_name.replace('-', "_");
    let mut cargo = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    // `cargo rustc … --crate-type staticlib`, not `cargo build`: a dual-build
    // driver crate declares `crate-type = ["rlib"]` so the built-in path and
    // standalone clippy never try to emit a staticlib (which, outside the
    // kernel link, would need its own allocator + panic handler). The `.ko`
    // build overrides the crate type here, in the `module` config where the
    // crate does not allocate and the `narf_driver!` macro supplies the panic
    // handler. A crate that already declares `staticlib` (the reference
    // test-module) is unaffected — the override names the same type.
    cargo
        .current_dir(root)
        // Explicit kernel rustflags for this board, replacing (never
        // merging) `.cargo/config.toml` — the same set the config
        // file carries for the generic baseline, and the only way
        // a `raspi4b` module drops `+lse` with its kernel. See
        // `kernel_rustflags`.
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            kernel_rustflags(root, args.arch, args.board).join("\u{1f}"),
        )
        .env_remove("RUSTFLAGS")
        .arg("rustc");
    if let Some(manifest) = &args.manifest_path {
        cargo.arg("--manifest-path").arg(manifest);
    }
    cargo
        .arg("-p")
        .arg(&args.package)
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("--release")
        .arg("--target")
        .arg(triple)
        .arg("--crate-type")
        .arg("staticlib")
        .arg("-Z")
        .arg("build-std=core,compiler_builtins,alloc")
        .arg("-Z")
        // `panic_immediate_abort`: a `.ko` can't unwind and the kernel does not
        // export core's `panic_const_*` helpers, so a panic path (e.g. an async
        // state machine's poll-after-complete arm) would otherwise leave those
        // symbols undefined and fail the nm-gate. The feature makes them
        // `#[inline]` aborts — a module traps on panic, codegen'd locally.
        .arg("build-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128,panic_immediate_abort");
    if args.no_default_features {
        cargo.arg("--no-default-features");
    }
    if !args.features.is_empty() {
        cargo.arg("--features").arg(args.features.join(","));
    }
    let status = cargo
        .status()
        .with_context(|| format!("failed to spawn cargo for {}", args.package))?;
    if !status.success() {
        bail!("cargo rustc -p {} failed", args.package);
    }

    let out_dir = target_dir.join(triple).join("release");
    let archive = out_dir.join(format!("lib{stem}.a"));
    if !archive.exists() {
        bail!(
            "{} did not produce {} — is it `crate-type = [\"staticlib\"]`?",
            args.package,
            archive.display()
        );
    }

    // Members belonging to this crate are named `<crate>-<hash>...o`; every
    // other member came from core / compiler_builtins.
    let listing = Command::new("ar")
        .arg("t")
        .arg(&archive)
        .output()
        .context("failed to run `ar t` — is binutils installed?")?;
    if !listing.status.success() {
        bail!("`ar t {}` failed", archive.display());
    }
    let prefix = format!("{stem}-");
    let members: Vec<String> = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .map(str::trim)
        .filter(|m| m.starts_with(&prefix) && m.ends_with(".o"))
        .map(str::to_string)
        .collect();
    if members.is_empty() {
        bail!(
            "no `{prefix}*.o` members in {} — nothing of the crate's own to link",
            archive.display()
        );
    }

    // `ar x` extracts into the working directory, so give it one of its own
    // rather than scattering objects across the target dir.
    let work = out_dir.join(format!("{stem}.ko.d"));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).with_context(|| format!("mkdir {}", work.display()))?;
    let mut extract = Command::new("ar");
    extract.current_dir(&work).arg("x").arg(&archive);
    for m in &members {
        extract.arg(m);
    }
    if !extract.status().context("failed to run `ar x`")?.success() {
        bail!("`ar x` failed to extract members of {}", archive.display());
    }

    let out = args.out.clone().unwrap_or_else(|| {
        let suffix = if args.compress { ".ko.lz4" } else { ".ko" };
        out_dir.join(format!("{stem}{suffix}"))
    });
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating module output directory {}", parent.display()))?;
    }
    let own: Vec<PathBuf> = members.iter().map(|m| work.join(m)).collect();
    let roots = module_defined_globals(&own)?;
    let (linker, linker_args) = module_linker(root)?;
    let mut link = Command::new(&linker);
    link.args(&linker_args);
    // A large crate roots thousands of globals (`-u` below). On a host with
    // a small exec argument limit (a NARF host refuses ~120 KiB of argv
    // with EFAULT) that does not fit, so everything after the flavor goes
    // through an lld response file instead — the same arguments, in order.
    let mut link_args: Vec<std::ffi::OsString> = Vec::new();
    link_args.extend(["-r".into(), "-o".into(), out.clone().into_os_string()]);
    // Section GC, rooted at every global the crate's own objects define. An
    // extracted archive member is a whole codegen unit, most of which the
    // module never reaches — and some of which references helpers the
    // module build deliberately omits (`compiler-builtins-no-f16-f128`
    // leaves core's f16 conversions without `__extendhfsf2`). Discarding
    // the unreachable sections keeps the image small and the `nm -u` gate
    // meaningful. Sections nothing references but the loader reads —
    // `.modinfo`, a `.narf_kparams` static — come from `#[used]` statics,
    // which rustc emits `SHF_GNU_RETAIN`, so GC keeps them; a
    // `.narf_kparams` attached with objcopy after the link is untouched.
    link_args.push("--gc-sections".into());
    // Merge the per-function / per-object sections GC leaves behind.
    let script = work.join("module.lds");
    std::fs::write(&script, MODULE_LINK_SCRIPT)
        .with_context(|| format!("writing {}", script.display()))?;
    link_args.push("-T".into());
    link_args.push(script.into_os_string());
    for name in &roots {
        link_args.push("-u".into());
        link_args.push(name.into());
    }
    link_args.extend(own.iter().map(|o| o.clone().into_os_string()));
    // The archive last: its members are lazy, extracted only to resolve a
    // symbol the crate's own objects (or an already-extracted member) leave
    // undefined. This is how out-of-line `core`/`alloc`/dependency code
    // reaches the `.ko` without dragging in the whole sysroot.
    link_args.push(archive.clone().into_os_string());
    // Inline only a small command line: the NARF host refuses an exec at
    // about 1023 argv entries or 64 KiB of arguments (EFAULT), so a link
    // near either bound goes through a response file.
    let arg_bytes: usize = link_args.iter().map(|a| a.len() + 1).sum();
    if arg_bytes > 32 * 1024 || link_args.len() > 512 {
        // lld response-file quoting: each argument on its own line, quoted,
        // with `\` and `"` escaped.
        let mut rsp = String::new();
        for arg in &link_args {
            let arg = arg
                .to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            rsp.push('"');
            rsp.push_str(&arg);
            rsp.push_str("\"\n");
        }
        let rsp_path = work.join("link.rsp");
        std::fs::write(&rsp_path, rsp)
            .with_context(|| format!("writing {}", rsp_path.display()))?;
        let mut at = std::ffi::OsString::from("@");
        at.push(rsp_path.as_os_str());
        link.arg(at);
    } else {
        link.args(&link_args);
    }
    if !link
        .status()
        .with_context(|| format!("failed to run `{linker} -r`"))?
        .success()
    {
        bail!(
            "`{linker} -r` failed to combine {} object(s)",
            members.len()
        );
    }
    let _ = std::fs::remove_dir_all(&work);

    // A correct `.ko` has only the kernel's C-ABI exports undefined — the
    // loader resolves them through KSYMTAB. If the crate accidentally pulled a
    // real kernel crate into its image (e.g. a dual-build driver built without
    // `--no-default-features`, so the `builtin` deps came along), the object
    // would instead carry a flood of mangled `_ZN…` references no KSYMTAB can
    // satisfy. Catch that here with a clear message, rather than at load time
    // with an opaque MissingSymbol.
    check_module_undefined_symbols(&out, root)?;

    // Every `.ko` must define `narf_module_exit`: `narf_driver!` emits it
    // by default (a no-op unless the driver passes `exit:`), so a missing
    // symbol means the crate bypassed the macro without hand-writing an
    // exit — and the loader would then unload the module with no driver
    // teardown at all, only the bus-teardown sweep.
    check_module_has_exit(&out)?;

    // Attach the expected-CRC table before any stamping, compression or
    // signing, so the signature covers it. See `attach_narf_versions`.
    attach_narf_versions(&out, root, triple, &args.symvers)?;

    if let Some(raw) = &args.kernel_abi {
        let hex = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        let value = u32::from_str_radix(hex, 16)
            .with_context(|| format!("--kernel-abi {raw} is not a 32-bit hex value"))?;
        stamp_kernel_abi(&out, value)?;
        println!("cargo narf build build-module: stamped kernel_abi=0x{value:08x}");
    }

    if args.compress {
        compress_module(&out)?;
        println!("cargo narf build build-module: wrapped module in bounded LZ4 envelope");
    }

    let signatures = ModuleSignatureFiles::new(
        args.signature.as_ref(),
        args.public_key.as_ref(),
        args.mldsa_signature.as_ref(),
        args.mldsa_public_key.as_ref(),
    )?;
    if !signatures.is_empty() {
        sign_module(&out, &signatures)?;
        println!(
            "cargo narf build build-module: attached verified {} signature",
            signatures.describe()
        );
    }

    let size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    println!(
        "cargo narf build build-module: {} -> {} ({size} bytes, {} object(s), {triple})",
        args.package,
        out.display(),
        members.len()
    );
    Ok(out)
}

/// Dual-build driver crates the kernel-test image stages uncompressed as
/// `.ko` fixtures for the `modules/e2e` loadable-driver smokes:
/// (package, guest path, name in the "unavailable" log line).
///
/// Together with [`COMPRESSED_DRIVER_MODULE_FIXTURES`] this is the single
/// list of driver `.ko`s any kernel test loads. `cargo narf ci affected`
/// reads it ([`kernel_test_driver_module_fixtures`]) to decide whether a
/// module-only change must run the `modules/e2e` kernel tests, so a
/// fixture added here is covered by that gate with no second edit.
const RAW_DRIVER_MODULE_FIXTURES: &[(&str, &str, &str)] = &[
    (
        "narf-drivers-net-e1000",
        "lib/modules/narf_drivers_net_e1000.ko",
        "e1000",
    ),
    // The igc/e1000 unload/reload pair smoke
    // (`modules/e2e`: `e2e_igc_module_unload_and_reload`).
    (
        "narf-drivers-net-igc",
        "lib/modules/narf_drivers_net_igc.ko",
        "igc",
    ),
];

/// Whole drivers as loadable modules for the `modules/e2e` registration
/// smokes, staged as `lib/modules/test-fixtures/<guest>.ko.lz4`:
/// (package, guest stem, name in the "unavailable" log line).
const COMPRESSED_DRIVER_MODULE_FIXTURES: &[(&str, &str, &str)] = &[
    ("narf-accel", "intel_npu", "Intel NPU"),
    ("narf-drivers-gpu-intel", "intel_gpu", "Intel GPU"),
    ("narf-drivers-gpu-amdgpu", "amdgpu", "AMD GPU"),
    // The AMD CCP over the PCI, DMA, crypto and DMA engine KABI.
    ("narf-drivers-crypto-ccp", "ccp", "AMD CCP module"),
    ("narf-drivers-net-realtek", "realtek", "RTL8125 module"),
    ("narf-drivers-net-mlx4", "mlx4", "ConnectX-3 module"),
    ("narf-drivers-net-mlx5", "mlx5", "ConnectX-4 module"),
    ("narf-drivers-net-forcedeth", "forcedeth", "nForce module"),
    ("narf-drivers-net-rtl8139", "rtl8139", "RTL8139 module"),
    ("narf-drivers-net-atheros", "atheros", "atl1c module"),
    ("narf-drivers-net-tg3", "tg3", "Tigon3 module"),
    ("narf-drivers-net-vmxnet3", "vmxnet3", "vmxnet3 module"),
    // The whole Atlantic driver (AQC1xx) over the KABI.
    ("narf-drivers-net-aqc1xx", "aqc1xx", "AQC1xx module"),
    // WCN6855 over the KABI.
    ("narf-drivers-wireless-ath11k", "ath11k", "ath11k"),
    // MT7921/MT7922 over the KABI.
    ("narf-drivers-wireless-mt76", "mt76", "mt76"),
    // QCA988X..QCA9377 over the KABI.
    ("narf-drivers-wireless-ath10k", "ath10k", "ath10k"),
    // Every chip owner over the KABI.
    ("narf-drivers-wireless-ath9k", "ath9k", "ath9k"),
    // The brcmfmac PCIe driver (module `brcm`).
    ("narf-drivers-wireless-brcm", "brcmfmac", "brcmfmac"),
    // RTL8821CU/RTL8822BU over the USB KABI.
    ("narf-drivers-wireless-rtw", "rtw88", "rtw88"),
    // The rtlwifi PCIe driver and rtl8xxxu (`modules/e2e/rtl`).
    ("narf-drivers-wireless-rtl", "rtl", "rtl"),
    // Sc / BE20x-BE21x over the KABI.
    ("narf-drivers-wireless-iwlwifi", "iwlwifi", "iwlwifi"),
    (
        "narf-drivers-bluetooth-btintel-pcie",
        "btintel_pcie",
        "Intel PCIe Bluetooth",
    ), // The generic USB HCI transport over the USB and HCI KABI.
    ("narf-drivers-bluetooth-btusb", "btusb", "btusb"),
    // UVC webcams over the USB and video KABI.
    ("narf-drivers-video-uvcvideo", "uvcvideo", "uvcvideo"),
    // LED trigger modules over the LED KABI (`modules/e2e/leds`).
    (
        "narf-drivers-leds-pattern",
        "ledtrig_pattern",
        "ledtrig-pattern",
    ),
    (
        "narf-drivers-leds-transient",
        "ledtrig_transient",
        "ledtrig-transient",
    ),
    (
        "narf-drivers-leds-narf-patterns",
        "ledtrig_narf",
        "ledtrig-narf",
    ),
    ("narf-drivers-leds-gpio", "leds_gpio", "leds-gpio"),
    ("narf-drivers-leds-pwm", "leds_pwm", "leds-pwm"),
    (
        "narf-drivers-leds-activity",
        "ledtrig_activity",
        "ledtrig-activity",
    ),
    ("narf-drivers-leds-cpu", "ledtrig_cpu", "ledtrig-cpu"),
    (
        "narf-drivers-leds-input-events",
        "ledtrig_input_events",
        "ledtrig-input-events",
    ),
    (
        "narf-drivers-leds-backlight",
        "ledtrig_backlight",
        "ledtrig-backlight",
    ),
];

/// Every dual-build driver package whose `.ko` the kernel-test image stages
/// as a `modules/e2e` fixture.
pub(crate) fn kernel_test_driver_module_fixtures() -> impl Iterator<Item = &'static str> {
    RAW_DRIVER_MODULE_FIXTURES
        .iter()
        .chain(COMPRESSED_DRIVER_MODULE_FIXTURES)
        .map(|(package, _, _)| *package)
}

/// The kernel-test subsystems whose smokes load each driver `.ko` fixture
/// above: (package, subsystems). `cargo narf ci affected` runs only these
/// for a module-only change to the package, and `run_boot` builds a
/// fixture only when the boot's `test_subsystem=` filter can select one of
/// them. A fixture with no row here falls back to all of
/// [`MODULE_E2E_SUBSYSTEM`], so a new fixture is never under-tested; give
/// it a row (and its smokes their own `modules/e2e/<name>` subsystem) to
/// narrow it.
const DRIVER_MODULE_FIXTURE_TESTS: &[(&str, &[&str])] = &[
    ("narf-accel", &["modules/e2e/intel-npu"]),
    ("narf-drivers-net-e1000", &["modules/e2e/e1000"]),
    ("narf-drivers-net-igc", &["modules/e2e/igc"]),
    ("narf-drivers-gpu-intel", &["modules/e2e/intel-gpu"]),
    ("narf-drivers-gpu-amdgpu", &["modules/e2e/amdgpu"]),
    ("narf-drivers-crypto-ccp", &["modules/e2e/ccp"]),
    ("narf-drivers-net-realtek", &["modules/e2e/wired"]),
    ("narf-drivers-net-mlx4", &["modules/e2e/wired"]),
    ("narf-drivers-net-mlx5", &["modules/e2e/wired"]),
    ("narf-drivers-net-forcedeth", &["modules/e2e/wired"]),
    ("narf-drivers-net-rtl8139", &["modules/e2e/wired"]),
    ("narf-drivers-net-atheros", &["modules/e2e/wired"]),
    ("narf-drivers-net-tg3", &["modules/e2e/wired"]),
    ("narf-drivers-net-vmxnet3", &["modules/e2e/wired"]),
    ("narf-drivers-net-aqc1xx", &["modules/e2e/aqc1xx"]),
    ("narf-drivers-wireless-ath11k", &["modules/e2e/ath11k"]),
    ("narf-drivers-wireless-mt76", &["modules/e2e/mt76"]),
    ("narf-drivers-wireless-ath10k", &["modules/e2e/ath10k"]),
    ("narf-drivers-wireless-ath9k", &["modules/e2e/ath9k"]),
    ("narf-drivers-wireless-brcm", &["modules/e2e/brcmfmac"]),
    ("narf-drivers-wireless-rtw", &["modules/e2e/rtw88"]),
    ("narf-drivers-wireless-rtl", &["modules/e2e/rtl"]),
    ("narf-drivers-wireless-iwlwifi", &["modules/e2e/iwlwifi"]),
    (
        "narf-drivers-bluetooth-btintel-pcie",
        &["modules/e2e/btintel-pcie"],
    ),
    ("narf-drivers-bluetooth-btusb", &["modules/e2e/btusb"]),
    ("narf-drivers-video-uvcvideo", &["modules/e2e/uvcvideo"]),
    ("narf-drivers-leds-pattern", &["modules/e2e/leds"]),
    ("narf-drivers-leds-transient", &["modules/e2e/leds"]),
    ("narf-drivers-leds-narf-patterns", &["modules/e2e/leds"]),
    ("narf-drivers-leds-gpio", &["modules/e2e/leds"]),
    ("narf-drivers-leds-pwm", &["modules/e2e/leds"]),
    ("narf-drivers-leds-activity", &["modules/e2e/leds"]),
    ("narf-drivers-leds-cpu", &["modules/e2e/leds"]),
    ("narf-drivers-leds-input-events", &["modules/e2e/leds"]),
    ("narf-drivers-leds-backlight", &["modules/e2e/leds"]),
];

/// The kernel-test subtree every driver `.ko` fixture smoke lives under.
pub(crate) const MODULE_E2E_SUBSYSTEM: &str = "modules/e2e";

/// The kernel-test subsystems whose smokes load `package`'s `.ko` fixture
/// (see [`DRIVER_MODULE_FIXTURE_TESTS`]); all of [`MODULE_E2E_SUBSYSTEM`]
/// when the package has no row.
pub(crate) fn driver_module_fixture_tests(package: &str) -> &'static [&'static str] {
    DRIVER_MODULE_FIXTURE_TESTS
        .iter()
        .find(|(p, _)| *p == package)
        .map_or(&[MODULE_E2E_SUBSYSTEM], |(_, tests)| tests)
}

/// CI's filter for `build build-module`: `CI_BUILD_MODULE_CRATES` is
/// `cargo narf ci affected`'s `module_crates` output, a JSON array of the
/// crates whose `.ko` compiles something the diff changed. The
/// `build-module` job walks a fixed list of `.ko`s; with the filter set it
/// builds only the ones named. Unset, empty or `[]` builds
/// everything, so a missing output can only over-build.
fn ci_build_module_selected(package: &str, filter: Option<&str>) -> Result<bool> {
    let Some(filter) = filter.map(str::trim).filter(|f| !f.is_empty()) else {
        return Ok(true);
    };
    let crates: Vec<String> = serde_json::from_str(filter)
        .with_context(|| format!("CI_BUILD_MODULE_CRATES is not a JSON array: {filter:?}"))?;
    Ok(crates.is_empty() || crates.iter().any(|c| c == package))
}

/// The include filters of the `test_subsystem=` entries on a QEMU append
/// line (comma lists, merged); `None` when the line has none, which runs
/// the whole suite.
fn appended_test_subsystems(append: &str) -> Option<Vec<String>> {
    let mut wanted: Option<Vec<String>> = None;
    for word in append.split_whitespace() {
        if let Some(list) = word.strip_prefix("test_subsystem=") {
            wanted.get_or_insert_with(Vec::new).extend(
                list.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
            );
        }
    }
    wanted
}

/// True when a boot whose include filter is `wanted` (see
/// [`appended_test_subsystems`]) can run a smoke under any of `tests`: a
/// test subsystem and a filter overlap when either is the other or a
/// `/`-boundary parent of it — the guest's prefix match one way, and a
/// fallback fixture row (`modules/e2e`) under a narrower filter the other.
/// No filter selects everything.
fn fixture_selected(tests: &[&str], wanted: Option<&[String]>) -> bool {
    let Some(wanted) = wanted else {
        return true;
    };
    let under = |child: &str, parent: &str| {
        child == parent
            || (child.len() > parent.len()
                && child.starts_with(parent)
                && child.as_bytes()[parent.len()] == b'/')
    };
    tests
        .iter()
        .any(|t| wanted.iter().any(|w| under(t, w) || under(w, t)))
}

#[cfg(test)]
mod driver_fixture_filter_tests {
    use super::{
        appended_test_subsystems, ci_build_module_selected, driver_module_fixture_tests,
        fixture_selected, kernel_test_driver_module_fixtures, DRIVER_MODULE_FIXTURE_TESTS,
        MODULE_E2E_SUBSYSTEM,
    };

    #[test]
    fn every_fixture_row_names_a_fixture_under_module_e2e() {
        let fixtures: Vec<&str> = kernel_test_driver_module_fixtures().collect();
        for (package, tests) in DRIVER_MODULE_FIXTURE_TESTS {
            assert!(fixtures.contains(package), "{package} is not a fixture");
            assert!(!tests.is_empty(), "{package} lists no subsystem");
            for t in *tests {
                assert!(
                    t.starts_with(&format!("{MODULE_E2E_SUBSYSTEM}/")),
                    "{package}: {t} is not under {MODULE_E2E_SUBSYSTEM}"
                );
            }
        }
        // A fixture with no row falls back to the whole subtree.
        assert_eq!(
            driver_module_fixture_tests("not-a-fixture"),
            &[MODULE_E2E_SUBSYSTEM]
        );
        assert_eq!(
            driver_module_fixture_tests("narf-drivers-wireless-brcm"),
            &["modules/e2e/brcmfmac"]
        );
    }

    #[test]
    fn append_line_filters_merge_and_ignore_excludes() {
        assert_eq!(appended_test_subsystems(""), None);
        assert_eq!(
            appended_test_subsystems("console=ttyS0 test_subsystem_exclude=drivers/gpu"),
            None
        );
        assert_eq!(
            appended_test_subsystems("a=1 test_subsystem=modules/e2e/rtl,frame test_subsystem=net"),
            Some(vec![
                "modules/e2e/rtl".to_string(),
                "frame".to_string(),
                "net".to_string()
            ])
        );
    }

    #[test]
    fn fixtures_build_only_when_a_selected_test_can_load_them() {
        let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let rtl = &["modules/e2e/rtl"][..];
        // No filter: the whole suite, every fixture.
        assert!(fixture_selected(rtl, None));
        // The fixture's own subsystem, or any parent of it.
        for f in [
            &["modules/e2e/rtl"][..],
            &["modules/e2e"],
            &["modules"],
            &["x", "modules/e2e"],
        ] {
            assert!(fixture_selected(rtl, Some(&w(f))), "{f:?}");
        }
        // Another driver's subsystem, a sibling prefix, or unrelated work.
        for f in [
            &["modules/e2e/rtw88"][..],
            &["modules/e2e/rt"],
            &["drivers/net"],
            &["modules/kabi"],
        ] {
            assert!(!fixture_selected(rtl, Some(&w(f))), "{f:?}");
        }
        // A fallback row (whole subtree) under a narrower filter is kept:
        // the narrow smokes may load it.
        assert!(fixture_selected(
            &[MODULE_E2E_SUBSYSTEM],
            Some(&w(&["modules/e2e/wired"]))
        ));
        assert!(!fixture_selected(
            &[MODULE_E2E_SUBSYSTEM],
            Some(&w(&["drivers/gpu"]))
        ));
    }

    #[test]
    fn ci_build_module_filter_only_narrows_on_a_crate_list() {
        let pkg = "narf-drivers-net-e1000";
        for unset in [None, Some(""), Some("  "), Some("[]")] {
            assert!(ci_build_module_selected(pkg, unset).unwrap(), "{unset:?}");
        }
        assert!(ci_build_module_selected(pkg, Some(r#"["narf-drivers-net-e1000"]"#)).unwrap());
        assert!(!ci_build_module_selected(pkg, Some(r#"["narf-drivers-net-igc"]"#)).unwrap());
        assert!(ci_build_module_selected(pkg, Some("narf-drivers-net-e1000")).is_err());
    }
}

/// Build a dual-build driver crate as a loadable `.ko` (`--no-default-features
/// --features module`) and return its bytes. Used to stage a real driver
/// module into the guest for the loadable-driver e2e smoke.
fn build_module_fixture(package: &str, arch: Arch, root: &Path) -> Result<Vec<u8>> {
    build_module_fixture_with_abi(package, arch, root, None)
}

/// [`build_module_fixture`], wrapped in the bounded LZ4 `NRFCMOD` envelope
/// (`build-module --compress`). The kernel-test initramfs stays resident in
/// guest RAM for the whole boot, so the large driver fixtures ride this way.
fn build_compressed_module_fixture(package: &str, arch: Arch, root: &Path) -> Result<Vec<u8>> {
    build_module_fixture_inner(package, arch, root, None, true)
}

fn build_module_fixture_with_abi(
    package: &str,
    arch: Arch,
    root: &Path,
    kernel_abi: Option<u32>,
) -> Result<Vec<u8>> {
    build_module_fixture_inner(package, arch, root, kernel_abi, false)
}

fn build_module_fixture_inner(
    package: &str,
    arch: Arch,
    root: &Path,
    kernel_abi: Option<u32>,
    compress: bool,
) -> Result<Vec<u8>> {
    let ko_args = BuildModuleArgs {
        arch,
        // Test fixtures load into the generic-baseline kernel.
        board: Board::Generic,
        package: package.into(),
        manifest_path: None,
        out: None,
        features: vec!["module".into()],
        no_default_features: true,
        kernel_abi: kernel_abi.map(|hash| format!("0x{hash:08x}")),
        symvers: Vec::new(),
        compress,
        signature: None,
        public_key: None,
        mldsa_signature: None,
        mldsa_public_key: None,
    };
    let ko = build_module(&ko_args, root)?;
    Ok(std::fs::read(&ko)?)
}

/// Host-side stand-in for the kernel's `kernel_abi!` macro: the same
/// matcher and the same FNV-1a hash expressions, so a helper compiles
/// the real macro invocation from `modules/src/kabi.rs` without any
/// kernel crate. `{MAIN}` is replaced by the caller's `main` body —
/// one per consumer (hash vs symvers) — so the matcher exists exactly
/// once and the two consumers cannot drift apart.
const KABI_HELPER_MACRO: &str = r#"
macro_rules! kernel_abi {
    ($(
        $(#[$meta:meta])*
        $(requires $required_cap:expr;)?
        fn $name:ident ( $($arg:ident : $aty:ty),* $(,)? ) $(-> $ret:ty)? $body:block
    )*) => {
        fn fnv(bytes: &[u8]) -> u32 {
            let mut hash = 0x811c_9dc5u32;
            for byte in bytes {
                hash ^= *byte as u32;
                hash = hash.wrapping_mul(0x0100_0193);
            }
            hash
        }
        fn main() {
{MAIN}
        }
    };
}
"#;

/// The `kernel_abi! { … }` block from `modules/src/kabi.rs`, extracted
/// verbatim. Shared by the hash and symvers helpers so both read the
/// same table.
fn kernel_abi_block(root: &Path) -> Result<String> {
    let path = root.join("modules").join("src").join("kabi.rs");
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading kernel ABI source {}", path.display()))?;
    let start = text
        .find("kernel_abi! {")
        .ok_or_else(|| anyhow!("{} has no kernel_abi! invocation", path.display()))?;
    let marker = "\n// ── In-kernel smokes";
    let end = text[start..]
        .find(marker)
        .map(|offset| start + offset)
        .ok_or_else(|| anyhow!("{} has no end marker after kernel_abi!", path.display()))?;
    Ok(text[start..end].to_string())
}

/// Compile the real `kernel_abi!` block against the stand-in macro and
/// run it, returning its stdout. `stem` disambiguates the scratch files
/// between consumers (`kabi-hash`, `kabi-symvers`); a per-call sequence
/// number disambiguates concurrent calls sharing one stem — the host
/// tests run in parallel threads of one test process, so the pid alone
/// does not (two symvers calls once shared one source/binary pair, and
/// one call's `fs::write` truncated the file while the other's rustc
/// read it, failing the link with "undefined symbol: main").
fn run_kabi_helper(root: &Path, stem: &str, main: &str) -> Result<String> {
    let helper = KABI_HELPER_MACRO.replace("{MAIN}", main) + &kernel_abi_block(root)?;
    let scratch = root.join("target").join("xtask-kabi-hash");
    std::fs::create_dir_all(&scratch).with_context(|| format!("creating {}", scratch.display()))?;
    static HELPER_SEQ: AtomicU64 = AtomicU64::new(0);
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        HELPER_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let source = scratch.join(format!("{stem}-{suffix}.rs"));
    let binary = scratch.join(format!("{stem}-{suffix}"));
    std::fs::write(&source, helper).with_context(|| format!("writing {}", source.display()))?;

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let compiled = Command::new(&rustc)
        .arg("--edition=2024")
        .arg("--crate-name")
        .arg("narf_kabi_hash")
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .with_context(|| format!("running {rustc} for the kernel ABI helper"))?;
    if !compiled.status.success() {
        bail!(
            "kernel ABI helper did not compile:\n{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
    }
    let output = Command::new(&binary)
        .output()
        .with_context(|| format!("running {}", binary.display()))?;
    if !output.status.success() {
        bail!("kernel ABI helper exited with {}", output.status);
    }
    String::from_utf8(output.stdout).context("kernel ABI helper returned non-UTF-8 output")
}

/// `main` body for the hash helper: fold every export's CRC into one
/// `kernel_abi` hash. The body is a string, not code in this file,
/// because it is pasted into the stand-in macro above.
const KABI_HASH_MAIN: &str = r#"
            let mut abi = 0u32;
            $(
                let crc = fnv(concat!(
                    stringify!($name),
                    "(",
                    $(stringify!($aty), ",",)*
                    ")",
                    $("->", stringify!($ret),)?
                ).as_bytes());
                let mut bytes = Vec::from(stringify!($name).as_bytes());
                bytes.extend_from_slice(&crc.to_le_bytes());
                abi = abi.wrapping_add(fnv(&bytes));
            )*
            println!("{abi:08x}");
"#;

/// `main` body for the symvers helper: one `name crc` line per export.
const KABI_SYMVERS_MAIN: &str = r#"
            $(
                let crc = fnv(concat!(
                    stringify!($name),
                    "(",
                    $(stringify!($aty), ",",)*
                    ")",
                    $("->", stringify!($ret),)?
                ).as_bytes());
                println!("{} {:08x}", stringify!($name), crc);
            )*
"#;

/// Compute exactly the ABI hash that `modules/src/kabi.rs` publishes.
///
/// The signature CRCs are built from `stringify!($type)` inside the kernel's
/// `kernel_abi!` macro. Reimplementing Rust token stringification in cargo narf
/// would be a second, subtly different ABI definition, so this helper extracts
/// the real macro invocation and feeds it to a tiny host-side macro with the
/// same matcher and hash expressions. Function bodies remain unexpanded token
/// trees, which means the helper needs none of the kernel crate graph.
fn kernel_abi_hash_from_source(root: &Path) -> Result<u32> {
    let raw = run_kabi_helper(root, "kabi-hash", KABI_HASH_MAIN)?;
    let raw = raw.trim();
    u32::from_str_radix(raw, 16)
        .with_context(|| format!("kernel ABI helper returned invalid hash `{raw}`"))
}

/// Every kernel export's expected CRC, as `(name, crc)` pairs, read
/// from the kernel's own `kernel_abi!` table via the host helper —
/// the symvers table `build-module` stamps into each `.ko`'s
/// `.narf_versions` section. Same source of truth as the whole-table
/// hash; the two cannot drift.
fn kernel_symvers_from_source(root: &Path) -> Result<Vec<(String, u32)>> {
    let out = run_kabi_helper(root, "kabi-symvers", KABI_SYMVERS_MAIN)?;
    let mut symvers = parse_symvers_text(&out)?;
    // Stack-protector runtime pair; CRCs must match
    // modules/src/kabi.rs STACK_CHK_*_CRC (crc_for_signature of the
    // same strings) and the frame's KSYMTAB registration.
    fn fnv(bytes: &[u8]) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        for b in bytes {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }
    symvers.push(("__stack_chk_guard".to_string(), fnv(b"__stack_chk_guard")));
    symvers.push(("__stack_chk_fail".to_string(), fnv(b"__stack_chk_fail()")));
    Ok(symvers)
}

/// The checked-in kernel ABI lock: one `name crc` line per export,
/// sorted by name. It replaces the single whole-table golden hash the
/// host tests used to pin. One opaque number moved with every export,
/// so two PRs that each added an export each set it to a value that
/// was only right without the other, both passed CI on their own base,
/// and main went red after the second merge (four golden fixes between
/// Dec 14 and Dec 16, and more after). With one line per export, PRs that add
/// different exports touch different lines and merge cleanly into a
/// lock that matches the merged table; two PRs that touch the same
/// spot conflict in git before anything merges.
#[cfg(test)]
const KABI_LOCK_PATH: &str = "modules/kabi.lock";

/// Render the lock file for `symvers`, sorted by export name.
#[cfg(test)]
fn render_kabi_lock(symvers: &[(String, u32)]) -> String {
    let mut rows: Vec<&(String, u32)> = symvers.iter().collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from(
        "# Kernel ABI lock: one `export crc` line per entry in the\n\
         # kernel_abi! table (modules/src/kabi.rs), sorted by name.\n\
         # A PR that adds, removes or changes an export updates its own\n\
         # line here. Regenerate with:\n\
         #   NARF_BLESS_KABI=1 cargo test -p cargo-narf kernel_abi_matches_lock\n",
    );
    for (name, crc) in rows {
        out.push_str(&format!("{name} {crc:08x}\n"));
    }
    out
}

/// The whole-table `kernel_abi` hash folded from per-export CRCs, the
/// same fold `KABI_HASH_MAIN` runs (a wrapping sum, so order-free).
#[cfg(test)]
fn kernel_abi_hash_from_symvers(symvers: &[(String, u32)]) -> u32 {
    fn fnv(bytes: &[u8]) -> u32 {
        let mut hash = 0x811c_9dc5u32;
        for byte in bytes {
            hash ^= *byte as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash
    }
    symvers.iter().fold(0u32, |abi, (name, crc)| {
        let mut bytes = Vec::from(name.as_bytes());
        bytes.extend_from_slice(&crc.to_le_bytes());
        abi.wrapping_add(fnv(&bytes))
    })
}

/// Name the exports that differ between the lock and the live table,
/// so a failing check says which line to fix rather than one hash.
#[cfg(test)]
fn kabi_lock_drift(lock: &[(String, u32)], live: &[(String, u32)]) -> Vec<String> {
    use std::collections::BTreeMap;
    let lock: BTreeMap<&str, u32> = lock.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    let live: BTreeMap<&str, u32> = live.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    let mut drift = Vec::new();
    for (name, crc) in &live {
        match lock.get(name) {
            None => drift.push(format!(
                "+ {name} {crc:08x} (in kernel_abi!, missing from the lock)"
            )),
            Some(old) if old != crc => drift.push(format!(
                "~ {name} {old:08x} -> {crc:08x} (signature changed)"
            )),
            Some(_) => {}
        }
    }
    for (name, crc) in &lock {
        if !live.contains_key(name) {
            drift.push(format!(
                "- {name} {crc:08x} (in the lock, gone from kernel_abi!)"
            ));
        }
    }
    drift
}

/// Parse `name crc` lines (`crc` is hex, as printed by the symvers
/// helper). Blank lines and `#` comments are skipped. A malformed
/// line, or a name listed twice with different CRCs, is an error — a
/// symvers file is a build input, and silently accepting a corrupt one
/// would ship a `.ko` the loader must reject.
fn parse_symvers_text(text: &str) -> Result<Vec<(String, u32)>> {
    let mut out: Vec<(String, u32)> = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let name = parts
            .next()
            .ok_or_else(|| anyhow!("symvers line {} is empty", lineno + 1))?;
        let crc = parts
            .next()
            .ok_or_else(|| anyhow!("symvers line {} ({name}) has no CRC", lineno + 1))?;
        if parts.next().is_some() {
            bail!("symvers line {} ({name}) has trailing fields", lineno + 1);
        }
        let crc = u32::from_str_radix(crc, 16).with_context(|| {
            format!(
                "symvers line {} ({name}) has a non-hex CRC `{crc}`",
                lineno + 1
            )
        })?;
        if let Some((_, prev)) = out.iter().find(|(n, _)| n == name) {
            if *prev != crc {
                bail!("symvers lists {name} twice with different CRCs ({prev:08x} vs {crc:08x})");
            }
            continue;
        }
        out.push((name.to_string(), crc));
    }
    if out.is_empty() {
        bail!("symvers table is empty");
    }
    Ok(out)
}

/// Read one `--symvers` file into `(name, crc)` pairs.
fn load_symvers_file(path: &Path) -> Result<Vec<(String, u32)>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading symvers file {}", path.display()))?;
    parse_symvers_text(&text).with_context(|| format!("parsing symvers file {}", path.display()))
}

/// `.narf_versions` entry layout, mirroring Linux's `struct
/// modversion_info` but with NARF's `u32` CRCs: `{ u32 crc; char
/// name[64]; }`, little-endian (all NARF targets are LE), NUL-
/// terminated name, non-alloc — the loader reads it from the raw image
/// bytes at load time and never maps it.
const NARF_VERSIONS_SECTION: &str = ".narf_versions";
const NARF_VERSION_NAME_LEN: usize = 64;
const NARF_VERSION_ENTRY_SIZE: usize = 68;
/// Upper bound on entries per section: far above any real import list,
/// and it keeps the loader's parse allocation bounded.
const NARF_VERSION_MAX_ENTRIES: usize = 4096;

/// Serialize `(name, crc)` pairs into `.narf_versions` bytes: entries
/// sorted by name (deterministic output for a given table), CRC as a
/// little-endian `u32` followed by the NUL-terminated, NUL-padded name.
fn narf_versions_section(entries: &[(String, u32)]) -> Result<Vec<u8>> {
    if entries.len() > NARF_VERSION_MAX_ENTRIES {
        bail!(
            ".narf_versions would carry {} entries, over the {NARF_VERSION_MAX_ENTRIES} bound",
            entries.len()
        );
    }
    let mut sorted: Vec<&(String, u32)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut bytes = Vec::with_capacity(sorted.len() * NARF_VERSION_ENTRY_SIZE);
    for (name, crc) in sorted {
        if name.len() >= NARF_VERSION_NAME_LEN {
            bail!(
                "symbol {name} is {} bytes, too long for a .narf_versions name ({NARF_VERSION_NAME_LEN} bytes incl. NUL)",
                name.len()
            );
        }
        bytes.extend_from_slice(&crc.to_le_bytes());
        let mut field = [0u8; NARF_VERSION_NAME_LEN];
        field[..name.len()].copy_from_slice(name.as_bytes());
        bytes.extend_from_slice(&field);
    }
    Ok(bytes)
}

/// Locate an `objcopy` that can attach a section to a `.ko` of either
/// arch. Prefers the `llvm-objcopy` shipped with the Rust toolchain
/// (`llvm-tools-preview`, same lookup as the UEFI image build); falls
/// back to a system `objcopy` on `$PATH`.
fn versions_objcopy() -> Result<PathBuf> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    if let Ok(output) = Command::new(rustc).args(["--print", "sysroot"]).output() {
        if output.status.success() {
            if let Ok(sysroot) = String::from_utf8(output.stdout) {
                let rustlib = PathBuf::from(sysroot.trim()).join("lib/rustlib");
                if let Ok(entries) = std::fs::read_dir(&rustlib) {
                    if let Some(objcopy) = entries
                        .filter_map(|entry| entry.ok())
                        .map(|entry| entry.path().join("bin/llvm-objcopy"))
                        .find(|path| path.is_file())
                    {
                        return Ok(objcopy);
                    }
                }
            }
        }
    }
    if let Some(objcopy) = which("objcopy") {
        return Ok(objcopy);
    }
    bail!("no llvm-objcopy (install llvm-tools-preview) or objcopy (install binutils) to attach .narf_versions")
}

/// Generate the `.narf_versions` section for a freshly linked `.ko` and
/// attach it with objcopy, between the link and the `--kernel-abi`
/// stamp / compression / signing — so the signature covers it.
///
/// Every undefined symbol in the module gets one entry carrying the
/// CRC from the kernel's own export table (plus any `--symvers`
/// provider tables). An undefined symbol absent from every table fails
/// the build naming the symbol: it is an import no known provider
/// covers, and shipping it would produce a `.ko` the loader must
/// reject. The full kernel table is also written to
/// `target/<triple>/kabi.symvers` so out-of-tree module builds can
/// pass it via `--symvers`.
fn attach_narf_versions(
    ko: &Path,
    root: &Path,
    triple: &str,
    extra_symvers: &[PathBuf],
) -> Result<()> {
    let kernel_table = kernel_symvers_from_source(root)?;
    let symvers_path = root.join("target").join(triple).join("kabi.symvers");
    let artifact = kernel_table
        .iter()
        .map(|(name, crc)| format!("{name} {crc:08x}\n"))
        .collect::<String>();
    if let Some(parent) = symvers_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(&symvers_path, artifact)
        .with_context(|| format!("writing {}", symvers_path.display()))?;

    let mut table: std::collections::HashMap<String, u32> = kernel_table.into_iter().collect();
    for extra in extra_symvers {
        for (name, crc) in load_symvers_file(extra)? {
            match table.get(&name) {
                Some(prev) if *prev != crc => bail!(
                    "{name} has CRC {crc:08x} in {} but {prev:08x} in the kernel table — provider tables must agree",
                    extra.display()
                ),
                Some(_) => {}
                None => {
                    table.insert(name, crc);
                }
            }
        }
    }

    let undefined = module_undefined_symbols(ko)?;
    let mut entries: Vec<(String, u32)> = Vec::with_capacity(undefined.len());
    for name in &undefined {
        match table.get(name) {
            Some(crc) => entries.push((name.clone(), *crc)),
            None => bail!(
                "{name} is undefined in {} but appears in no symvers table — \
                 supply the provider's table with --symvers <path> (name crc per line)",
                ko.display()
            ),
        }
    }
    let section = narf_versions_section(&entries)?;
    let section_file =
        std::env::temp_dir().join(format!("narf-versions-{}.bin", std::process::id()));
    std::fs::write(&section_file, &section)
        .with_context(|| format!("writing {}", section_file.display()))?;
    let objcopy = versions_objcopy()?;
    let attached = run_checked(
        Command::new(&objcopy)
            .arg("--add-section")
            .arg(format!(
                "{NARF_VERSIONS_SECTION}={}",
                section_file.display()
            ))
            .arg(ko),
        &format!("attaching {NARF_VERSIONS_SECTION} to {}", ko.display()),
    );
    let _ = std::fs::remove_file(&section_file);
    attached?;
    println!(
        "cargo narf build build-module: attached {NARF_VERSIONS_SECTION} ({} entries) via {}",
        entries.len(),
        objcopy.display()
    );
    Ok(())
}

/// The kernel-ABI export names a `.ko` is allowed to leave undefined, read
/// from the `kernel_abi! { … }` block in `modules/src/kabi.rs` so the gate
/// can never drift from the surface it guards. Every export there is a
/// `narf_`-prefixed C-ABI function, declared `fn narf_…(` one per line.
fn allowed_kabi_exports(root: &Path) -> Result<Vec<String>> {
    let path = root.join("modules").join("src").join("kabi.rs");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let mut names = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("fn narf_") {
            if let Some(end) = rest.find('(') {
                let ident = &rest[..end];
                if !ident.is_empty()
                    && ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    names.push(format!("narf_{ident}"));
                }
            }
        }
    }
    if names.is_empty() {
        bail!("found no kernel-ABI exports in {}", path.display());
    }
    // Compiler-runtime symbols every stack-protected module
    // references; registered in KSYMTAB by the frame at boot
    // (frame/src/canary.rs), not part of the narf_* KABI surface.
    names.push("__stack_chk_guard".to_string());
    names.push("__stack_chk_fail".to_string());
    Ok(names)
}

/// List a relocatable object's undefined symbols via `nm`/`llvm-nm`. `nm`
/// reads any architecture's ELF symbol table, so this works for a foreign-arch
/// `.ko` on the host (unlike the linker, which is arch-bound).
fn module_undefined_symbols(ko: &Path) -> Result<Vec<String>> {
    for nm in ["nm", "llvm-nm"] {
        match Command::new(nm).arg("-u").arg(ko).output() {
            Ok(o) if o.status.success() => {
                return Ok(String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| l.trim().rsplit(char::is_whitespace).next())
                    .map(str::to_string)
                    .filter(|s| !s.is_empty())
                    .collect());
            }
            _ => continue,
        }
    }
    bail!("could not run `nm -u` (install binutils or llvm-tools)")
}

/// The global symbols the given objects define, via `nm -g --defined-only`.
/// These are the GC roots of a module link: everything the crate itself
/// defines (its lifecycle entry points, probe thunks, `#[no_mangle]`
/// globals), so only code pulled in from the archive and reachable from none
/// of it is discarded.
fn module_defined_globals(objects: &[PathBuf]) -> Result<Vec<String>> {
    for nm in ["nm", "llvm-nm"] {
        let mut cmd = Command::new(nm);
        cmd.arg("-g").arg("--defined-only").args(objects);
        match cmd.output() {
            Ok(o) if o.status.success() => {
                let mut names: Vec<String> = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    // `<addr> <type> <name>`; skip the `file.o:` headers that
                    // multi-object output interleaves.
                    .filter(|l| !l.trim_end().ends_with(':'))
                    .filter_map(|l| l.split_whitespace().nth(2))
                    .map(str::to_string)
                    .collect();
                names.sort();
                names.dedup();
                return Ok(names);
            }
            _ => continue,
        }
    }
    bail!("could not run `nm -g --defined-only` (install binutils or llvm-tools)")
}

/// Fail the build if the `.ko` leaves any symbol undefined that is not a
/// kernel-ABI export. See the call site for why.
fn check_module_undefined_symbols(ko: &Path, root: &Path) -> Result<()> {
    let allowed = allowed_kabi_exports(root)?;
    let undefined = module_undefined_symbols(ko)?;
    let offenders: Vec<&String> = undefined
        .iter()
        .filter(|s| !allowed.iter().any(|a| a == *s))
        .collect();
    if !offenders.is_empty() {
        bail!(
            "{} leaves {} symbol(s) undefined that KSYMTAB cannot resolve: {}\n\
             a dual-build driver must be built with `--no-default-features --features module` \
             so no kernel crate is linked in; only the C-ABI exports in modules/src/kabi.rs \
             may be left undefined",
            ko.display(),
            offenders.len(),
            offenders
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

/// Fail the build if the `.ko` does not define `narf_module_exit`. The
/// loader only runs an exit it can resolve by name, so a module without
/// one unloads with no driver teardown. `narf_driver!` emits the exit by
/// default; a crate that bypasses the macro must define it by hand (as
/// `modules/test-module` does).
fn check_module_has_exit(ko: &Path) -> Result<()> {
    for nm in ["nm", "llvm-nm"] {
        match Command::new(nm)
            .arg("-g")
            .arg("--defined-only")
            .arg(ko)
            .output()
        {
            Ok(o) if o.status.success() => {
                let has_exit = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| l.split_whitespace().nth(2))
                    .any(|s| s == "narf_module_exit");
                if !has_exit {
                    bail!(
                        "{} defines no `narf_module_exit` — the loader would unload it with no driver teardown; \
                         use `narf_driver!` (which emits the exit by default) or define the symbol by hand",
                        ko.display()
                    );
                }
                return Ok(());
            }
            _ => continue,
        }
    }
    bail!("could not run `nm -g --defined-only` (install binutils or llvm-tools)")
}

#[cfg(test)]
mod narf_versions_tests {
    use super::*;

    /// Workspace root for tests: `cargo test` runs with the package dir
    /// as cwd, so locate the checkout from the manifest dir instead of
    /// relying on the current directory.
    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root exists")
    }

    #[test]
    fn kernel_abi_matches_lock() {
        // The kernel ABI is pinned per export in `modules/kabi.lock`, not
        // as one whole-table hash, so parallel PRs that add different
        // exports merge into a lock that still matches (see
        // KABI_LOCK_PATH). Any export add/remove/signature change needs
        // its line updated in the same PR; NARF_BLESS_KABI=1 rewrites it.
        let root = workspace_root();
        let live = kernel_symvers_from_source(&root).unwrap();
        let rendered = render_kabi_lock(&live);
        let path = root.join(KABI_LOCK_PATH);
        if std::env::var_os("NARF_BLESS_KABI").is_some() {
            std::fs::write(&path, &rendered).unwrap();
            return;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let lock = parse_symvers_text(&text).unwrap();
        let drift = kabi_lock_drift(&lock, &live);
        assert!(
            drift.is_empty(),
            "{KABI_LOCK_PATH} does not match the kernel_abi! table:\n{}\n\
             Update those lines, or run \
             `NARF_BLESS_KABI=1 cargo test -p cargo-narf kernel_abi_matches_lock`.",
            drift.join("\n")
        );
        assert_eq!(
            text, rendered,
            "{KABI_LOCK_PATH} has the right exports but is not in canonical \
             form (sorted, lower-case hex, header); rerun with NARF_BLESS_KABI=1"
        );
    }

    #[test]
    fn kernel_abi_hash_matches_lock() {
        // The whole-table hash the kernel publishes is the order-free
        // fold of the per-export CRCs, so the lock fixes it too. This
        // keeps the hash helper honest without a golden number of its
        // own that parallel PRs would fight over. The stack-protector
        // pair is in the symvers table (and so the lock) but outside the
        // kernel_abi! block the hash folds, so it is left out here.
        let root = workspace_root();
        let text = std::fs::read_to_string(root.join(KABI_LOCK_PATH)).unwrap();
        let lock: Vec<(String, u32)> = parse_symvers_text(&text)
            .unwrap()
            .into_iter()
            .filter(|(name, _)| !matches!(name.as_str(), "__stack_chk_guard" | "__stack_chk_fail"))
            .collect();
        assert_eq!(
            kernel_abi_hash_from_source(&root).unwrap(),
            kernel_abi_hash_from_symvers(&lock)
        );
    }

    #[test]
    fn kabi_lock_merges_parallel_additions() {
        // The case that broke main four times: two branches each add one
        // export to the same base. Each branch's lock is right for its
        // own table, and git's line merge of the two (rows in sorted
        // order, far apart) is exactly the lock for the merged table.
        let base = vec![
            ("narf_a".to_string(), 1u32),
            ("narf_m".to_string(), 2),
            ("narf_z".to_string(), 3),
        ];
        let mut left = base.clone();
        left.push(("narf_c".to_string(), 4));
        let mut right = base.clone();
        right.push(("narf_x".to_string(), 5));
        let mut merged = left.clone();
        merged.push(("narf_x".to_string(), 5));
        // Each side differs from the base by one inserted line.
        let base_lines: Vec<String> = render_kabi_lock(&base).lines().map(String::from).collect();
        let left_lines: Vec<String> = render_kabi_lock(&left).lines().map(String::from).collect();
        let right_lines: Vec<String> = render_kabi_lock(&right).lines().map(String::from).collect();
        let merged_text = render_kabi_lock(&merged);
        let union: std::collections::BTreeSet<&String> =
            left_lines.iter().chain(right_lines.iter()).collect();
        assert_eq!(left_lines.len(), base_lines.len() + 1);
        assert_eq!(right_lines.len(), base_lines.len() + 1);
        assert_eq!(union.len(), merged_text.lines().count());
        assert!(kabi_lock_drift(&parse_symvers_text(&merged_text).unwrap(), &merged).is_empty());
        // And the old single golden really did differ per side.
        assert_ne!(
            kernel_abi_hash_from_symvers(&left),
            kernel_abi_hash_from_symvers(&merged)
        );
    }

    #[test]
    fn kabi_lock_drift_names_each_change() {
        let lock = vec![("narf_a".to_string(), 1u32), ("narf_b".to_string(), 2)];
        let live = vec![("narf_b".to_string(), 9u32), ("narf_c".to_string(), 3)];
        let drift = kabi_lock_drift(&lock, &live);
        assert_eq!(drift.len(), 3);
        assert!(drift.iter().any(|d| d.starts_with("~ narf_b")));
        assert!(drift.iter().any(|d| d.starts_with("+ narf_c")));
        assert!(drift.iter().any(|d| d.starts_with("- narf_a")));
    }

    #[test]
    fn symvers_table_matches_kabi_exports() {
        // The symvers table and the `nm -u` gate read the same
        // `kernel_abi!` block, so their name sets must agree exactly —
        // otherwise `build-module` would attach CRCs for symbols the
        // gate allows (or miss ones it allows).
        let root = workspace_root();
        let symvers = kernel_symvers_from_source(&root).unwrap();
        let mut names: Vec<&str> = symvers.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        let mut expected = allowed_kabi_exports(&root).unwrap();
        expected.sort();
        assert_eq!(
            names,
            expected.iter().map(String::as_str).collect::<Vec<_>>()
        );
    }

    #[test]
    fn symvers_crc_matches_independent_fnv_oracle() {
        // Independent FNV-1a over the exact signature string the
        // `kernel_abi!` macro feeds `crc_for_signature` — guards the
        // host-helper trick against a stringification drift. The
        // helper's output is authoritative; this oracle pins one
        // instance of it.
        fn fnv(bytes: &[u8]) -> u32 {
            let mut h = 0x811c_9dc5u32;
            for b in bytes {
                h ^= *b as u32;
                h = h.wrapping_mul(0x0100_0193);
            }
            h
        }
        let symvers = kernel_symvers_from_source(&workspace_root()).unwrap();
        let crc = symvers
            .iter()
            .find(|(n, _)| n == "narf_printk")
            .expect("narf_printk is exported")
            .1;
        assert_eq!(crc, fnv(b"narf_printk(*const u8,usize,)->i32"));
    }

    #[test]
    fn symvers_parser_accepts_and_rejects() {
        let ok = parse_symvers_text("# comment\n\nnarf_printk 0123abcd\nnarf_kmalloc deadbeef\n")
            .unwrap();
        assert_eq!(
            ok,
            vec![
                ("narf_printk".to_string(), 0x0123_abcd),
                ("narf_kmalloc".to_string(), 0xdead_beef),
            ]
        );
        assert!(parse_symvers_text("narf_printk nothex\n").is_err());
        assert!(parse_symvers_text("narf_printk\n").is_err());
        assert!(parse_symvers_text("narf_printk 0123abcd extra\n").is_err());
        assert!(parse_symvers_text("").is_err());
        // Same CRC twice is fine; conflicting CRCs are an error.
        assert!(parse_symvers_text("narf_printk 0123abcd\nnarf_printk 0123abcd\n").is_ok());
        assert!(parse_symvers_text("narf_printk 0123abcd\nnarf_printk 4567abcd\n").is_err());
    }

    #[test]
    fn versions_section_layout_is_linux_shaped() {
        let bytes = narf_versions_section(&[
            ("narf_b".to_string(), 0x0200_0000),
            ("narf_a".to_string(), 0x0100_0000),
        ])
        .unwrap();
        // Sorted by name, 68 bytes per entry: LE CRC, then the
        // NUL-terminated, NUL-padded 64-byte name.
        assert_eq!(bytes.len(), 2 * NARF_VERSION_ENTRY_SIZE);
        assert_eq!(&bytes[0..4], &0x0100_0000u32.to_le_bytes());
        assert_eq!(&bytes[4..10], b"narf_a");
        assert_eq!(bytes[10], 0);
        assert!(bytes[11..68].iter().all(|b| *b == 0));
        assert_eq!(&bytes[68..72], &0x0200_0000u32.to_le_bytes());
        assert_eq!(&bytes[72..78], b"narf_b");
        // A name that leaves no room for the NUL terminator is rejected.
        let long = "n".repeat(NARF_VERSION_NAME_LEN);
        assert!(narf_versions_section(&[(long, 1)]).is_err());
    }
}

/// Canonical kernel rustflags per arch, mirroring `.cargo/config.toml`.
///
/// We set these explicitly through `CARGO_ENCODED_RUSTFLAGS` instead of letting
/// cargo read them from `.cargo/config.toml`, because cargo CONCATENATES the
/// `rustflags` arrays of every config file it finds walking up from the cwd. A
/// git worktree created under the main checkout (e.g. `.claude/worktrees/<name>`)
/// therefore sees the worktree's config AND the parent checkout's identical
/// config, doubling every flag — including `-Tbuild/linker/<arch>.ld`. A linker
/// script applied twice re-runs its `SECTIONS` block, which re-runs
/// `. = KERNEL_LOAD_BASE` and slams `.kaslr_relocs` / `.kernel_bounds` back onto
/// `.boot`, failing the link with section-overlap errors. An explicit
/// `CARGO_ENCODED_RUSTFLAGS` REPLACES (never merges) config rustflags, so the
/// build is identical from the main checkout or any nested worktree.
///
/// Keep this in sync with `[build]` + `[target.<triple>]` in
/// `.cargo/config.toml`. The config file carries the GENERIC
/// baseline (aarch64 `+lse`); the `raspi4b` board's `-lse` exists
/// only here, because cargo config has no per-board axis — a Pi
/// build goes through `cargo narf --board raspi4b`, never raw
/// cargo against the config file.
fn kernel_rustflags(root: &Path, arch: Arch, board: Board) -> Vec<String> {
    let mut f = [
        "--remap-path-prefix",
        ".=.",
        "-C",
        "relocation-model=static",
        "-C",
        "link-arg=--emit-relocs",
        // Stack canaries (frame/src/canary.rs): compiler-emitted
        // guard check in every non-trivial frame, both arches and
        // module builds. The lowering references the global
        // __stack_chk_guard/__stack_chk_fail pair on both kernel
        // targets; modules resolve them through KSYMTAB.
        "-Z",
        "stack-protector=strong",
        // A frame record in every function (Linux
        // CONFIG_FRAME_POINTER's KBUILD_RUSTFLAGS), which perf's
        // kernel call chains and the panic backtrace follow
        // (scheduler/src/unwind.rs). Without it LLVM uses RBP / X29
        // as an ordinary register on both kernel targets.
        "-C",
        "force-frame-pointers=yes",
        // Compiler frame accounting for the stack-frame budget gate
        // (dev/frame_budget.rs): LLVM records every function's frame
        // size in a non-alloc .stack_sizes section. Both arches, so
        // the gate is not x86_64-only like the prologue scan it
        // replaced.
        "-Z",
        "emit-stack-sizes",
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();
    match arch {
        Arch::X86_64 => f.extend([
            "-C".into(),
            "code-model=kernel".into(),
            "-C".into(),
            format!(
                "link-arg=-T{}",
                root.join("build/linker/x86_64.ld").display()
            ),
            "-C".into(),
            "link-arg=--gc-sections".into(),
            "-C".into(),
            "link-arg=--build-id=sha1".into(),
            "-Z".into(),
            "plt=no".into(),
            "--cfg".into(),
            "curve25519_dalek_backend=\"serial\"".into(),
            "--cfg".into(),
            "poly1305_force_soft".into(),
            "--cfg".into(),
            "aes_force_soft".into(),
            "--cfg".into(),
            "polyval_force_soft".into(),
        ]),
        Arch::Aarch64 => f.extend([
            "-C".into(),
            "code-model=small".into(),
            "-C".into(),
            // `+lse` on the generic baseline; `-lse` for raspi4b
            // (Cortex-A72, ARMv8.0 — no LSE atomics). The ONLY
            // flag the board axis changes.
            board.aarch64_lse_feature().into(),
            "-C".into(),
            format!(
                "link-arg=-T{}",
                root.join("build/linker/aarch64.ld").display()
            ),
            "-C".into(),
            "link-arg=--gc-sections".into(),
            "-C".into(),
            "link-arg=--build-id=sha1".into(),
        ]),
    }
    if arch == Arch::Aarch64 && board == Board::Panther {
        // Pixel 7 (#5675): DRAM starts at 0x8000_0000 and the
        // first reserved carveout is at 0x9000_0000, so the image
        // links at 0x8008_0000 (the generic text_offset above the
        // DRAM base) and must not physically relocate — the
        // generic DTB picker's fallback probes and target window
        // assume QEMU/Pi RAM. KIMAGE_VOFFSET shifts down by the
        // same 0x4000_0000 the load base moved up, so the image
        // VA, slide window, and module window are bit-identical
        // to generic; `kaslr::KERNEL_LINK_BASE` follows via the
        // cfg. The cfg also moves the linear-map end and image
        // window base in narf-memory. Generic/raspi4b flags are
        // untouched.
        f.extend([
            "--cfg".into(),
            "narf_board_panther".into(),
            "-C".into(),
            "link-arg=--defsym=NARF_KERNEL_LOAD_BASE=0x80080000".into(),
            "-C".into(),
            "link-arg=--defsym=NARF_KIMAGE_VOFFSET=0xffffff7f40000000".into(),
            "-C".into(),
            "link-arg=--defsym=NARF_KASLR_PHYS_ENABLE=0".into(),
            // Right-sized table reserves for the 64 MiB boot
            // partition. At opt-level 3 the filled tables were
            // ~1.2 MiB reloc / ~3.4 MiB kallsyms, but the
            // panther profile's opt-level "z" inlines far
            // less, so the symbol count — and the kallsyms
            // table — grows even as .text shrinks: measured
            // 1,364,100 bytes of reloc and 7,552,975 bytes of
            // kallsyms in the panther build (2026-12-31) —
            // well past the 5 MiB first cut, which was sized
            // from the opt-level 3 table. Hence 2 MiB reloc /
            // 9 MiB kallsyms. The zero tails compress to
            // almost nothing, so this trims Image/RAM
            // footprint, not packed size; the patch pass
            // fails the build loudly if a table outgrows its
            // reserve as GS201 drivers land. `--icf=safe`
            // folds only functions whose address is never
            // taken, so function-pointer identity (the reason
            // `--icf=all` is rejected for native) is
            // preserved; folded symbols share an address,
            // which only affects symbolisation.
            "-C".into(),
            "link-arg=--defsym=NARF_KASLR_RELOC_RESERVE=0x200000".into(),
            "-C".into(),
            "link-arg=--defsym=NARF_KALLSYMS_RESERVE=0x900000".into(),
            "-C".into(),
            "link-arg=--icf=safe".into(),
        ]);
    }
    f
}

/// Extra rustflags for `--native`: tune for the build host's CPU
/// with every optimization that is safe in kernel context.
///
/// `-C target-cpu=native` alone is NOT safe here. The x86_64
/// kernel target is soft-float with SSE/AVX disabled
/// (`x86_64-unknown-none` target spec), and a native CPU would
/// re-enable them: the compiler could then auto-vectorize general
/// kernel code with AVX/AVX-512, clobbering userspace FPU state
/// on paths that never save it (the kernel SIMD guard does not
/// exist yet; the soft crypto cfgs in `kernel_rustflags` pin
/// those crates for the same reason). So native keeps the CPU's
/// scheduling model, tuning, and integer instruction selection
/// (BMI/BMI2, LZCNT, POPCNT, MOVBE, ERMS string ops, …) and
/// explicitly re-disables FP/SIMD codegen. Verified by probe:
/// a copy/sum fixture compiled with these flags on the pinned
/// nightly emits zero xmm/ymm/zmm instructions.
///
/// aarch64 keeps the baseline NEON/FP the target already allows
/// (and the generic baseline's `+lse` from `kernel_rustflags` —
/// `--native` conflicts with `--board raspi4b`, so native never
/// produces the Pi image; the Pi baseline is `--board raspi4b`
/// alone), and disables SVE/SVE2, whose register state the
/// kernel does not save/restore.
///
/// `-O3` to the linker (rust-lld) optimizes section layout/
/// relaxation; `--gc-sections` is already in the base flags.
/// ICF is deliberately not enabled: folding identical functions
/// can break function-pointer identity assumptions.
fn native_rustflags(arch: Arch) -> Vec<String> {
    let mut f: Vec<String> = ["-C", "target-cpu=native", "-C", "link-arg=-O3"]
        .into_iter()
        .map(str::to_string)
        .collect();
    match arch {
        Arch::X86_64 => f.extend([
            "-C".into(),
            "target-feature=+soft-float,-sse,-sse2,-sse3,-ssse3,-sse4.1,-sse4.2,-avx,-avx2,-avx512f,-avx512bw,-avx512cd,-avx512dq,-avx512vl,-fma,-f16c"
                .into(),
        ]),
        Arch::Aarch64 => f.extend(["-C".into(), "target-feature=-sve,-sve2".into()]),
    }
    f
}

/// `--native` is only meaningful when the target arch is the
/// build host's arch: `target-cpu=native` describes the host
/// CPU, so cross-building with it would tune for the wrong
/// machine (or fail in rustc). Pure over its inputs so the
/// rejection is fixture-testable.
fn validate_native(args: &BuildArgs, host_arch: &str) -> Result<()> {
    if !args.native {
        return Ok(());
    }
    if args.debug {
        bail!("--native selects the optimized native profile and conflicts with --debug");
    }
    if args.kasan {
        bail!(
            "--native conflicts with --kasan (sanitizer instrumentation is not a \
             native-optimized build)"
        );
    }
    let target_arch = match args.arch {
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    };
    if host_arch != target_arch {
        bail!(
            "--native tunes for the build host CPU ({host_arch}) but --arch is {target_arch}; \
             build on a {target_arch} host or drop --native"
        );
    }
    Ok(())
}

#[cfg(test)]
mod native_profile_tests {
    use super::*;

    fn native_args(arch: Arch) -> BuildArgs {
        // BuildArgs has no Default; parse through clap like the CLI.
        let mut args = BuildArgs::parse_from(["cargo-narf", "--native"]);
        args.arch = arch;
        args
    }

    #[test]
    fn x86_native_keeps_simd_guard() {
        let flags = native_rustflags(Arch::X86_64).join(" ");
        assert!(flags.contains("target-cpu=native"));
        // The soft-float/SIMD guard is the whole point: native
        // must never re-enable FP/SIMD codegen in the kernel.
        for guard in ["+soft-float", "-sse2", "-avx", "-avx2", "-avx512f", "-fma"] {
            assert!(flags.contains(guard), "missing {guard}: {flags}");
        }
    }

    #[test]
    fn aarch64_native_disables_sve_only() {
        let flags = native_rustflags(Arch::Aarch64).join(" ");
        assert!(flags.contains("target-cpu=native"));
        assert!(flags.contains("-sve"));
        assert!(flags.contains("-sve2"));
        // Baseline NEON/FP and +lse stay as the base flags set them.
        assert!(!flags.contains("-neon"));
        assert!(!flags.contains("-lse"));
    }

    #[test]
    fn native_rejects_cross_arch_debug_and_kasan() {
        assert!(validate_native(&native_args(Arch::X86_64), "x86_64").is_ok());
        assert!(validate_native(&native_args(Arch::Aarch64), "aarch64").is_ok());
        assert!(validate_native(&native_args(Arch::Aarch64), "x86_64").is_err());
        assert!(validate_native(&native_args(Arch::X86_64), "aarch64").is_err());
        let mut args = native_args(Arch::X86_64);
        args.debug = true;
        assert!(validate_native(&args, "x86_64").is_err());
        let mut args = native_args(Arch::X86_64);
        args.kasan = true;
        assert!(validate_native(&args, "x86_64").is_err());
        // Non-native builds are never rejected here.
        let plain = BuildArgs::parse_from(["cargo-narf", "--debug"]);
        assert!(validate_native(&plain, "aarch64").is_ok());
    }
}

#[cfg(test)]
mod board_profile_tests {
    use super::*;

    fn flags(arch: Arch, board: Board) -> Vec<String> {
        kernel_rustflags(Path::new("/narf"), arch, board)
    }

    #[test]
    fn generic_aarch64_keeps_lse() {
        let f = flags(Arch::Aarch64, Board::Generic).join(" ");
        assert!(f.contains("target-feature=+lse"), "{f}");
        assert!(!f.contains("-lse"), "{f}");
    }

    #[test]
    fn raspi4b_drops_lse_and_changes_nothing_else() {
        let generic = flags(Arch::Aarch64, Board::Generic);
        let pi = flags(Arch::Aarch64, Board::Raspi4b);
        let pi_joined = pi.join(" ");
        // Explicit `-lse` pins the ARMv8.0 baseline (and keeps
        // `cfg(target_feature = "lse")` false for the LL/SC
        // fallbacks); no `+lse` anywhere.
        assert!(pi_joined.contains("target-feature=-lse"), "{pi_joined}");
        assert!(!pi_joined.contains("+lse"), "{pi_joined}");
        // The board axis changes exactly one flag token: same
        // target, code model, linker script, and reloc flags.
        assert_eq!(generic.len(), pi.len());
        let differing: Vec<_> = generic.iter().zip(&pi).filter(|(g, p)| g != p).collect();
        assert_eq!(differing.len(), 1, "{differing:?}");
        assert_eq!(differing[0].0, "target-feature=+lse");
        assert_eq!(differing[0].1, "target-feature=-lse");
    }

    #[test]
    fn panther_moves_load_base_and_keeps_lse() {
        let generic = flags(Arch::Aarch64, Board::Generic);
        let panther = flags(Arch::Aarch64, Board::Panther);
        // Generic flags are a strict prefix: panther only appends.
        assert_eq!(&panther[..generic.len()], &generic[..]);
        let joined = panther.join(" ");
        assert!(joined.contains("target-feature=+lse"), "{joined}");
        assert!(joined.contains("narf_board_panther"), "{joined}");
        assert!(
            joined.contains("--defsym=NARF_KERNEL_LOAD_BASE=0x80080000"),
            "{joined}"
        );
        assert!(
            joined.contains("--defsym=NARF_KIMAGE_VOFFSET=0xffffff7f40000000"),
            "{joined}"
        );
        assert!(
            joined.contains("--defsym=NARF_KASLR_PHYS_ENABLE=0"),
            "{joined}"
        );
        // Right-sized reserves for the boot partition
        // (kallsyms 9 MiB: opt-level "z" inlines less, so
        // the table outgrows the 5 MiB first cut); generic
        // keeps the linker script's 4 MiB / 8 MiB defaults
        // and carries no ICF flag.
        assert!(
            joined.contains("--defsym=NARF_KASLR_RELOC_RESERVE=0x200000"),
            "{joined}"
        );
        assert!(
            joined.contains("--defsym=NARF_KALLSYMS_RESERVE=0x900000"),
            "{joined}"
        );
        assert!(joined.contains("--icf=safe"), "{joined}");
        assert!(!flags(Arch::Aarch64, Board::Generic)
            .join(" ")
            .contains("RESERVE"));
        assert!(!flags(Arch::Aarch64, Board::Generic)
            .join(" ")
            .contains("--icf"));
    }

    #[test]
    fn panther_selects_size_profile() {
        // Non-debug panther is the only size-profile build;
        // generic/raspi4b stay release, debug stays debug on
        // every board, native keeps its profile.
        assert_eq!(kernel_profile(Board::Panther, false, false), "panther");
        assert_eq!(kernel_profile(Board::Panther, false, true), "debug");
        assert_eq!(kernel_profile(Board::Generic, false, false), "release");
        assert_eq!(kernel_profile(Board::Raspi4b, false, false), "release");
        assert_eq!(kernel_profile(Board::Generic, true, false), "native");
        assert_eq!(kernel_profile(Board::Generic, false, true), "debug");
    }

    #[test]
    fn x86_64_flags_ignore_board() {
        // Validation rejects raspi4b+x86_64 before any build; the
        // flag set itself must not grow an aarch64 feature token.
        assert_eq!(
            flags(Arch::X86_64, Board::Generic),
            flags(Arch::X86_64, Board::Raspi4b)
        );
        assert!(!flags(Arch::X86_64, Board::Generic)
            .join(" ")
            .contains("lse"));
    }

    #[test]
    fn virt_machine_acpi_off_is_explicit() {
        // #1048: the DT boot leg must not silently inherit QEMU's
        // ACPI default; acpi=off is in the machine string itself.
        assert_eq!(
            aarch64_virt_machine("3", false),
            "virt,gic-version=3,mte=on,highmem-ecam=off"
        );
        assert_eq!(
            aarch64_virt_machine("3", true),
            "virt,gic-version=3,mte=on,highmem-ecam=off,acpi=off"
        );
    }

    #[test]
    fn board_validation_rules() {
        assert!(validate_board(Arch::Aarch64, Board::Raspi4b, false, false).is_ok());
        assert!(validate_board(Arch::Aarch64, Board::Generic, true, false).is_ok());
        assert!(validate_board(Arch::X86_64, Board::Generic, false, true).is_ok());
        // Pi baseline is aarch64-only and never native/kasan.
        assert!(validate_board(Arch::X86_64, Board::Raspi4b, false, false).is_err());
        assert!(validate_board(Arch::Aarch64, Board::Raspi4b, true, false).is_err());
        assert!(validate_board(Arch::Aarch64, Board::Raspi4b, false, true).is_err());
        // Panther is aarch64-only and never native/kasan either.
        assert!(validate_board(Arch::Aarch64, Board::Panther, false, false).is_ok());
        assert!(validate_board(Arch::X86_64, Board::Panther, false, false).is_err());
        assert!(validate_board(Arch::Aarch64, Board::Panther, true, false).is_err());
        assert!(validate_board(Arch::Aarch64, Board::Panther, false, true).is_err());
    }

    #[test]
    fn variant_target_dirs_isolate_rustflags_variants() {
        let root = Path::new("/narf");
        // The generic build keeps the historical layout external
        // consumers name directly.
        assert_eq!(
            variant_target_dir(root, Board::Generic, false),
            Path::new("/narf/target")
        );
        // Rustflags variants must not share it: alternating
        // generic/raspi4b (or KASAN) builds in one target dir
        // overwrite each other's rlibs and force a whole-graph
        // recompile on every flip back.
        assert_eq!(
            variant_target_dir(root, Board::Raspi4b, false),
            Path::new("/narf/target/board-raspi4b")
        );
        assert_eq!(
            variant_target_dir(root, Board::Generic, true),
            Path::new("/narf/target/kasan")
        );
        assert_eq!(
            variant_target_dir(root, Board::Panther, false),
            Path::new("/narf/target/board-panther")
        );
    }

    #[test]
    fn board_cli_parsing_defaults_generic() {
        let plain = BuildArgs::parse_from(["cargo-narf", "--arch=aarch64"]);
        assert_eq!(plain.board, Board::Generic);
        let pi = BuildArgs::parse_from(["cargo-narf", "--arch=aarch64", "--board=raspi4b"]);
        assert_eq!(pi.board, Board::Raspi4b);
        let panther = BuildArgs::parse_from(["cargo-narf", "--arch=aarch64", "--board=panther"]);
        assert_eq!(panther.board, Board::Panther);
    }
}

/// Manifest path of one config `"m"` module crate (design §5.6),
/// relative to the workspace root. The translator
/// (`configs::MODULE_CRATES`) is the only `"m"` authority — this
/// maps its `(group, key)` pair onto the in-tree crate. A pair
/// with no mapping is a hard error, never a silent skip, so a
/// future valid `"m"` key cannot vanish from the build.
fn config_module_manifest(selection: &configs::ModuleSelection, root: &Path) -> Result<PathBuf> {
    let relative = match (selection.group, selection.key) {
        ("accel", "intel_npu") => "accel/Cargo.toml".to_string(),
        ("bluetooth", "btintel_pcie") => "drivers/bluetooth/btintel-pcie/Cargo.toml".to_string(),
        ("bluetooth", "btusb") => "drivers/bluetooth/btusb/Cargo.toml".to_string(),
        ("net", key) => format!("drivers/net/{key}/Cargo.toml"),
        ("storage", "nvme") => "drivers/nvme/Cargo.toml".to_string(),
        ("storage", key) => format!("drivers/storage/{key}/Cargo.toml"),
        ("platform", "acpi_input") => "drivers/platform/acpi_input/Cargo.toml".to_string(),
        ("platform", "samsung_hotkey") => "drivers/platform/samsung_hotkey/Cargo.toml".to_string(),
        ("platform", "system76_kbd") => "drivers/platform/system76_kbd/Cargo.toml".to_string(),
        ("platform", "thinkpad_hkey") => "drivers/platform/thinkpad_hkey/Cargo.toml".to_string(),
        ("platform", "thinkpad_led") => "drivers/platform/thinkpad_led/Cargo.toml".to_string(),
        ("platform", key) => format!("drivers/platform/{key}/Cargo.toml"),
        ("serial", key) => format!("drivers/serial/{key}/Cargo.toml"),
        ("wireless", key) => format!("drivers/wireless/{key}/Cargo.toml"),
        ("usb", "cdc_acm") => "drivers/usb/cdc-acm/Cargo.toml".to_string(),
        ("usb", "cdc_ecm") => "drivers/usb/cdc-ecm/Cargo.toml".to_string(),
        ("usb", "cdc_ncm") => "drivers/usb/cdc-ncm/Cargo.toml".to_string(),
        ("usb", key) => format!("drivers/usb/{key}/Cargo.toml"),
        ("thunderbolt", "nhi") => "drivers/thunderbolt/Cargo.toml".to_string(),
        ("video", "uvcvideo") => "drivers/video/uvcvideo/Cargo.toml".to_string(),
        ("virtio", "blk") => "drivers/virtio/blk/Cargo.toml".to_string(),
        ("fs", key) => format!("drivers/fs/{key}/Cargo.toml"),
        ("sound", "snd_dummy") => "drivers/audio/snd-dummy/Cargo.toml".to_string(),
        (group, key) => bail!(
            "config module {group}/{key} (package {}) has no in-tree manifest mapping — \
             add it to `config_module_manifest` with the translator row",
            selection.package
        ),
    };
    Ok(root.join(relative))
}

/// The `--module-crate` manifests for a `--config`'s `"m"` set, in
/// the translator's stable order (net, then storage, each
/// alphabetical). Empty when no `--config` was passed or the file
/// has no `"m"` keys: the build then behaves exactly as before —
/// no extra work, no extra staging. A `--config` that selects a
/// non-`narf-frame` package is refused here, with the same message
/// `cargo_build` gives for its feature translation, so the plan
/// load — which runs before the kernel build — fails fast.
fn config_module_crates(config: Option<&str>, package: &str, root: &Path) -> Result<Vec<PathBuf>> {
    let Some(arg) = config else {
        return Ok(Vec::new());
    };
    if package != "narf-frame" {
        bail!("--config selects narf-frame driver features and requires --package narf-frame");
    }
    let resolved = configs::resolve(arg, root)?;
    resolved
        .modules
        .iter()
        .map(|selection| config_module_manifest(selection, root))
        .collect()
}

fn composition_plan(args: &BuildArgs, root: &Path) -> Result<composition::Plan> {
    // Config-driven `"m"` modules (design §5.6): the config's module
    // set joins the `--module-crate` staging list, so one plan carries
    // both. The plan load resolves each manifest with `cargo metadata`
    // before any kernel build starts — a missing or broken `"m"` crate
    // fails here, loudly, instead of after the build. The `.ko` itself
    // is compiled by `build_composition_modules` at the end of
    // `cargo_build`, stamped with the kernel ABI of the kernel being
    // built, and `default_initramfs` / `run_boot` stage it from the
    // plan's module set while `boot_arguments` adds its
    // `modules_load=` entry. Config modules are built by this same
    // invocation from in-tree sources, so they are unsigned: the plan
    // is allowed-unsigned exactly when the config has an `"m"` key,
    // which also turns on the kernel's `module-allow-unsigned`
    // feature. User-supplied composition modules in the same
    // invocation share that allowance.
    let config_crates = config_module_crates(args.config.as_deref(), &args.package, root)?;
    let mut module_crates = args.module_crates.clone();
    module_crates.extend(config_crates.iter().cloned());
    let plan = composition::load(
        root,
        args.composition.as_deref(),
        &args.builtin_crates,
        &module_crates,
        args.allow_unsigned_modules || !config_crates.is_empty(),
    )?;
    if args.arch != Arch::X86_64 && plan.modules().any(|module| module.package == "narf-accel") {
        bail!("the loadable Intel NPU driver requires --arch x86_64");
    }
    if args.arch != Arch::X86_64
        && plan
            .modules()
            .any(|module| module.package == "narf-drivers-bluetooth-btintel-pcie")
    {
        bail!("the loadable btintel_pcie driver requires --arch x86_64");
    }
    Ok(plan)
}

/// The `build-module` invocation for one composed module component:
/// the dual-build crate as a `.ko` (`--no-default-features
/// --features module`, via the component's own feature selection),
/// stamped with the kernel ABI of the kernel being built, written to
/// the composition's module output path for staging. Pure over its
/// inputs so the module-set → build-module mapping is host-testable
/// without a kernel build.
fn build_module_args_for_component(
    component: &composition::Component,
    arch: Arch,
    board: Board,
    plan: &composition::Plan,
    root: &Path,
    abi: u32,
) -> BuildModuleArgs {
    BuildModuleArgs {
        arch,
        board,
        package: component.package.clone(),
        manifest_path: Some(component.manifest.clone()),
        features: component.features.clone(),
        no_default_features: !component.default_features,
        out: Some(composition::module_output_path(
            root,
            plan,
            arch.triple(),
            component,
        )),
        kernel_abi: Some(format!("0x{abi:08x}")),
        symvers: Vec::new(),
        compress: component.compress,
        signature: component.signature.clone(),
        public_key: component.public_key.clone(),
        mldsa_signature: None,
        mldsa_public_key: None,
    }
}

fn build_composition_modules(
    args: &BuildArgs,
    root: &Path,
    plan: &composition::Plan,
) -> Result<()> {
    let abi = kernel_abi_hash_from_source(root)?;
    for component in plan.modules() {
        // A `.ko` that fails to build fails the whole build loudly
        // here — a config `"m"` module is never silently dropped.
        let module_args =
            build_module_args_for_component(component, args.arch, args.board, plan, root, abi);
        build_module(&module_args, root)
            .with_context(|| format!("building composed module package {}", component.package))?;
    }
    Ok(())
}

#[cfg(test)]
mod config_module_tests {
    use super::*;

    /// Workspace root for tests: cargo-narf's manifest dir is
    /// `build/cargo-narf`, so the root is two levels up.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("build/ has a parent")
            .parent()
            .expect("repo root has a parent")
            .to_path_buf()
    }

    /// Write `text` to a fresh temp file and return its path. The
    /// caller owns cleanup (temp dir is per-test unique: tests run
    /// in parallel in one process, so a shared name would race).
    fn write_temp(text: &str, name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "narf-config-module-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("config.toml");
        std::fs::write(&path, text).expect("write temp config");
        path
    }

    #[test]
    fn module_set_maps_to_in_tree_manifests() {
        // Every translator-valid `"m"` key maps to the crate
        // manifest `build-module -p <package>` builds from, and
        // that manifest exists in the tree.
        let root = workspace_root();
        for (group, key, package) in configs::MODULE_CRATES.iter().copied() {
            let selection = configs::ModuleSelection {
                group,
                key,
                package,
            };
            let manifest = config_module_manifest(&selection, &root)
                .expect("valid \"m\" key maps to a manifest");
            assert!(
                manifest.is_file(),
                "manifest exists: {}",
                manifest.display()
            );
            let expected = root.join(match (group, key) {
                ("accel", "intel_npu") => "accel/Cargo.toml".to_string(),
                ("net", key) => format!("drivers/net/{key}/Cargo.toml"),
                ("storage", "nvme") => "drivers/nvme/Cargo.toml".to_string(),
                ("storage", key) => format!("drivers/storage/{key}/Cargo.toml"),
                ("platform", "acpi_input") => "drivers/platform/acpi_input/Cargo.toml".to_string(),
                ("platform", "samsung_hotkey") => {
                    "drivers/platform/samsung_hotkey/Cargo.toml".to_string()
                }
                ("platform", "system76_kbd") => {
                    "drivers/platform/system76_kbd/Cargo.toml".to_string()
                }
                ("platform", "thinkpad_hkey") => {
                    "drivers/platform/thinkpad_hkey/Cargo.toml".to_string()
                }
                ("platform", "thinkpad_led") => {
                    "drivers/platform/thinkpad_led/Cargo.toml".to_string()
                }
                ("platform", key) => format!("drivers/platform/{key}/Cargo.toml"),
                ("serial", key) => format!("drivers/serial/{key}/Cargo.toml"),
                ("wireless", key) => format!("drivers/wireless/{key}/Cargo.toml"),
                ("usb", "cdc_acm") => "drivers/usb/cdc-acm/Cargo.toml".to_string(),
                ("usb", "cdc_ecm") => "drivers/usb/cdc-ecm/Cargo.toml".to_string(),
                ("usb", "cdc_ncm") => "drivers/usb/cdc-ncm/Cargo.toml".to_string(),
                ("usb", key) => format!("drivers/usb/{key}/Cargo.toml"),
                ("bluetooth", "btintel_pcie") => {
                    "drivers/bluetooth/btintel-pcie/Cargo.toml".to_string()
                }
                ("bluetooth", "btusb") => "drivers/bluetooth/btusb/Cargo.toml".to_string(),
                ("thunderbolt", "nhi") => "drivers/thunderbolt/Cargo.toml".to_string(),
                ("video", "uvcvideo") => "drivers/video/uvcvideo/Cargo.toml".to_string(),
                ("virtio", "blk") => "drivers/virtio/blk/Cargo.toml".to_string(),
                ("fs", key) => format!("drivers/fs/{key}/Cargo.toml"),
                ("sound", "snd_dummy") => "drivers/audio/snd-dummy/Cargo.toml".to_string(),
                _ => unreachable!("unmapped MODULE_CRATES entry"),
            });
            assert_eq!(manifest, expected, "key {key:?} maps to its crate manifest");
        }
    }

    #[test]
    fn unknown_module_mapping_is_a_hard_error() {
        let root = workspace_root();
        let selection = configs::ModuleSelection {
            group: "gpu",
            key: "amdgpu",
            package: "narf-drivers-gpu-amdgpu",
        };
        let err = config_module_manifest(&selection, &root)
            .expect_err("a group with no mapping must fail loudly");
        assert!(
            err.to_string().contains("amdgpu"),
            "error names the key: {err}"
        );
    }

    #[test]
    fn module_crates_staging_list_joins_the_m_set() {
        let root = workspace_root();
        let path = write_temp(
            "[drivers.net]\ne1000 = \"m\"\nigc = \"m\"\n\n[drivers.storage]\nnvme = \"m\"\n",
            "mixed-m",
        );
        let crates = config_module_crates(
            Some(path.to_str().expect("temp path is UTF-8")),
            "narf-frame",
            &root,
        )
        .expect("mixed \"m\" file resolves");
        assert_eq!(
            crates,
            vec![
                root.join("drivers/net/e1000/Cargo.toml"),
                root.join("drivers/net/igc/Cargo.toml"),
                root.join("drivers/nvme/Cargo.toml"),
            ]
        );
    }

    #[test]
    fn no_m_keys_means_no_staging() {
        // A build with no `"m"` keys behaves exactly as before: no
        // extra work, no extra staging — the list is empty for an
        // all-`"y"` file, the minimal preset, and no `--config` at
        // all.
        let root = workspace_root();
        let path = write_temp("", "empty");
        let crates = config_module_crates(
            Some(path.to_str().expect("temp path is UTF-8")),
            "narf-frame",
            &root,
        )
        .expect("empty file resolves");
        assert!(crates.is_empty(), "all-\"y\" file stages nothing");
        let crates = config_module_crates(Some("minimal"), "narf-frame", &root)
            .expect("minimal preset resolves");
        assert!(crates.is_empty(), "minimal preset stages nothing");
        let crates = config_module_crates(None, "narf-frame", &root).expect("no config is a no-op");
        assert!(crates.is_empty(), "no --config stages nothing");
    }

    #[test]
    fn config_module_crates_require_narf_frame() {
        let root = workspace_root();
        let path = write_temp("[drivers.net]\ne1000 = \"m\"\n", "non-frame");
        let err = config_module_crates(
            Some(path.to_str().expect("temp path is UTF-8")),
            "narf-drivers-net",
            &root,
        )
        .expect_err("a non-frame package must fail");
        assert!(
            err.to_string().contains("narf-frame"),
            "error names the requirement: {err}"
        );
    }

    #[test]
    fn module_build_args_stamp_the_build_abi() {
        // The module-set → build-module mapping: the dual-build
        // crate, `--no-default-features --features module`, the
        // kernel ABI of the build being built, and the composition
        // output path the initramfs stages from.
        let root = workspace_root();
        let plan = composition::Plan {
            allow_unsigned_modules: true,
            components: vec![composition::Component {
                manifest: root.join("drivers/net/e1000/Cargo.toml"),
                package: "narf-drivers-net-e1000".to_string(),
                mode: composition::ComponentMode::Module,
                features: vec!["module".to_string()],
                default_features: false,
                entry: "register".to_string(),
                stage: "subsys".to_string(),
                domain: None,
                autoload: true,
                compress: false,
                signature: None,
                public_key: None,
            }],
        };
        let component = plan.components.first().expect("one component");
        let args = build_module_args_for_component(
            component,
            Arch::X86_64,
            Board::Generic,
            &plan,
            &root,
            0x7589_bc24,
        );
        assert_eq!(args.package, "narf-drivers-net-e1000");
        assert_eq!(args.features, vec!["module".to_string()]);
        assert!(args.no_default_features, "the builtin default is dropped");
        assert_eq!(args.kernel_abi.as_deref(), Some("0x7589bc24"));
        let expected_out =
            composition::module_output_path(&root, &plan, "x86_64-unknown-none", component);
        assert_eq!(args.out.as_deref(), Some(expected_out.as_path()));
        assert_eq!(
            args.manifest_path.as_deref(),
            Some(root.join("drivers/net/e1000/Cargo.toml").as_path())
        );
    }
}

/// `cargo narf build android-boot-image`: pack the panther kernel
/// into an Android boot image v4 with a self-signed AVB hash
/// footer (see `android_boot`). Without `--kernel-image` this
/// builds `--arch=aarch64 --board=panther` (the caller's other
/// build flags stand) and flattens the ELF exactly as the Pi
/// smoke does; with it, the named raw arm64 Image is packed
/// as-is (repacking a stock or synthetic kernel). The packed
/// image is verified against its own footer before it is
/// written, and both sizes are reported against the 64 MiB boot
/// partition. Host-side only: nothing here touches a device.
fn android_boot_image(args: &android_boot::Args) -> Result<()> {
    if let Some(path) = &args.verify {
        let boot = std::fs::read(path)
            .with_context(|| format!("reading boot image {}", path.display()))?;
        let info = android_boot::inspect_boot_image(&boot)
            .with_context(|| format!("verifying boot image {}", path.display()))?;
        println!(
            "cargo narf build android-boot-image --verify: {} OK: header v{}, \
             Image {} bytes, LZ4-legacy kernel {} bytes, ramdisk {} bytes, \
             cmdline {:?}, boot.img {} bytes, headroom {} bytes",
            path.display(),
            info.header_version,
            info.image_size,
            info.kernel_size,
            info.ramdisk_size,
            info.cmdline,
            info.boot_size,
            info.headroom
        );
        return Ok(());
    }
    let root = workspace_root()?;
    let image = match &args.kernel_image {
        Some(path) => std::fs::read(path)
            .with_context(|| format!("reading kernel Image {}", path.display()))?,
        None => {
            let mut build = args.build.clone();
            build.arch = Arch::Aarch64;
            build.board = Board::Panther;
            // The full driver set does not fit the 64 MiB boot
            // partition (measured: 211 MiB Image, 92 MiB
            // LZ4-legacy), and neither did the embedded
            // DT-board preset at release opt-level (79,511,648
            // bytes packed). Default to the panther preset
            // (every non-GS201 selectable driver out; the
            // board's size profile does the rest); an explicit
            // --config still wins.
            if build.config.is_none() {
                build.config = Some("panther".to_string());
            }
            // cargo_build returns the profile output directory.
            let elf_path = cargo_build(&build, &root)?.join(&build.package);
            let elf = std::fs::read(&elf_path)
                .with_context(|| format!("reading kernel ELF {}", elf_path.display()))?;
            raspi4b::flatten_image(&elf)?
        }
    };
    anyhow::ensure!(
        image.len() > 64 && &image[56..60] == b"ARM\x64",
        "kernel is not an arm64 Image (no ARM\\x64 magic at offset 56)"
    );
    let key = android_boot::load_or_generate_key(args.key.as_ref())?;
    let params = android_boot::PackParams {
        cmdline: &args.cmdline,
        rollback_index: args.rollback_index,
        fingerprint: &args.fingerprint,
        security_patch: &args.security_patch,
        os_version: &args.os_version,
        partition_size: args.partition_size,
        salt: android_boot::random_salt(),
    };
    let boot = android_boot::pack_boot_image(&image, &key, &params)?;
    android_boot::verify_boot_image(&boot).context("packed boot image failed self-verification")?;
    let kernel_size = u32::from_le_bytes(boot[8..12].try_into().unwrap()) as usize;
    anyhow::ensure!(
        android_boot::lz4_legacy_decompress(&boot[4096..4096 + kernel_size])? == image,
        "packed kernel does not round-trip through LZ4-legacy decompression"
    );
    if let Some(parent) = args.output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    std::fs::write(&args.output, &boot)
        .with_context(|| format!("writing {}", args.output.display()))?;
    println!(
        "cargo narf build android-boot-image: Image {} bytes, LZ4-legacy kernel {} bytes, \
         boot.img {} bytes (partition {} bytes) -> {}",
        image.len(),
        kernel_size,
        boot.len(),
        args.partition_size,
        args.output.display()
    );
    Ok(())
}

/// Cargo profile name for one kernel build, pure over its
/// inputs so the selection is fixture-testable. `native` and
/// `debug` keep their meanings; a non-debug panther build
/// selects the size profile (`[profile.panther]`, opt-level
/// "z") because the 64 MiB Android boot partition is a hard
/// size ceiling the release profile does not fit (#5675).
/// Every other board stays on `release`, bit-identical.
fn kernel_profile(board: Board, native: bool, debug: bool) -> &'static str {
    if native {
        "native"
    } else if debug {
        "debug"
    } else if board == Board::Panther {
        "panther"
    } else {
        "release"
    }
}

fn cargo_build(args: &BuildArgs, root: &Path) -> Result<PathBuf> {
    validate_board(args.arch, args.board, args.native, args.kasan)?;
    // Rustflags variants (raspi4b board, KASAN) build into their
    // own target dir so they cannot evict the generic build's
    // artifacts — or be evicted by it — between CI legs. See
    // `variant_target_dir`.
    let target_dir = variant_target_dir(root, args.board, args.kasan);
    validate_native(args, std::env::consts::ARCH)?;
    if args.native {
        println!(
            "cargo narf: native profile — tuned for this host CPU, not reproducible, \
             may not run on older CPUs; expect a long build (codegen-units=1)"
        );
    }
    let plan = composition_plan(args, root)?;
    let overlay = composition::prepare_overlay(root, &plan)?;
    let trusted_keys = composition::prepare_trusted_keys(root, &plan)?;
    if !plan.components.is_empty() && args.package != "narf-frame" {
        bail!("external kernel composition requires --package narf-frame");
    }
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(root).env_remove("RUSTFLAGS").arg("build");
    if let Some(overlay) = &overlay {
        cmd.arg("--manifest-path")
            .arg(&overlay.manifest)
            .env("NARF_COMPOSITION_RS", &overlay.registrar);
    }
    if let Some(trusted_keys) = &trusted_keys {
        cmd.env("NARF_MODULE_TRUSTED_KEYS", trusted_keys);
    }
    cmd.arg("-p")
        .arg(&args.package)
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("--target")
        .arg(args.arch.triple())
        .arg("-Z")
        .arg("build-std=core,compiler_builtins,alloc")
        .arg("-Z")
        .arg("build-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128");
    // KASAN: setting CARGO_ENCODED_RUSTFLAGS overrides `.cargo/config.toml`'s
    // per-target rustflags, so replicate the x86_64 kernel flags and append
    // `-Zsanitizer=kernel-address`. Applied to every crate (incl. build-std
    // core), so there is no sanitizer-ABI mismatch. x86_64 only.
    if args.kasan {
        if args.arch.triple() != "x86_64-unknown-none" {
            bail!("--kasan is x86_64-only (kernel-address sanitizer unsupported on aarch64-unknown-none)");
        }
        let mut flags = kernel_rustflags(root, args.arch, args.board);
        flags.extend([
            "-Z".into(),
            "sanitizer=kernel-address".into(),
            // Force OUTLINE instrumentation: every access calls
            // `__asan_{load,store}N` with the raw address instead of an inline
            // `shr|OFFSET` shadow check. NARF accesses data through BOTH the low
            // identity map (phys==VA) and the high-half kernel image, and no
            // single linear shadow offset keeps both canonical — the inline
            // `(addr>>3)|0x100000000000` mapping goes non-canonical (#GP) for
            // high-half addresses. The outline callback does the low/high→phys→
            // shadow lookup in software (see memory/src/kasan.rs), sidestepping
            // the mapping entirely.
            "-C".into(),
            "llvm-args=-asan-instrumentation-with-call-threshold=0".into(),
            // Access checks only — no stack/global/alloca redzone poisoning
            // (those emit `__asan_set_shadow_*` and demand writable shadow over
            // every stack; the freed-block write we hunt is a heap store).
            "-C".into(),
            "llvm-args=-asan-stack=0".into(),
            "-C".into(),
            "llvm-args=-asan-globals=0".into(),
            "-C".into(),
            "llvm-args=-asan-instrument-dynamic-allocas=0".into(),
        ]);
        cmd.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"));
    } else {
        // Set the kernel rustflags explicitly rather than inheriting them from
        // `.cargo/config.toml`: cargo merges (concatenates) the config
        // `rustflags` arrays across every config file it finds walking up from
        // the cwd, so a worktree nested under the main checkout would double
        // `-Tbuild/linker/<arch>.ld` and fail the link. See `kernel_rustflags`.
        let mut flags = kernel_rustflags(root, args.arch, args.board);
        if args.native {
            flags.extend(native_rustflags(args.arch));
        }
        cmd.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"));
    }
    match kernel_profile(args.board, args.native, args.debug) {
        "debug" => {}
        "release" => {
            cmd.arg("--release");
        }
        profile => {
            cmd.arg("--profile").arg(profile);
        }
    }
    let mut features = if args.kasan {
        if args.features.is_empty() {
            "kasan".to_string()
        } else {
            format!("{},kasan", args.features)
        }
    } else {
        args.features.clone()
    };
    if overlay.is_some() {
        ensure_feature(&mut features, "external-composition");
    }
    if plan.allow_unsigned_modules
        && plan
            .modules()
            .any(|component| component.signature.is_none())
    {
        ensure_feature(&mut features, "module-allow-unsigned");
    }
    // TOML driver configuration (`--config`, design §5.2/§5.3):
    // a preset name or a path, resolved in `configs.rs`. `all`
    // re-selects frame's default feature set explicitly, so the
    // build is bit-for-bit today's; a subset config drops frame's
    // defaults and selects its core features, the group gates, and
    // the per-driver facade features for the `"y"` keys, unioned
    // with the caller's `--features` like everything above. The
    // `"m"` keys take a different path: `composition_plan` above
    // already joined their manifests to the plan's module set, so
    // `build_composition_modules` below builds each `.ko` ABI-
    // stamped and the initramfs stages it for autoload.
    let mut no_default_features = false;
    if let Some(arg) = &args.config {
        if args.package != "narf-frame" {
            bail!("--config selects narf-frame driver features and requires --package narf-frame");
        }
        let config = configs::resolve(arg, root)?;
        no_default_features = config.no_default_features;
        for feature in &config.features {
            ensure_feature(&mut features, feature);
        }
    }
    if no_default_features {
        cmd.arg("--no-default-features");
    }
    if !features.is_empty() {
        cmd.arg("--features").arg(&features);
    }

    let status = cmd.status().context("failed to invoke cargo build")?;
    if !status.success() {
        bail!("cargo build failed with status {status}");
    }

    let profile = kernel_profile(args.board, args.native, args.debug);
    let out = target_dir.join(args.arch.triple()).join(profile);

    // KASLR: fill the relocation table reserved by the linker script.
    //
    // This has to happen on every kernel link, not as a separate step someone
    // remembers to run: the apply pass in `boot.S` keys on the table's magic
    // and silently skips a slide when it is absent, so a forgotten patch would
    // not fail the build or the boot — it would just quietly disable KASLR.
    // Both kernel arches carry a table now. aarch64's is much smaller: under
    // `code-model=small` the only class a slide touches is R_AARCH64_ABS64,
    // because every other absolute reference is a PC-relative ADRP+ADD pair.
    if matches!(args.arch, Arch::X86_64 | Arch::Aarch64) {
        let elf = out.join(&args.package);
        if elf.is_file() {
            let table = relocs::patch(&elf).with_context(|| {
                format!("patching the KASLR relocation table into {}", elf.display())
            })?;
            println!(
                "cargo narf: KASLR relocation table -> {} sites ({} bytes)",
                table.total(),
                table.encoded_len()
            );
            // `/proc/kallsyms`: same reserve-then-patch scheme, same reason
            // to run on every link — an unpatched image boots fine and
            // simply has an empty symbol table, which nothing would notice
            // until perf could not symbolise a kernel sample.
            let ksyms = kallsyms::patch(&elf).with_context(|| {
                format!("patching the kernel symbol table into {}", elf.display())
            })?;
            println!(
                "cargo narf: kernel symbol table -> {} symbols, {} names ({} bytes)",
                ksyms.symbols, ksyms.names, ksyms.total
            );
            // The boot header, which names the commit, is x86_64's.
            if matches!(args.arch, Arch::X86_64) && args.package == "narf-frame" {
                let commit = build_commit::commit(root)?;
                build_commit::set(&elf, commit.as_deref())
                    .with_context(|| format!("patching the build commit into {}", elf.display()))?;
            }
            if matches!(args.arch, Arch::Aarch64) {
                // Written on every link — 0 unless asked — so an image patched
                // for one run never carries its slide into the next.
                let slide = kaslr_knob::slide_from_env()?;
                kaslr_knob::set_slide(&elf, slide)
                    .with_context(|| format!("patching the KASLR slide into {}", elf.display()))?;
                if slide != 0 {
                    println!("cargo narf: KASLR slide pinned to {slide:#x} (NARF_KASLR_SLIDE)");
                }
            }
            // Stack-frame budget on the image the merge gates test: every
            // function's compiler-reported frame within 8 KiB unless
            // allowlisted with a reason, the recursion census, and the
            // worst-path ceiling; every list only shrinks
            // (frame_budget.rs). Enforced on both arches since the
            // #4035 census extended the allowlist with arch-scoped
            // aarch64 entries.
            if features.contains("kernel-test") {
                // The native-ring / user-mode-e2e shard builds inline
                // differently from the canonical kernel-test image;
                // the frame lists scope entries and ceilings to the
                // variant they were censused in (frame_budget.rs).
                let variant = if features.split(',').any(|f| f == "native-ring") {
                    Some("native-ring")
                } else if features.split(',').any(|f| f == "user-mode-e2e") {
                    Some("user-mode-e2e")
                } else {
                    None
                };
                frame_budget::check(&elf, &root.join("build/frame-budget.txt"), true, variant)?;
            }
        }
    }

    build_composition_modules(args, root, &plan)?;

    Ok(out)
}

use std::time::Duration;

fn run_cmd(args: &BuildArgs) -> Result<()> {
    let mut args = args.clone();
    add_passthrough_firmware(&mut args);
    run_cmd_inner(&args, false, None)
}

/// aarch64 `virt` guest RAM in MiB: `qemu_guest_mem_mb`, at most 1 GiB. The
/// kernel's TTBR1 linear map is a single 1 GiB window at PA 0x4000_0000
/// (`KERNEL_DIRECT_MAP_PHYS_END`, built in `frame/src/aarch64/boot.S`), and
/// the frame allocator drops the DTB's memory above it, so a bigger guest
/// would only hold RAM the kernel ignores.
fn aarch64_guest_mem_mb() -> u64 {
    qemu_guest_mem_mb().min(1024)
}

/// Total QEMU guest RAM in MiB: `NARF_QEMU_MEM_MB`, default 1024. Shared by
/// the x86_64 and (capped by `aarch64_guest_mem_mb`) aarch64 arms of
/// `qemu_args`. Must be even — on x86_64 the two NUMA nodes each get half; on
/// aarch64 the evenness is harmless.
fn qemu_guest_mem_mb() -> u64 {
    std::env::var("NARF_QEMU_MEM_MB")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&m| m >= 2 && m % 2 == 0)
        .unwrap_or(1024)
}

/// A passed-through GPU brings up its display in a boot initcall, before
/// `firmware-scan-rootfs` runs, so its firmware has to be in the initramfs.
/// Adds the globs the passed devices need unless `--initramfs-firmware`
/// already chose some.
fn add_passthrough_firmware(args: &mut BuildArgs) {
    if !args.initramfs_firmware.is_empty() || args.passthrough_devices.is_empty() {
        return;
    }
    let globs = passthrough::firmware_globs(&args.passthrough_devices);
    if !globs.is_empty() {
        println!(
            "cargo narf: passthrough: initramfs firmware {}",
            globs.join(" ")
        );
    }
    args.initramfs_firmware = globs;
}

/// The `--initramfs-firmware` blobs as `(guest path, bytes)` CPIO entries.
fn initramfs_firmware_entries(args: &BuildArgs, root: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    if args.initramfs_firmware.is_empty() {
        return Ok(Vec::new());
    }
    let fw_dir = root.join("target").join("firmware");
    let (blobs, _) = collect_firmware_blobs(&fw_dir, &args.initramfs_firmware)?;
    if blobs.is_empty() {
        bail!(
            "--initramfs-firmware {:?} matched nothing under {} (run `cargo narf \
             import-firmware --source /usr/lib/firmware --vendor amdgpu` first)",
            args.initramfs_firmware,
            fw_dir.display()
        );
    }
    Ok(blobs)
}

/// Validate a requested VFIO assignment and return the exact QEMU argv
/// entries used to attach it. Host-driver rebinding is deliberately outside
/// cargo narf: detaching a live display adapter is an administrator decision.
fn passthrough_qemu_args(args: &BuildArgs) -> Result<Vec<String>> {
    use passthrough::{explain, note, preflight};

    let devices = &args.passthrough_devices;
    if devices.is_empty() {
        return Ok(Vec::new());
    }
    if args.arch != Arch::X86_64 {
        bail!("--passthrough-device is currently supported only for x86_64 QEMU boots");
    }
    if let Some(duplicate) = devices
        .iter()
        .enumerate()
        .find_map(|(index, device)| devices[..index].contains(device).then_some(device))
    {
        bail!(
            "--passthrough-device {} was supplied more than once",
            duplicate.0
        );
    }
    if let Ok(accel) = std::env::var("XTASK_QEMU_ACCEL") {
        if accel.split(',').next() != Some("kvm") {
            bail!(
                "--passthrough-device requires KVM, but XTASK_QEMU_ACCEL={accel:?}; use `kvm` or unset the override"
            );
        }
    }

    let pf = preflight(devices, Some(qemu_guest_mem_mb() << 20));
    print!("{}", pf.report);
    std::io::stdout()
        .flush()
        .context("flushing PCI passthrough preflight report")?;
    for advisory in &pf.advisories {
        println!("\nnote: {}", note(advisory));
    }
    if !pf.blockers.is_empty() {
        for blocker in &pf.blockers {
            eprintln!("\nblocked: {}", explain(blocker));
        }
        bail!(
            "{} PCI passthrough blocker(s) — QEMU was not started",
            pf.blockers.len()
        );
    }

    println!(
        "cargo narf: PCI passthrough preflight passed; attaching {}",
        devices
            .iter()
            .map(|device| device.0.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(passthrough::qemu_args(devices))
}

fn qemu_boot_args(args: &BuildArgs, kernel: &Path) -> Result<Vec<String>> {
    let vfio_args = passthrough_qemu_args(args)?;
    let root = workspace_root()?;
    let composition = composition_plan(args, &root)?;
    let composition_bootargs = composition::boot_arguments(&composition).join(" ");
    let mut qemu_args = args.arch.qemu_args(
        kernel,
        &args.display,
        args.hw_profile,
        args.gpu_backend,
        &composition_bootargs,
    )?;
    if args.passthrough_devices.iter().any(passthrough::is_display) {
        // The passed-through GPU is the guest's only display adapter: no
        // QEMU VGA and no virtio-gpu for the kernel console or a compositor
        // to pick instead of it.
        qemu_args = without_emulated_display(qemu_args);
    }
    qemu_args.extend(vfio_args);
    Ok(qemu_args)
}

/// The kernel command line QEMU passes (`-append`), from its non-empty
/// parts, refused when the kernel would not keep all of it.
///
/// Both kernels copy their command line into a fixed buffer of
/// [`narf_boot_protocol::CMDLINE_CAP`] bytes and keep only the first
/// `CMDLINE_CAP - 1`. On x86_64 the cut is silent, so a long
/// `test_subsystem=` list lost its trailing prefixes and their tests simply
/// never ran, while the run still reported all-pass for the rest. Refusing
/// here names the overflow instead.
fn qemu_append(parts: &[String]) -> Result<String> {
    let append = parts
        .iter()
        .filter(|value| !value.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    if append.len() >= narf_boot_protocol::CMDLINE_CAP {
        bail!(
            "the kernel command line is {} bytes, but the kernel keeps only the first {}: \
             the rest (e.g. trailing `test_subsystem=` prefixes) would be dropped silently. \
             Split the run, or shorten `--subsystem`.",
            append.len(),
            narf_boot_protocol::CMDLINE_CAP - 1
        );
    }
    Ok(append)
}

/// Remove explicit emulated displays as well as the default VGA adapter.
fn without_emulated_display(qemu_args: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(qemu_args.len() + 2);
    let mut it = qemu_args.into_iter().peekable();
    while let Some(arg) = it.next() {
        let next_is = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>, p: &str| {
            it.peek().is_some_and(|n| n.starts_with(p))
        };
        if arg == "-device"
            && (next_is(&mut it, "virtio-gpu")
                || next_is(&mut it, "virtio-vga")
                || next_is(&mut it, "bochs-display"))
        {
            it.next();
            continue;
        }
        if arg == "-vga" {
            it.next();
            continue;
        }
        out.push(arg);
    }
    out.push("-vga".into());
    out.push("none".into());
    out
}

/// Emit enough serial context to diagnose a failed gate without flooding the
/// terminal with an entire multi-thousand-line boot transcript.
fn emit_serial_tail(serial: &[u8]) {
    const MAX_DIAGNOSTIC_BYTES: usize = 64 * 1024;
    let start = serial.len().saturating_sub(MAX_DIAGNOSTIC_BYTES);
    let mut stderr = std::io::stderr().lock();
    if start != 0 {
        // Only the tail is replayed; the guest re-emits `── summary` and
        // every `── failing tests ──` name right before it exits, so those
        // always land inside it. Say where the rest is.
        let _ = writeln!(
            stderr,
            "[... {} serial bytes omitted; XTASK_QEMU_SERIAL_LOG=<file> keeps the full stream ...]",
            start
        );
    }
    let _ = stderr.write_all(&serial[start..]);
    if serial.last().is_some_and(|byte| *byte != b'\n') {
        let _ = writeln!(stderr);
    }
}

/// Capture a QEMU serial stream for result parsing, optionally mirroring it
/// to a file and/or the invoking terminal as bytes arrive.
/// Liveness of a captured serial stream, shared with the waiting thread so a
/// stalled or panicked guest is caught long before the overall cap.
#[derive(Default)]
struct SerialProgress {
    /// Milliseconds since `started` at which the last bytes arrived.
    last_output_ms: std::sync::atomic::AtomicU64,
    /// A kernel panic/fault marker has been seen, and nothing after it that says that
    /// a test wanted it ([`EXPECTED_FAULT`]).
    panicked: std::sync::atomic::AtomicBool,
}

/// Markers of a kernel that stopped making progress for good.
const PANIC_MARKERS: &[&str] = &[
    "*** KERNEL PANIC ***",
    "panicked at",
    "double fault",
    "general protection",
    "kernel page fault",
    "unsafe precondition",
];

/// What the kernel says after the report of a stack overflow that a kernel test caused:
/// only the task ends (`frame/src/kstack_overflow.rs`).
const EXPECTED_FAULT: &str = "(expected by a kernel test";

/// Whether the kernel stopped for good, as far as `text` tells.
fn stopped_for_good(text: &str) -> Option<bool> {
    let marker = PANIC_MARKERS.iter().filter_map(|m| text.rfind(m)).max();
    let expected = text.rfind(EXPECTED_FAULT);
    (marker.is_some() || expected.is_some()).then_some(marker > expected)
}

/// How long the kernel-test phase may print nothing *and* leave QEMU
/// CPU-idle before it is treated as hung. Serial silence alone is not a
/// reliable hang signal under TCG: a smoke can compute for minutes without
/// emitting a line (#693). `0` disables the check.
fn kernel_test_idle_secs() -> u64 {
    std::env::var("XTASK_QEMU_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(300)
}

/// How long the guest may take to print its first byte, however busy QEMU
/// is. The kernel prints its banner within seconds of launch on every CI
/// leg (at most 7 s measured), so a guest still silent after two minutes
/// died before console init: a faulting early boot loops at 100% CPU and
/// the idle check above never fires. `0` disables the check.
fn kernel_test_first_output_secs() -> u64 {
    std::env::var("XTASK_QEMU_FIRST_OUTPUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120)
}

/// How long the guest may print nothing after that, however busy QEMU is.
/// Off by default, because a loaded developer machine can stretch a
/// compute-heavy smoke; CI sets it from measured per-test times.
fn kernel_test_silence_secs() -> u64 {
    std::env::var("XTASK_QEMU_SILENCE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Kill reason for a guest that is silent past the caps above, or `None`.
/// `printed` is whether the guest has written anything since launch.
fn silence_kill_reason(
    printed: bool,
    serial_silence: Duration,
    first_output_secs: u64,
    silence_secs: u64,
) -> Option<String> {
    let past = |cap: u64| cap != 0 && serial_silence >= Duration::from_secs(cap);
    if !printed && past(first_output_secs) {
        Some(format!(
            "printed nothing in the first {first_output_secs}s (hung before console init; \
             XTASK_QEMU_FIRST_OUTPUT_SECS adjusts)"
        ))
    } else if printed && past(silence_secs) {
        Some(format!(
            "printed nothing for {silence_secs}s (kernel hang; \
             XTASK_QEMU_SILENCE_SECS adjusts)"
        ))
    } else {
        None
    }
}

const QEMU_CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
const QEMU_CPU_ACTIVITY_WINDOW: Duration = Duration::from_secs(5);
const QEMU_CPU_MIN_ACTIVITY_WINDOW: Duration = Duration::from_secs(1);

/// QEMU process CPU use over a trailing observation window.
///
/// Linux reports a process's user + system time in `/proc/<pid>/stat` in
/// clock ticks (USER_HZ: 100 ticks per second on the Linux platforms cargo narf
/// supports). QEMU has several host threads, so this measures emulator work
/// in aggregate rather than identifying a particular vCPU. That aggregate is
/// the useful distinction here: a guest doing TCG compute keeps QEMU busy,
/// while a blocked or wedged guest lets the emulator go idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuActivityObservation {
    window: Duration,
    process_cpu_ticks: u64,
}

impl CpuActivityObservation {
    /// Whether QEMU averaged at least 10% of one host core over the window.
    ///
    /// The ticks/window comparison is arranged to avoid floating point:
    /// CPU fraction is `ticks / (100 * window_seconds)`, so 10% is
    /// `ticks * 100 >= window_milliseconds`.
    fn is_busy(self) -> bool {
        self.window >= QEMU_CPU_MIN_ACTIVITY_WINDOW
            && u128::from(self.process_cpu_ticks).saturating_mul(100) >= self.window.as_millis()
    }

    fn one_core_percent(self) -> f64 {
        if self.window.is_zero() {
            0.0
        } else {
            (self.process_cpu_ticks as f64 * 1_000.0) / self.window.as_millis() as f64
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LivenessDecision {
    Alive,
    KillForIdleness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LivenessObservation {
    serial_silence: Duration,
    idle_timeout: Duration,
    cpu_activity: Option<CpuActivityObservation>,
}

/// The kernel-test idle-kill decision, factored out for unit tests.
///
/// Fresh serial output is always liveness. Once output has been absent for
/// the configured timeout, a CPU-busy QEMU is still alive; a CPU-idle QEMU
/// is killed. Hosts where process CPU cannot be sampled fall back to the
/// historical serial-silence-only behaviour rather than letting an
/// unsamplable guest run until the overall phase cap.
fn liveness_decision(observation: LivenessObservation) -> LivenessDecision {
    // Two independent signs of life, one verdict: fresh serial output
    // within the idle timeout (or the check disabled entirely), or — once
    // serial has been quiet past the timeout — a CPU-busy QEMU, which
    // under TCG means the guest is computing, not hung.
    if observation.idle_timeout.is_zero()
        || observation.serial_silence < observation.idle_timeout
        || observation
            .cpu_activity
            .is_some_and(CpuActivityObservation::is_busy)
    {
        LivenessDecision::Alive
    } else {
        LivenessDecision::KillForIdleness
    }
}

/// Parse user + system CPU ticks from a Linux `/proc/<pid>/stat` record.
///
/// The command name is parenthesised and may itself contain spaces or
/// parentheses, so fields are counted from the final `)`. After that point,
/// field 14 (`utime`) is the twelfth token and field 15 (`stime`) is next.
#[cfg(any(target_os = "linux", test))]
fn parse_process_cpu_ticks(stat: &str) -> Option<u64> {
    let (_, fields) = stat.rsplit_once(") ")?;
    let mut fields = fields.split_whitespace();
    let utime = fields.nth(11)?.parse::<u64>().ok()?;
    let stime = fields.next()?.parse::<u64>().ok()?;
    utime.checked_add(stime)
}

#[cfg(target_os = "linux")]
fn read_process_cpu_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_process_cpu_ticks(&stat)
}

#[cfg(not(target_os = "linux"))]
fn read_process_cpu_ticks(_pid: u32) -> Option<u64> {
    None
}

/// Rolling QEMU-process CPU sampler used by the liveness check.
struct QemuCpuLivenessTracker {
    pid: u32,
    samples: std::collections::VecDeque<(std::time::Instant, u64)>,
    next_sample: std::time::Instant,
    last_successful_sample: Option<std::time::Instant>,
}

impl QemuCpuLivenessTracker {
    fn new(pid: u32, now: std::time::Instant) -> Self {
        let mut tracker = Self {
            pid,
            samples: std::collections::VecDeque::new(),
            next_sample: now,
            last_successful_sample: None,
        };
        tracker.sample(now);
        tracker
    }

    fn sample(&mut self, now: std::time::Instant) {
        if let Some(ticks) = read_process_cpu_ticks(self.pid) {
            self.samples.push_back((now, ticks));
            self.last_successful_sample = Some(now);
        }
        self.next_sample = now + QEMU_CPU_SAMPLE_INTERVAL;
    }

    fn observe(&mut self, now: std::time::Instant) -> Option<CpuActivityObservation> {
        if now >= self.next_sample {
            self.sample(now);
        }
        let last_successful_sample = self.last_successful_sample?;
        if now.duration_since(last_successful_sample) > QEMU_CPU_SAMPLE_INTERVAL * 4 {
            return None;
        }
        if let Some(cutoff) = now.checked_sub(QEMU_CPU_ACTIVITY_WINDOW) {
            // Keep the newest sample at or before the cutoff as the baseline;
            // it gives the delta a full-window span without retaining an
            // unbounded history for a multi-hour phase.
            let baseline = self
                .samples
                .iter()
                .rposition(|(sample_at, _)| *sample_at <= cutoff)
                .unwrap_or(0);
            self.samples.drain(..baseline);
        }
        let (first_at, first_ticks) = self.samples.front().copied()?;
        let (last_at, last_ticks) = self.samples.back().copied()?;
        if first_at == last_at {
            return None;
        }
        Some(CpuActivityObservation {
            window: last_at.duration_since(first_at),
            process_cpu_ticks: last_ticks.saturating_sub(first_ticks),
        })
    }
}

fn format_cpu_activity(activity: Option<CpuActivityObservation>) -> String {
    match activity {
        Some(activity) => format!(
            "{} ({} process CPU ticks over {:.1}s; {:.1}% of one host core)",
            if activity.is_busy() { "busy" } else { "idle" },
            activity.process_cpu_ticks,
            activity.window.as_secs_f64(),
            activity.one_core_percent(),
        ),
        None => "unavailable (host process CPU sampling unsupported or unreadable)".to_string(),
    }
}

fn idle_kill_reason(idle_secs: u64, cpu_activity: Option<CpuActivityObservation>) -> String {
    match cpu_activity {
        Some(activity) if !activity.is_busy() => format!(
            "printed nothing for {idle_secs}s and QEMU was CPU-idle \
             (kernel hang; XTASK_QEMU_IDLE_SECS adjusts)"
        ),
        Some(_) => format!(
            "printed nothing for {idle_secs}s \
             (kernel hang; XTASK_QEMU_IDLE_SECS adjusts)"
        ),
        None => format!(
            "printed nothing for {idle_secs}s (kernel hang; \
             XTASK_QEMU_IDLE_SECS adjusts; QEMU CPU sampling unavailable, \
             so serial silence alone triggered the kill)"
        ),
    }
}

#[cfg(test)]
mod qemu_liveness_tests {
    use super::{
        format_cpu_activity, liveness_decision, parse_process_cpu_ticks, silence_kill_reason,
        CpuActivityObservation, LivenessDecision, LivenessObservation,
    };
    use std::time::Duration;

    const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

    fn cpu(window: Duration, process_cpu_ticks: u64) -> Option<CpuActivityObservation> {
        Some(CpuActivityObservation {
            window,
            process_cpu_ticks,
        })
    }

    fn decision(
        serial_silence: Duration,
        cpu_activity: Option<CpuActivityObservation>,
    ) -> LivenessDecision {
        liveness_decision(LivenessObservation {
            serial_silence,
            idle_timeout: IDLE_TIMEOUT,
            cpu_activity,
        })
    }

    #[test]
    fn recent_serial_output_is_alive_even_when_qemu_is_cpu_idle() {
        assert_eq!(
            decision(
                IDLE_TIMEOUT - Duration::from_secs(1),
                cpu(Duration::from_secs(5), 0),
            ),
            LivenessDecision::Alive
        );
    }

    #[test]
    fn silent_but_cpu_busy_qemu_is_alive() {
        // 50 ticks in five seconds is exactly 10% of one host core at
        // Linux's 100-ticks-per-second process accounting rate.
        assert_eq!(
            decision(IDLE_TIMEOUT, cpu(Duration::from_secs(5), 50)),
            LivenessDecision::Alive
        );
    }

    #[test]
    fn silent_and_cpu_idle_qemu_is_killed() {
        assert_eq!(
            decision(IDLE_TIMEOUT, cpu(Duration::from_secs(5), 49)),
            LivenessDecision::KillForIdleness
        );
        assert_eq!(
            decision(IDLE_TIMEOUT, cpu(Duration::from_secs(5), 0)),
            LivenessDecision::KillForIdleness
        );
    }

    #[test]
    fn silent_qemu_without_cpu_sampling_uses_the_legacy_kill() {
        assert_eq!(
            decision(IDLE_TIMEOUT, None),
            LivenessDecision::KillForIdleness
        );
    }

    #[test]
    fn cpu_activity_requires_a_full_second_of_observation() {
        assert_eq!(
            decision(IDLE_TIMEOUT, cpu(Duration::from_millis(999), 10)),
            LivenessDecision::KillForIdleness
        );
        assert_eq!(
            decision(IDLE_TIMEOUT, cpu(Duration::from_secs(1), 10)),
            LivenessDecision::Alive
        );
    }

    #[test]
    fn silence_caps_apply_to_a_cpu_busy_guest() {
        let secs = Duration::from_secs;
        let kill = |printed, silence| silence_kill_reason(printed, secs(silence), 120, 420);
        // Never printed: the short first-output cap decides.
        assert_eq!(kill(false, 119), None);
        assert!(kill(false, 120).is_some_and(|r| r.contains("console init")));
        // Printing guest: a slow smoke is fine up to the silence cap.
        assert_eq!(kill(true, 419), None);
        assert!(kill(true, 420).is_some());
        // Zero turns either cap off.
        assert_eq!(silence_kill_reason(false, secs(9_999), 0, 0), None);
        assert_eq!(silence_kill_reason(true, secs(9_999), 120, 0), None);
    }

    #[test]
    fn parses_user_and_system_ticks_after_a_parenthesised_command_name() {
        // After the command name, tokens are fields 3..; values 111 and 222
        // occupy fields 14 (utime) and 15 (stime).
        let stat = "4242 (qemu system (x86_64)) S 1 2 3 4 5 6 7 8 9 10 111 222 0";
        assert_eq!(parse_process_cpu_ticks(stat), Some(333));
    }

    #[test]
    fn kill_evidence_names_the_observed_cpu_state() {
        assert!(format_cpu_activity(cpu(Duration::from_secs(5), 0)).starts_with("idle (0"));
        assert!(format_cpu_activity(cpu(Duration::from_secs(5), 50)).starts_with("busy (50"));
        assert!(format_cpu_activity(None).starts_with("unavailable"));
    }
}

/// The last non-empty serial line: in the kernel-test phase, the last smoke
/// that finished (or the one that began printing and never finished).
fn last_serial_line(serial: &[u8]) -> String {
    String::from_utf8_lossy(serial)
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("<no serial output>")
        .trim()
        .to_string()
}

fn capture_serial_stream(
    mut serial: impl Read,
    mut log: Option<std::fs::File>,
    tee_stdout: bool,
    progress: Option<(std::sync::Arc<SerialProgress>, std::time::Instant)>,
) -> Vec<u8> {
    use std::sync::atomic::Ordering;
    let mut bytes = Vec::new();
    let mut live = tee_stdout.then(std::io::stdout);
    let mut chunk = [0; 16 * 1024];
    loop {
        match serial.read(&mut chunk) {
            Ok(0) => break,
            Ok(length) => {
                let chunk = &chunk[..length];
                if let Some((progress, started)) = &progress {
                    progress
                        .last_output_ms
                        .store(started.elapsed().as_millis() as u64, Ordering::Release);
                    // Look back one marker length so a marker split across
                    // reads is still found.
                    let from = bytes.len().saturating_sub(32);
                    bytes.extend_from_slice(chunk);
                    let recent = String::from_utf8_lossy(&bytes[from..]);
                    if let Some(stopped) = stopped_for_good(&recent) {
                        progress.panicked.store(stopped, Ordering::Release);
                    }
                } else {
                    bytes.extend_from_slice(chunk);
                }
                if let Some(file) = log.as_mut() {
                    if let Err(error) = file.write_all(chunk) {
                        eprintln!("cargo narf: serial log write failed: {error}");
                        log = None;
                    }
                }
                if let Some(stdout) = live.as_mut() {
                    if let Err(error) = stdout.write_all(chunk).and_then(|()| stdout.flush()) {
                        eprintln!("cargo narf: live serial output failed: {error}");
                        live = None;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                eprintln!("cargo narf: serial read failed: {error}");
                break;
            }
        }
    }
    bytes
}

fn serial_tee_enabled() -> bool {
    std::env::var("XTASK_QEMU_SERIAL_TEE").is_ok_and(|value| value == "1")
}

/// How one QEMU boot ended, as consumed by [`run_cmd_inner`] (the
/// single-boot verdict path) and by the split-phase driver
/// ([`run_kernel_test_phase_split`], which interprets each group's boot
/// itself so one bad boot cannot take the whole phase down with it).
enum BootOutcome {
    /// QEMU exited on its own. Whether the guest reported all-pass is
    /// the caller's call: it needs the exit status AND the guest's own
    /// `── summary` line, and the two callers weigh them differently.
    Exited { status: ExitStatus, serial: Vec<u8> },
    /// The host killed QEMU: the phase deadline passed, the idle-kill
    /// fired, or a panicked kernel did not exit within the grace period.
    /// `reason` is the same text the single-boot path bails with.
    Killed {
        reason: String,
        cpu_state: String,
        serial: Vec<u8>,
        elapsed_secs: u64,
    },
}

/// A kernel-test `.ko` fixture from the prebuilt bundle
/// (`NARF_PREBUILT_FIXTURES`, built once by
/// `cargo narf ci build-test-fixtures`), mirroring the guest path.
/// `None` when no bundle is set: build it here, as before. A bundle
/// missing the file is an error the caller reports as unavailable —
/// the same tolerance a failed fixture build has always had.
fn prebuilt_fixture(guest: &str) -> Option<Result<Vec<u8>>> {
    let dir = std::env::var_os("NARF_PREBUILT_FIXTURES")?;
    let path = PathBuf::from(dir).join(guest);
    Some(
        std::fs::read(&path)
            .with_context(|| format!("reading prebuilt fixture {}", path.display())),
    )
}

/// Build every kernel-test `.ko` fixture once into `out`, mirroring
/// guest paths, for the prebuilt-image CI jobs. A fixture that does
/// not build is logged and left out, matching `run_boot`'s tolerance;
/// the manifest names what the bundle actually carries.
fn build_test_fixtures_cmd(args: &BuildTestFixturesArgs) -> Result<()> {
    let root = workspace_root()?;
    let mut built: Vec<String> = Vec::new();
    let mut stage = |guest: &str, what: &str, bytes: Result<Vec<u8>>| match bytes {
        Ok(bytes) => {
            let path = args.out.join(guest);
            let staged = path
                .parent()
                .map(std::fs::create_dir_all)
                .transpose()
                .and_then(|_| std::fs::write(&path, &bytes));
            match staged {
                Ok(()) => {
                    println!("fixture bundle: {guest} ({} bytes)", bytes.len());
                    built.push(guest.to_string());
                }
                Err(e) => println!("fixture bundle: {what} not staged ({e})"),
            }
        }
        Err(e) => println!("fixture bundle: {what} unavailable ({e})"),
    };
    for compress in [false, true] {
        let guest = if compress {
            "lib/modules/narf_test_module.ko.lz4"
        } else {
            "lib/modules/narf_test_module.ko"
        };
        let ko_args = BuildModuleArgs {
            arch: args.arch,
            board: Board::Generic,
            package: "narf-test-module".into(),
            manifest_path: None,
            out: None,
            features: Vec::new(),
            no_default_features: false,
            kernel_abi: None,
            symvers: Vec::new(),
            compress,
            signature: None,
            public_key: None,
            mldsa_signature: None,
            mldsa_public_key: None,
        };
        stage(
            guest,
            "test module",
            build_module(&ko_args, &root).and_then(|ko| Ok(std::fs::read(&ko)?)),
        );
    }
    let rt_smoke = BuildModuleArgs {
        arch: args.arch,
        board: Board::Generic,
        package: "narf-module-rt-smoke".into(),
        manifest_path: None,
        out: None,
        features: Vec::new(),
        no_default_features: false,
        kernel_abi: None,
        symvers: Vec::new(),
        compress: false,
        signature: None,
        public_key: None,
        mldsa_signature: None,
        mldsa_public_key: None,
    };
    stage(
        "lib/modules/narf_module_rt_smoke.ko",
        "runtime smoke module",
        build_module(&rt_smoke, &root).and_then(|ko| Ok(std::fs::read(&ko)?)),
    );
    for (package, guest, what) in RAW_DRIVER_MODULE_FIXTURES {
        stage(guest, what, build_module_fixture(package, args.arch, &root));
    }
    for (package, guest, what) in COMPRESSED_DRIVER_MODULE_FIXTURES {
        if *package == "narf-accel" && args.arch != Arch::X86_64 {
            continue;
        }
        stage(
            &format!("lib/modules/test-fixtures/{guest}.ko.lz4"),
            what,
            build_compressed_module_fixture(package, args.arch, &root),
        );
    }
    std::fs::create_dir_all(&args.out)?;
    std::fs::write(args.out.join("manifest.txt"), built.join("\n") + "\n")?;
    println!(
        "fixture bundle: {} fixtures in {}",
        built.len(),
        args.out.display()
    );
    Ok(())
}

/// Boot the kernel under QEMU and report how the boot ended, without
/// judging the result. `timeout_secs` is the host deadline for this one
/// boot (the whole-phase cap for a single boot; the per-group cap for a
/// split-mode group boot). When `gate_exit` is set, the idle-kill is
/// armed; the panic grace applies either way.
fn run_boot(
    args: &BuildArgs,
    gate_exit: bool,
    timeout_secs: u64,
    prebuilt: Option<&Path>,
) -> Result<BootOutcome> {
    let root = workspace_root()?;
    // With `--prebuilt` the kernel ELF comes from the build job's
    // artifact; `out_dir` is then only the staging dir for the
    // module initramfs written below.
    let (out_dir, kernel) = match prebuilt {
        Some(kernel) => {
            let out_dir = root.join("target");
            std::fs::create_dir_all(&out_dir)?;
            (out_dir, kernel.to_path_buf())
        }
        None => {
            let out_dir = cargo_build(args, &root)?;
            let kernel = out_dir.join(&args.package);
            (out_dir, kernel)
        }
    };
    if !kernel.exists() {
        bail!(
            "expected kernel binary at {} — did `cargo build` succeed?",
            kernel.display()
        );
    }

    // Kernel-test builds get their own virtio-blk disk (narf-vblk-test.img)
    // so they don't read/clobber the Alpine rootfs at narf-vblk.img. Set
    // before qemu_args, which resolves the disk path in-process.
    KERNEL_TEST_DISK.store(
        args.features.contains("kernel-test"),
        std::sync::atomic::Ordering::Relaxed,
    );
    if let Ok(mut initrd) = TEST_INITRD.lock() {
        *initrd = None;
    }

    let plan = composition_plan(args, &root)?;
    let mut fixtures: Vec<(String, Vec<u8>)> = Vec::new();
    for component in plan.modules() {
        let path = composition::module_output_path(&root, &plan, args.arch.triple(), component);
        let bytes = std::fs::read(&path)
            .with_context(|| format!("reading composed module {}", path.display()))?;
        fixtures.push((composition::module_guest_path(component), bytes));
    }
    // `--initramfs-firmware` blobs ride in the same CPIO as the modules.
    let firmware = initramfs_firmware_entries(args, &root)?;
    if !firmware.is_empty() {
        let bytes: usize = firmware.iter().map(|(_, b)| b.len()).sum();
        println!(
            "cargo narf: staged {} firmware blob(s), {bytes} bytes, into the initramfs",
            firmware.len()
        );
        fixtures.extend(firmware);
    }

    // Ship the reference kernel module to the guest, so the in-kernel suite
    // can load a REAL rustc-built `.ko` instead of an ELF synthesized in
    // memory — the only way to exercise the compiler's actual relocation
    // output. Set before `qemu_args` for the same reason KERNEL_TEST_DISK is:
    // aarch64 needs it while generating the device tree, which has to declare
    // where the blob lands.
    //
    // A fixture build error is reported here. The Intel loader smoke also
    // fails if selected without its fixture in the staged initramfs.
    if args.features.contains("kernel-test") {
        let build_fixture = |compress| {
            let ko_args = BuildModuleArgs {
                arch: args.arch,
                board: args.board,
                package: "narf-test-module".into(),
                manifest_path: None,
                out: None,
                features: Vec::new(),
                no_default_features: false,
                kernel_abi: None,
                symvers: Vec::new(),
                compress,
                signature: None,
                public_key: None,
                mldsa_signature: None,
                mldsa_public_key: None,
            };
            build_module(&ko_args, &root).and_then(|ko| Ok(std::fs::read(&ko)?))
        };
        match prebuilt_fixture("lib/modules/narf_test_module.ko")
            .unwrap_or_else(|| build_fixture(false))
        {
            Ok(bytes) => fixtures.push(("lib/modules/narf_test_module.ko".into(), bytes)),
            Err(e) => println!("cargo narf: raw test module unavailable ({e})"),
        }
        match prebuilt_fixture("lib/modules/narf_test_module.ko.lz4")
            .unwrap_or_else(|| build_fixture(true))
        {
            Ok(bytes) => fixtures.push(("lib/modules/narf_test_module.ko.lz4".into(), bytes)),
            Err(e) => println!("cargo narf: compressed test module unavailable ({e})"),
        }
        // A module built on `narf-module-rt`: out-of-line core/alloc code and
        // a dependency crate, linked from the archive and section-GC'd. The
        // `modules/e2e` runtime smoke loads it on both arches.
        let rt_smoke = BuildModuleArgs {
            arch: args.arch,
            board: args.board,
            package: "narf-module-rt-smoke".into(),
            manifest_path: None,
            out: None,
            features: Vec::new(),
            no_default_features: false,
            kernel_abi: None,
            symvers: Vec::new(),
            compress: false,
            signature: None,
            public_key: None,
            mldsa_signature: None,
            mldsa_public_key: None,
        };
        match prebuilt_fixture("lib/modules/narf_module_rt_smoke.ko").unwrap_or_else(|| {
            build_module(&rt_smoke, &root).and_then(|ko| Ok(std::fs::read(&ko)?))
        }) {
            Ok(bytes) => fixtures.push(("lib/modules/narf_module_rt_smoke.ko".into(), bytes)),
            Err(e) => println!("cargo narf: runtime smoke module unavailable ({e})"),
        }
        // A driver fixture is built only when this boot's `test_subsystem=`
        // filter can run a smoke that loads it (`DRIVER_MODULE_FIXTURE_TESTS`):
        // each is a whole driver crate built for the module target, so a
        // scoped run (a split group, a module-only PR's `modules/e2e/<name>`)
        // skips the ones it never loads.
        let wanted = std::env::var("XTASK_QEMU_APPEND")
            .ok()
            .and_then(|append| appended_test_subsystems(&append));
        let needed = |package: &str, what: &str| {
            let needed = fixture_selected(driver_module_fixture_tests(package), wanted.as_deref());
            if !needed {
                println!("cargo narf: {what} driver module not built (no selected test loads it)");
            }
            needed
        };
        // Real dual-build driver `.ko`s for the loadable-driver e2e smokes
        // (`modules/e2e`), staged uncompressed (`RAW_DRIVER_MODULE_FIXTURES`).
        for (package, guest, what) in RAW_DRIVER_MODULE_FIXTURES {
            if !needed(package, what) {
                continue;
            }
            match prebuilt_fixture(guest)
                .unwrap_or_else(|| build_module_fixture(package, args.arch, &root))
            {
                Ok(bytes) if !fixtures.iter().any(|(name, _)| name == guest) => {
                    fixtures.push(((*guest).into(), bytes));
                }
                Ok(_) => {}
                Err(e) => println!("cargo narf: {what} driver module unavailable ({e})"),
            }
        }
        // Whole drivers as loadable modules, for the `modules/e2e` registration
        // smokes. They are the bulk of the initramfs, which stays resident in
        // guest RAM for the whole boot, so they ride as `.ko.lz4` envelopes
        // (a quarter to a half of the raw size); the smokes decompress before
        // stamping the ABI hash (`stamp_fixture_abi`).
        for (package, guest, what) in COMPRESSED_DRIVER_MODULE_FIXTURES {
            if *package == "narf-accel" && args.arch != Arch::X86_64 {
                continue;
            }
            if !needed(package, what) {
                continue;
            }
            match prebuilt_fixture(&format!("lib/modules/test-fixtures/{guest}.ko.lz4"))
                .unwrap_or_else(|| build_compressed_module_fixture(package, args.arch, &root))
            {
                Ok(bytes) => {
                    fixtures.push((format!("lib/modules/test-fixtures/{guest}.ko.lz4"), bytes))
                }
                Err(e) => println!("cargo narf: {what} driver module unavailable ({e})"),
            }
        }
    }

    if !fixtures.is_empty() {
        let entries: Vec<(&str, &[u8])> = fixtures
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect();
        let cpio = encode_cpio_newc(&entries);
        let p = out_dir.join("initramfs-modules.cpio");
        match std::fs::write(&p, &cpio) {
            Ok(()) => {
                for (name, bytes) in fixtures.iter().filter(|(n, _)| !n.starts_with("firmware/")) {
                    println!(
                        "cargo narf: staged module ({} bytes) -> guest /{}",
                        bytes.len(),
                        name
                    );
                }
                if let Ok(mut initrd) = TEST_INITRD.lock() {
                    *initrd = Some(p);
                }
            }
            Err(e) => println!("cargo narf: could not write module initramfs ({e})"),
        }
    }

    let qemu = args.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(args, &kernel)?);
    // Asked where the CPUs are if the guest has to be killed.
    let control = gate_exit.then(guest_cpus::Socket::new).flatten();
    if let Some(control) = &control {
        cmd.args(control.qemu_args());
    }
    // Kernel-test boots are extremely verbose. Capture their serial stream so
    // a passing gate prints only its summary; retain a bounded diagnostic tail
    // for failures and timeouts. Interactive `run` keeps streaming normally.
    if gate_exit {
        cmd.stdout(Stdio::piped());
    }

    println!("cargo narf: launching {} {}", qemu, kernel.display());

    // Optional host-side copy of the existing serial stream. This leaves
    // guest instrumentation unchanged and makes an in-progress stall
    // diagnosable before the overall test deadline expires.
    let serial_log = if gate_exit {
        std::env::var_os("XTASK_QEMU_SERIAL_LOG")
            .map(std::fs::File::create)
            .transpose()
            .context("create XTASK_QEMU_SERIAL_LOG")?
    } else {
        None
    };

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;
    let tee_stdout = serial_tee_enabled();
    let started = std::time::Instant::now();
    let mut cpu_liveness = QemuCpuLivenessTracker::new(child.id(), started);
    let progress = std::sync::Arc::new(SerialProgress::default());
    let reader_progress = progress.clone();
    let serial_reader = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || {
            capture_serial_stream(
                stdout,
                serial_log,
                tee_stdout,
                Some((reader_progress, started)),
            )
        })
    });

    let secs = timeout_secs;
    let idle_secs = kernel_test_idle_secs();
    let first_output_secs = kernel_test_first_output_secs();
    let silence_secs = kernel_test_silence_secs();
    // A panicked kernel may halt without QEMU exiting; allow the dump to
    // drain, then stop waiting.
    const PANIC_GRACE: Duration = Duration::from_secs(10);
    let deadline = started + Duration::from_secs(secs);
    let mut panic_seen_at = None;
    let status = loop {
        use std::sync::atomic::Ordering;
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let now = std::time::Instant::now();
        let last_output_ms = progress.last_output_ms.load(Ordering::Acquire);
        let silent_ms = (now - started)
            .as_millis()
            .saturating_sub(u128::from(last_output_ms));
        let serial_silence = Duration::from_millis(u64::try_from(silent_ms).unwrap_or(u64::MAX));
        let cpu_activity = cpu_liveness.observe(now);
        panic_seen_at = match progress.panicked.load(Ordering::Acquire) {
            true => panic_seen_at.or(Some(now)),
            false => None,
        };
        let reason = if now >= deadline {
            Some(format!("timed out after {secs}s (possible kernel hang)"))
        } else if gate_exit
            && liveness_decision(LivenessObservation {
                serial_silence,
                idle_timeout: Duration::from_secs(idle_secs),
                cpu_activity,
            }) == LivenessDecision::KillForIdleness
        {
            Some(idle_kill_reason(idle_secs, cpu_activity))
        } else if let Some(reason) = gate_exit
            .then(|| {
                silence_kill_reason(
                    last_output_ms != 0,
                    serial_silence,
                    first_output_secs,
                    silence_secs,
                )
            })
            .flatten()
        {
            Some(reason)
        } else if panic_seen_at.is_some_and(|at| now - at >= PANIC_GRACE) {
            Some("reported a kernel panic/fault and did not exit".to_string())
        } else {
            None
        };
        if let Some(reason) = reason {
            let cpu_state = format_cpu_activity(cpu_activity);
            if let Some(control) = &control {
                match control.report() {
                    Ok(cpus) => println!("cargo narf: the guest's CPUs before the kill:\n{cpus}"),
                    Err(e) => println!("cargo narf: the guest's CPUs are not known: {e:#}"),
                }
            }
            child.kill()?;
            child.wait()?;
            let serial = serial_reader
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default();
            return Ok(BootOutcome::Killed {
                reason,
                cpu_state,
                serial,
                elapsed_secs: started.elapsed().as_secs(),
            });
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let serial = serial_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    // Report the phase duration, not just the exit status. The timeout below
    // is chosen from how long this actually takes, and the only way that stays
    // true is if every run says what it took.
    println!(
        "cargo narf: {qemu} exited with {status} after {}s (cap {secs}s)",
        started.elapsed().as_secs()
    );
    Ok(BootOutcome::Exited { status, serial })
}

/// Boot the kernel under QEMU. When `gate_exit` is set (the `test`
/// subcommand's kernel-test phase), the QEMU exit status is checked
/// against the all-pass status: the kernel-test runner calls
/// `exit_kernel(0)` only when every smoke passed and `exit_kernel(1)`
/// when any failed, so a failing suite (or a panic/hang) makes the
/// command fail. Manual `Cmd::Run` passes `false` and never gates — the
/// user drives it interactively and an arbitrary exit code is expected.
fn run_cmd_inner(args: &BuildArgs, gate_exit: bool, prebuilt: Option<&Path>) -> Result<()> {
    let (status, serial) = match run_boot(args, gate_exit, kernel_test_timeout_secs(), prebuilt)? {
        BootOutcome::Exited { status, serial } => (status, serial),
        BootOutcome::Killed {
            reason,
            cpu_state,
            serial,
            elapsed_secs,
        } => {
            let qemu = args.arch.qemu_bin();
            emit_serial_tail(&serial);
            bail!(
                "cargo narf: {qemu} {reason} after {elapsed_secs}s; QEMU process CPU at kill: {cpu_state}; \
                 last serial line: {}",
                last_serial_line(&serial)
            );
        }
    };

    if gate_exit {
        // All-pass status mirrors boot-smoke's clean-exit encoding
        // (see `expected_all_pass_status`).
        let expected = expected_all_pass_status(args.arch);
        if status.code() != expected {
            emit_serial_tail(&serial);
            bail!(
                "cargo narf test test: kernel-test suite reported failures — QEMU exited \
                 with {status} (status code {:?}; all-pass is {:?} on {}). See the \
                 `── summary` / `── failing tests ──` lines above.",
                status.code(),
                expected,
                args.arch.triple(),
            );
        }
        // The exit status alone cannot say the suite RAN: on x86_64 the
        // all-pass status is 1, which is also what QEMU exits with when it
        // cannot start at all (e.g. another QEMU holds a disk image's write
        // lock). Only the kernel's own summary line proves the suite ran,
        // and it must agree with the status.
        let text = String::from_utf8_lossy(&serial);
        match kernel_test_summary(&text) {
            Some(KernelTestSummary {
                pass,
                fail: 0,
                skip,
            }) => {
                println!("── summary: {pass} pass, 0 fail, {skip} skip ──");
                // Surface datapath microbenchmark metrics: `net/bench` logs
                // `NETBENCH ...` lines to the console (ns/packet + the pps /
                // Gb/s ceiling each primitive implies). They scroll past in the
                // full suite, so relay them here — `cargo narf test test
                // --kernel-tests-only --subsystem=net/bench` is the net-bench
                // invocation and this is where its numbers show.
                for line in text.lines().filter(|l| l.contains("NETBENCH")) {
                    println!("{}", line.trim_end());
                }
                if pass == 0 {
                    println!(
                        "cargo narf test test: WARNING — no test passed; did the subsystem filter \
                         (or a missing feature) leave nothing to run?"
                    );
                }
            }
            Some(KernelTestSummary { fail, .. }) => {
                emit_serial_tail(&serial);
                bail!(
                    "cargo narf test test: QEMU exited all-pass but the kernel reported {fail} failing \
                     test(s). See the `── failing tests ──` lines above."
                );
            }
            None => {
                emit_serial_tail(&serial);
                bail!(
                    "cargo narf test test: QEMU exited {:?} but the kernel never printed its `── summary` \
                     line — QEMU failed to start or the kernel died before finishing the suite. \
                     See the QEMU output above.",
                    status.code(),
                );
            }
        }
    }
    Ok(())
}

/// The counts in the kernel harness's `── summary: P pass, F fail, S skip ──`
/// line (`verification/src/lib.rs`).
#[derive(Debug, PartialEq, Eq)]
struct KernelTestSummary {
    pass: u64,
    fail: u64,
    skip: u64,
}

/// Parse the LAST summary line in the serial capture: the suite prints one
/// at the end. `None` if there is none, or it does not parse.
fn kernel_test_summary(serial: &str) -> Option<KernelTestSummary> {
    let line = serial
        .lines()
        .rev()
        .find(|line| line.contains("── summary:"))?;
    let rest = line.split("── summary:").nth(1)?;
    let mut counts = rest.split(',').map(|part| {
        part.split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
    });
    Some(KernelTestSummary {
        pass: counts.next()??,
        fail: counts.next()??,
        skip: counts.next()??,
    })
}

#[cfg(test)]
mod kernel_test_summary_tests {
    use super::{kernel_test_summary, KernelTestSummary};

    #[test]
    fn parses_the_last_summary_line() {
        let serial = "boot\n  init summary: 3 ok\n── summary: 2 pass, 1 fail, 0 skip ──\n\
                      retry\n── summary: 2161 pass, 0 fail, 4 skip ──\n";
        assert_eq!(
            kernel_test_summary(serial),
            Some(KernelTestSummary {
                pass: 2161,
                fail: 0,
                skip: 4
            })
        );
    }

    #[test]
    fn qemu_that_never_started_has_no_summary() {
        let serial =
            "qemu-system-x86_64: -device ide-hd,drive=sata0: Failed to get \"write\" lock\n";
        assert_eq!(kernel_test_summary(serial), None);
    }

    #[test]
    fn an_unparseable_summary_is_none() {
        assert_eq!(kernel_test_summary("── summary: lots pass ──"), None);
    }
}

#[cfg(test)]
mod kernel_test_split_tests {
    use super::{
        ci_kernel_test_groups, dedupe_subsystem_prefixes, full_suite_groups, group_selects,
        interpret_boot, parse_partial_boot_results, split_filter_list, Arch, BootOutcome,
        GroupSpec, GroupVerdict,
    };

    #[test]
    fn full_suite_groups_partition_the_registry() {
        let groups = full_suite_groups(&[]);
        let samples = [
            "drivers/fs/btrfs",
            "drivers/fs/btrfs/race",
            "drivers/fs/ext2",
            "drivers/gpu",
            "drivers/wireless/ath11k",
            "drivers/wireless/iwlwifi",
            "drivers/wireless/iwlwifi/gen2/ba",
            "drivers/nvme",
            "drivers/usb",
            "filesystem/page_cache",
            "filesystem",
            "syscall_abi",
            "syscall_abi/socket",
            "userspace/mount",
            "bpf/fuzz",
            "net/tcp",
            "narf-net",
            "memory",
            "boot/aarch64",
            "verification",
            "some/future/subsystem",
        ];
        for sample in samples {
            let hits: Vec<&str> = groups
                .iter()
                .filter(|g| group_selects(g, sample))
                .map(|g| g.label.as_str())
                .collect();
            assert_eq!(hits.len(), 1, "{sample} selected by {hits:?}");
        }
    }

    #[test]
    fn full_suite_groups_land_known_subsystems_in_their_groups() {
        let groups = full_suite_groups(&[]);
        let label_of = |sub: &str| {
            groups
                .iter()
                .find(|g| group_selects(g, sub))
                .map(|g| g.label.as_str())
                .unwrap_or("<none>")
        };
        assert_eq!(label_of("drivers/fs/btrfs"), "btrfs");
        assert_eq!(label_of("drivers/fs/ext2"), "filesystem");
        assert_eq!(label_of("drivers/gpu"), "drivers-rest");
        assert_eq!(label_of("drivers/wireless/ath11k"), "drivers-wireless");
        assert_eq!(label_of("drivers/wireless/iwlwifi/mlo"), "iwlwifi");
        assert_eq!(label_of("drivers/wireless/iwlwifi/gen2/ba"), "iwlwifi-gen2");
        assert_eq!(label_of("memory"), "core");
        assert_eq!(label_of("some/future/subsystem"), "core");
    }

    #[test]
    fn caller_excludes_apply_to_every_group() {
        let groups = full_suite_groups(&["drivers/gpu".to_string()]);
        for group in &groups {
            assert!(!group_selects(group, "drivers/gpu"), "{}", group.label);
        }
    }

    #[test]
    fn ci_groups_full_run_is_the_fixed_partition() {
        let groups = ci_kernel_test_groups(None, Some("drivers/gpu")).unwrap();
        assert_eq!(groups.len(), 11);
        let core = groups.iter().find(|g| g.label == "core").unwrap();
        assert_eq!(core.subsystems, "");
        assert!(core.exclude.split(',').any(|e| e == "drivers/gpu"));
        for group in &groups {
            assert!(
                group.exclude.split(',').any(|e| e == "drivers/gpu"),
                "{} must exclude the GPU job's fixtures",
                group.label
            );
            assert!(!group.slug.contains('/'), "{}", group.slug);
        }
    }

    #[test]
    fn ci_groups_small_selection_boots_its_own_tags() {
        let groups = ci_kernel_test_groups(Some("frame"), Some("drivers/gpu")).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].label, "frame");
        assert_eq!(groups[0].slug, "0-frame");

        // A few tags share a job, in order, none lost or repeated.
        let tags = ["drivers/wireless/rtw88", "frame", "wireless", "abi", "io"];
        let groups = ci_kernel_test_groups(Some(&tags.join(",")), Some("drivers/gpu")).unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].label, "shard-1");
        assert_eq!(groups[1].label, "io");
        assert!(groups.iter().all(|g| g.exclude == "drivers/gpu"));
        let kept: Vec<&str> = groups
            .iter()
            .flat_map(|g| g.subsystems.split(','))
            .collect();
        assert_eq!(kept, tags);

        // btrfs never shares a job: a later boot would replace its image.
        let groups = ci_kernel_test_groups(Some("bpf,drivers/fs/btrfs,frame"), None).unwrap();
        let jobs: Vec<&str> = groups.iter().map(|g| g.subsystems.as_str()).collect();
        assert_eq!(jobs, ["drivers/fs/btrfs", "bpf,frame"]);
    }

    #[test]
    fn ci_groups_drop_fully_excluded_tags() {
        // A GPU-only selection leaves no primary groups: the GPU
        // job covers it, and an empty matrix must not boot a
        // zero-test group that reports a vacuous pass.
        let groups =
            ci_kernel_test_groups(Some("drivers/gpu,drivers/gpu/dcn"), Some("drivers/gpu"))
                .unwrap();
        assert!(groups.is_empty());
        // A parent of the exclusion is kept; the exclusion still
        // applies inside its boot.
        // It spans several fixed groups, so it runs as those.
        let groups = ci_kernel_test_groups(Some("drivers"), Some("drivers/gpu")).unwrap();
        let labels: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        for want in [
            "btrfs",
            "drivers-rest",
            "drivers-wireless",
            "iwlwifi",
            "iwlwifi-gen2",
        ] {
            assert!(labels.contains(&want), "{labels:?}");
        }
        assert!(!labels.contains(&"core") && !labels.contains(&"bpf"));
        assert!(groups
            .iter()
            .all(|g| g.exclude.split(',').any(|e| e == "drivers/gpu")));
    }

    #[test]
    fn ci_groups_replace_only_the_tags_that_span_groups() {
        // `drivers/wireless` runs as the three groups that hold it, a tag one
        // of them covers does not run twice, and the rest stay their own boots.
        let groups = ci_kernel_test_groups(
            Some("frame,drivers/wireless,drivers/wireless/rtw/x,io"),
            Some("drivers/gpu"),
        )
        .unwrap();
        let labels: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(
            labels,
            ["iwlwifi-gen2", "iwlwifi", "drivers-wireless", "shard-1"]
        );
        assert_eq!(groups[3].subsystems, "frame,io");

        // `drivers/fs` brings the whole filesystem group.
        let groups = ci_kernel_test_groups(Some("filesystem/xattr,drivers/fs"), None).unwrap();
        let labels: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(labels, ["btrfs", "filesystem"]);
    }

    #[test]
    fn ci_groups_wide_selection_runs_the_whole_groups_it_touches() {
        // Thirteen tags across two fixed groups (`net` and `bpf`), plus a
        // GPU tag that belongs to the GPU job.
        let mut tags: Vec<String> = (0..12).map(|i| format!("net/case{i}")).collect();
        tags.push("bpf/verifier".into());
        tags.push("drivers/gpu/dcn".into());
        let groups = ci_kernel_test_groups(Some(&tags.join(",")), Some("drivers/gpu")).unwrap();
        let labels: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(labels.len(), 2, "{labels:?}");
        assert!(labels.contains(&"net") && labels.contains(&"bpf"));

        // Every selected tag is run by some group, wherever it lives: one
        // tag per fixed group, one in `core`, and one parent entry that
        // spans several groups.
        let mut wide = tags.clone();
        for extra in ["scheduler", "frame/smp", "userspace/exec", "drivers"] {
            wide.push(extra.into());
        }
        let groups = ci_kernel_test_groups(Some(&wide.join(",")), Some("drivers/gpu")).unwrap();
        for tag in wide.iter().filter(|t| !t.starts_with("drivers/gpu")) {
            let covered = groups.iter().any(|g| {
                let spec = GroupSpec {
                    label: String::new(),
                    include: split_filter_list(Some(&g.subsystems)),
                    exclude: split_filter_list(Some(&g.exclude)),
                };
                group_selects(&spec, tag)
            });
            // `drivers` itself is split between groups; its parts are what
            // must be there.
            assert!(covered || tag == "drivers", "{tag} not covered");
        }
        for part in ["drivers/usb", "drivers/fs/btrfs", "drivers/wireless/mt76"] {
            assert!(
                groups.iter().any(|g| group_selects(
                    &GroupSpec {
                        label: String::new(),
                        include: split_filter_list(Some(&g.subsystems)),
                        exclude: split_filter_list(Some(&g.exclude)),
                    },
                    part
                )),
                "{part} not covered"
            );
        }
    }

    #[test]
    fn ci_groups_reject_invalid_filters() {
        assert!(ci_kernel_test_groups(Some("bad tag"), None).is_err());
        assert!(ci_kernel_test_groups(Some("net"), Some("bad=tag")).is_err());
    }

    #[test]
    fn dedupe_drops_covered_entries() {
        let input: Vec<String> = ["drivers", "drivers/gpu", "net", "net"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            dedupe_subsystem_prefixes(&input),
            vec!["drivers".to_string(), "net".to_string()]
        );
        let child_first: Vec<String> = ["net/tcp", "net"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            dedupe_subsystem_prefixes(&child_first),
            vec!["net".to_string()]
        );
    }

    #[test]
    fn partial_parse_filtered_stream_recovers_the_in_flight_test() {
        let serial = "\
── kernel_test (filtered: 1) ──
  [run] bpf / smoke_bpf_ok
  [ OK ] bpf / smoke_bpf_ok
  [run] bpf / smoke_bpf_hangs
";
        let partial = parse_partial_boot_results(serial);
        assert_eq!(partial.passed, 1);
        assert_eq!(partial.failed, 0);
        assert_eq!(
            partial.in_flight,
            Some(("bpf".to_string(), "smoke_bpf_hangs".to_string()))
        );
    }

    #[test]
    fn partial_parse_unfiltered_stream_uses_group_headers() {
        let serial = "\
── bpf ─
  [run] smoke_bpf_ok
  [ OK ] smoke_bpf_ok
  [run] smoke_bpf_bad
  [FAIL] smoke_bpf_bad: map lookup failed
  [run] smoke_bpf_next
  [skip] smoke_bpf_next: no hardware
── memory ─
  [run] smoke_mem_hangs
";
        let partial = parse_partial_boot_results(serial);
        assert_eq!(partial.passed, 1);
        assert_eq!(partial.failed, 1);
        assert_eq!(partial.skipped, 1);
        assert_eq!(
            partial.failing,
            vec![(
                "bpf".to_string(),
                "smoke_bpf_bad".to_string(),
                "map lookup failed".to_string()
            )]
        );
        assert_eq!(
            partial.in_flight,
            Some(("memory".to_string(), "smoke_mem_hangs".to_string()))
        );
    }

    #[test]
    fn partial_parse_completed_stream_has_no_in_flight_test() {
        let serial = "\
── kernel_test (filtered: 1) ──
  [run] net / smoke_net_ok
  [ OK ] net / smoke_net_ok
── summary: 1 pass, 0 fail, 0 skip ──
";
        let partial = parse_partial_boot_results(serial);
        assert_eq!(partial.passed, 1);
        assert_eq!(partial.in_flight, None);
    }

    #[cfg(unix)]
    #[test]
    fn completed_filtered_boot_retains_failure_names() {
        use std::os::unix::process::ExitStatusExt;
        let serial = "\
── kernel_test (filtered: 1) ──\r
  [run] drivers/usb / broken_detach\r
  [FAIL] drivers/usb / broken_detach: provider still published\r
  [run] drivers/net / broken_resume\r
  [FAIL] drivers/net / broken_resume: queue not restored\r
── summary: 0 pass, 2 fail, 0 skip ──\r
";
        let outcome = interpret_boot(
            "drivers",
            BootOutcome::Exited {
                status: std::process::ExitStatus::from_raw(3 << 8),
                serial: serial.as_bytes().to_vec(),
            },
            Arch::X86_64,
            900,
            1,
        );
        assert_eq!(outcome.verdict, GroupVerdict::Failed);
        assert_eq!(outcome.failed, 2);
        assert_eq!(
            outcome.failing,
            vec![
                (
                    "drivers/usb".into(),
                    "broken_detach".into(),
                    "provider still published".into()
                ),
                (
                    "drivers/net".into(),
                    "broken_resume".into(),
                    "queue not restored".into()
                ),
            ]
        );
    }

    #[test]
    fn killed_boot_charges_the_in_flight_test_as_a_timeout_failure() {
        let serial = "\
── kernel_test (filtered: 1) ──
  [run] bpf / smoke_bpf_ok
  [ OK ] bpf / smoke_bpf_ok
  [run] bpf / smoke_bpf_hangs
";
        let outcome = interpret_boot(
            "bpf",
            BootOutcome::Killed {
                reason: "timed out waiting for QEMU to exit".to_string(),
                cpu_state: "busy".to_string(),
                serial: serial.as_bytes().to_vec(),
                elapsed_secs: 900,
            },
            Arch::X86_64,
            900,
            900,
        );
        assert_eq!(outcome.verdict, GroupVerdict::TimedOut);
        assert_eq!(outcome.passed, 1);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.failing.len(), 1);
        assert_eq!(outcome.failing[0].0, "bpf");
        assert_eq!(outcome.failing[0].1, "smoke_bpf_hangs");
        assert!(outcome.failing[0].2.contains("timeout after 900s"));
    }

    #[test]
    fn split_filter_list_trims_and_drops_empties() {
        assert_eq!(
            split_filter_list(Some(" drivers/gpu, net ,, ")),
            vec!["drivers/gpu".to_string(), "net".to_string()]
        );
        assert!(split_filter_list(None).is_empty());
    }
}

/// Boot the kernel under QEMU *without* the `kernel-test` feature
/// (i.e. the real init flow), capture stdout line-by-line, and check
/// for panic markers + known success markers. This catches regressions
/// that the per-module smokes can't — e.g. the `bare_main.rs:1813`
/// PCR-0 self-measure that panicked at boot but passed every unit test
/// because the broken code path only runs in the late-boot async task.
///
/// Success criteria: all expected markers seen within the timeout, no
/// panic marker observed.
/// Failure: any panic marker, OR timeout without all success markers.
fn boot_smoke_cmd(args: &BootSmokeArgs) -> Result<()> {
    // Force the `boot-smoke` feature on so the kernel triggers a clean
    // ACPI S5 / PSCI SYSTEM_OFF transition after the real init flow drains.
    // Same pattern as the kernel-test harness — no kill-after-timeout
    // race; QEMU exits naturally on success or stays alive on hang.
    // The raspi4b board has no PSCI to power off through and loads a
    // raw Image rather than the ELF, so its smoke is the marker-based
    // harness in `raspi4b::boot_smoke` (same build, same feature).
    let prebuilt = args.prebuilt.clone();
    let mut args = args.build.clone();
    ensure_feature(&mut args.features, "boot-smoke");

    let root = workspace_root()?;
    // A prebuilt image (CI's debug link-gate build) is booted as-is;
    // it must already carry the `boot-smoke` feature.
    let kernel = match &prebuilt {
        Some(kernel) => kernel.clone(),
        None => cargo_build(&args, &root)?.join(&args.package),
    };
    if !kernel.exists() {
        bail!(
            "expected kernel binary at {} — did `cargo build` succeed?",
            kernel.display()
        );
    }

    if args.board == Board::Raspi4b {
        return raspi4b::boot_smoke(&args, &root, &kernel, boot_smoke_timeout_secs());
    }

    let qemu = args.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&args, &kernel)?);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());

    println!(
        "cargo narf test boot-smoke: launching {} {}",
        qemu,
        kernel.display()
    );

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;

    wait_for_boot_smoke(child, "boot-smoke", boot_smoke_timeout_secs(), args.arch)
}

/// How long to let the kernel-test QEMU phase run before calling it a hang.
///
/// The whole suite is one boot: every subsystem's smokes run in a single
/// kernel, so this bound has to cover all of them, not the slowest one. A
/// measured full local run (`cargo narf test test` with no `--subsystem`, 8041
/// smokes) spends 1228 s in this phase on this KVM host. The default is
/// roughly double that, because what it has to survive is not the median run
/// but the worst one on a loaded machine — and because being generous costs
/// nothing: a healthy run exits on its own and never approaches the cap.
///
/// The previous 600 s could not pass a full local run at all — it killed the
/// boot part-way through `syscall_abi` and reported "possible kernel hang"
/// for a suite that was working correctly. CI never saw it, because the
/// workflow already exports `XTASK_QEMU_TIMEOUT_SECS=2400`; only developers
/// running everything locally hit it, and the failure looked like a kernel
/// bug rather than a harness limit.
///
/// A scoped run (`--subsystem`) finishes in a fraction of this, so the cap
/// costs nothing there: it bounds a hang, it does not pace a healthy run.
fn kernel_test_timeout_secs() -> u64 {
    std::env::var("XTASK_QEMU_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2400)
}

/// Per-group wall-clock cap for one kernel-test boot in `--split` mode
/// (`XTASK_QEMU_GROUP_TIMEOUT_SECS`).
///
/// Derivation (CI run 40249683627 on main dafea30f3, x86_64 TCG — the
/// slower arch for CPU-bound groups): the whole 11,255-test primary
/// suite's guest time is ≈820 s of summed per-test durations, and the
/// group partition below concentrates almost all of it in one group —
/// the btrfs subtree measures ≈400 s (its slowest single test,
/// `smoke_btrfs_root_rw_metadata_reserve`, is 307 s on x86_64 / 97 s on
/// aarch64). Every other group measures ≤ ≈125 s. 900 s is ≈2.25× the
/// slowest group's measured time: headroom for TCG variance and host
/// load, while a hang in any group costs at most 900 s instead of the
/// whole phase's 2400 s — and the other groups still run and report.
/// A healthy split run totals ≈880 s of guest time plus eleven short
/// boots, well inside the kernel-test job's 60-minute limit.
///
/// The btrfs group has grown since: it needs about 1300 s on GitHub's
/// x86_64 runners, so the CI workflow sets 1800 there.
fn kernel_test_group_timeout_secs() -> u64 {
    std::env::var("XTASK_QEMU_GROUP_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(900)
}

/// The QEMU exit status of an all-pass kernel-test boot: x86_64
/// `isa-debug-exit` encodes `(code << 1) | 1`, so the runner's
/// `exit_kernel(0)` surfaces as status 1 (a failed suite exits 1 →
/// status 3); aarch64 shuts down via PSCI/semihosting and QEMU exits
/// with the kernel code directly (0 on all-pass).
fn expected_all_pass_status(arch: Arch) -> Option<i32> {
    match arch {
        Arch::X86_64 => Some(1),
        Arch::Aarch64 => Some(0),
    }
}

/// One split-mode group's guest selection: the `test_subsystem=` /
/// `test_subsystem_exclude=` cmdline filters for its boot. An empty
/// `include` selects the whole suite (the guest's unfiltered run).
struct GroupSpec {
    label: String,
    include: Vec<String>,
    exclude: Vec<String>,
}

/// The fixed partition of the full suite for `--split` runs without a
/// `--subsystem` filter, ordered slowest-first so the long groups start
/// early and a late hang leaves the least work unreported. Includes are
/// disjoint and the last group (`core`) is the exact complement of the
/// others — the guest's include-minus-exclude prefix filters partition
/// the registry exactly — so every registered subsystem runs in exactly
/// one group, including subsystems added after this table. Measured
/// group costs (x86_64 TCG, run 40249683627): btrfs ≈400 s, userspace
/// ≈125 s, syscall_abi ≈70 s, bpf ≈60 s, net ≈55 s, drivers/wireless
/// ≈35 s, filesystem + drivers/fs remainder ≈30 s, drivers-rest ≈20 s,
/// core ≈60 s.
///
/// iwlwifi boots apart from the other wireless drivers, in two halves. The
/// wireless fixtures keep the DMA buffers of a device dropped while armed, as
/// the drivers do, and one guest did not have enough for all of them: about
/// 3700 tests used up aarch64's 1 GiB, so that 301 iwlwifi tests skipped and
/// 14 failed on "DMA allocation failed", and x86_64 ran out in the last part
/// of iwlwifi. In one boot they also took 905 s on x86_64, past the cap.
const FULL_SUITE_GROUPS: &[(&str, &[&str], &[&str])] = &[
    ("btrfs", &["drivers/fs/btrfs"], &[]),
    ("userspace", &["userspace"], &[]),
    ("syscall-abi", &["syscall_abi"], &[]),
    ("bpf", &["bpf"], &[]),
    ("net", &["net", "narf-net"], &[]),
    (
        "filesystem",
        &["filesystem", "drivers/fs"],
        &["drivers/fs/btrfs"],
    ),
    ("iwlwifi-gen2", &["drivers/wireless/iwlwifi/gen2"], &[]),
    (
        "iwlwifi",
        &["drivers/wireless/iwlwifi"],
        &["drivers/wireless/iwlwifi/gen2"],
    ),
    (
        "drivers-wireless",
        &["drivers/wireless"],
        &["drivers/wireless/iwlwifi"],
    ),
    (
        "drivers-rest",
        &["drivers"],
        &["drivers/fs", "drivers/wireless"],
    ),
    (
        "core",
        &[],
        &[
            "drivers",
            "syscall_abi",
            "userspace",
            "bpf",
            "net",
            "narf-net",
            "filesystem",
        ],
    ),
];

/// Build the full-suite group list, appending the caller's own
/// `--exclude-subsystem` entries to every group (CI's primary split run
/// excludes `drivers/gpu` this way; the dedicated GPU job is unchanged).
fn full_suite_groups(caller_exclude: &[String]) -> Vec<GroupSpec> {
    FULL_SUITE_GROUPS
        .iter()
        .map(|(label, include, exclude)| {
            let mut exclude: Vec<String> = exclude.iter().map(|s| (*s).to_string()).collect();
            for extra in caller_exclude {
                if !exclude.contains(extra) {
                    exclude.push(extra.clone());
                }
            }
            GroupSpec {
                label: (*label).to_string(),
                include: include.iter().map(|s| (*s).to_string()).collect(),
                exclude,
            }
        })
        .collect()
}

/// Host mirror of the guest's `subsystem_selected`
/// (`verification/src/lib.rs`): `want` selects `have` when they are
/// equal or `have` is in `want`'s `/`-delimited subtree.
fn subsystem_prefix_selected(have: &str, want: &str) -> bool {
    have == want
        || (have.len() > want.len()
            && have.as_bytes()[want.len()] == b'/'
            && have.starts_with(want))
}

/// Whether `group`'s filters select `subsystem`, under the guest's
/// semantics: selected by any include entry (or by the empty include,
/// which selects everything), and not excluded by any exclude entry.
/// The unit tests also prove with it that the full-suite table partitions
/// the registry exactly; group boots themselves are selected by the guest
/// from the same filters.
fn group_selects(group: &GroupSpec, subsystem: &str) -> bool {
    (group.include.is_empty()
        || group
            .include
            .iter()
            .any(|w| subsystem_prefix_selected(subsystem, w)))
        && !group
            .exclude
            .iter()
            .any(|w| subsystem_prefix_selected(subsystem, w))
}

/// Whether `group` can run any test that the filter entry `tag` selects:
/// one of them lies in the other's subtree, and the group does not exclude
/// the entry outright. Errs towards true, since an extra group only adds
/// tests.
fn group_touches(group: &GroupSpec, tag: &str) -> bool {
    let included = group.include.is_empty()
        || group
            .include
            .iter()
            .any(|w| subsystem_prefix_selected(tag, w) || subsystem_prefix_selected(w, tag));
    included
        && !group
            .exclude
            .iter()
            .any(|w| subsystem_prefix_selected(tag, w))
}

/// Split a validated comma-separated filter value into its entries.
fn split_filter_list(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Drop filter entries already covered by another entry's subtree (and
/// exact duplicates): affected-mode groups boot once per entry, and a
/// parent entry's boot already runs its children's tests.
fn dedupe_subsystem_prefixes(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in list {
        if out
            .iter()
            .any(|kept| subsystem_prefix_selected(entry, kept))
        {
            continue;
        }
        out.retain(|kept| !subsystem_prefix_selected(kept, entry));
        out.push(entry.clone());
    }
    out
}

/// One kernel-test CI fan-out group (fan-out scope L1(b)/L2): the
/// matrix entry a group job boots with `--prebuilt`. `subsystems`
/// is the comma-separated include filter (empty selects everything
/// not excluded — the full-suite `core` group); `exclude` is the
/// comma-separated exclude filter. `slug` is the artifact-safe form
/// of `label` (artifact names cannot contain `/`).
#[derive(Debug, PartialEq, Eq)]
struct CiKernelTestGroup {
    label: String,
    slug: String,
    subsystems: String,
    exclude: String,
}

/// Up to this many deduped tags an affected selection boots tag by tag.
/// Above it the selection runs the fixed full-suite groups it touches
/// instead: a boot costs ~25 s and a job ~2 min of setup before any test
/// runs, and the whole eleven-group suite is eleven jobs, so a wide selection
/// is cheaper as whole groups than as dozens of single-tag boots.
const CI_KERNEL_TEST_TAG_MODE_MAX: usize = 12;
/// Tags per job in tag mode. Each job boots once per tag (`--split`), so
/// this trades runner slots (the repository runs 20 jobs at once) against
/// the serial boots one job pays. Four healthy boots take a few minutes; a
/// job whose boots all hang runs into its own timeout and fails there.
const CI_KERNEL_TEST_SHARD_TAGS: usize = 4;
/// The tests that write the disk image `ci btrfs-postflight` checks.
const BTRFS_SUBSYSTEM: &str = "drivers/fs/btrfs";
/// Per-boot filter budget: each group boot passes one include entry
/// (split mode) plus the exclude list on its own kernel cmdline, so
/// no single boot's filter may exceed the affected planner's
/// 1,024-byte budget (`MAX_SUBSYSTEM_FILTER_BYTES` in
/// `dev/affected.rs`). The enumerator refuses loudly rather than
/// emitting a group whose cmdline would overflow.
const CI_KERNEL_TEST_FILTER_BUDGET_BYTES: usize = 1024;

fn ci_group_slug(label: &str) -> String {
    let slug: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    slug.trim_matches('-').to_string()
}

/// Enumerate the kernel-test CI groups for one run. Pure: the CLI
/// wrapper only prints the JSON. Coverage contract: the union of
/// the groups' selections is exactly the caller's selection minus
/// the exclusions — full runs reuse `full_suite_groups` (the same
/// partition `--split` boots locally), small affected runs keep every
/// deduped tag that is not fully excluded, in order. A wide affected
/// run boots whole groups, so it covers at least its selection.
fn ci_kernel_test_groups(
    subsystems: Option<&str>,
    exclude_subsystem: Option<&str>,
) -> Result<Vec<CiKernelTestGroup>> {
    let caller_exclude = split_filter_list(exclude_subsystem);
    if !caller_exclude.is_empty() {
        validate_test_subsystems(&caller_exclude.join(","))?;
    }
    let entries = split_filter_list(subsystems);
    let specs: Vec<GroupSpec> = if entries.is_empty() {
        full_suite_groups(&caller_exclude)
    } else {
        validate_test_subsystems(&entries.join(","))?;
        let kept: Vec<String> = dedupe_subsystem_prefixes(&entries)
            .into_iter()
            .filter(|entry| {
                !caller_exclude
                    .iter()
                    .any(|excluded| subsystem_prefix_selected(entry, excluded))
            })
            .collect();
        // A tag above a fixed group (`drivers`) holds several groups' worth of
        // tests, more than one boot's time limit is sized for: the groups it
        // touches run in its place. A wide selection runs as whole groups too.
        let (whole, tags): (Vec<String>, Vec<String>) = if kept.len() > CI_KERNEL_TEST_TAG_MODE_MAX
        {
            (kept, Vec::new())
        } else {
            kept.into_iter().partition(|tag| {
                FULL_SUITE_GROUPS.iter().any(|(_, include, _)| {
                    include
                        .iter()
                        .any(|w| *w != tag.as_str() && subsystem_prefix_selected(w, tag))
                })
            })
        };
        let mut specs: Vec<GroupSpec> = full_suite_groups(&caller_exclude)
            .into_iter()
            .filter(|group| whole.iter().any(|tag| group_touches(group, tag)))
            .collect();
        // The btrfs postflight checks the disk image its job's last boot
        // left behind, so btrfs tests get a job to themselves.
        let (btrfs, rest): (Vec<String>, Vec<String>) = tags
            .into_iter()
            .filter(|tag| !specs.iter().any(|group| group_selects(group, tag)))
            .partition(|tag| subsystem_prefix_selected(tag, BTRFS_SUBSYSTEM));
        let shards = btrfs
            .chunks(1)
            .chain(rest.chunks(CI_KERNEL_TEST_SHARD_TAGS))
            .enumerate()
            .map(|(idx, chunk)| GroupSpec {
                label: match chunk {
                    [tag] => tag.clone(),
                    _ => format!("shard-{}", idx + 1),
                },
                include: chunk.to_vec(),
                exclude: caller_exclude.clone(),
            });
        specs.extend(shards);
        specs
    };
    let mut groups = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.into_iter().enumerate() {
        for entry in &spec.include {
            let filter_bytes = entry.len() + spec.exclude.join(",").len();
            if filter_bytes > CI_KERNEL_TEST_FILTER_BUDGET_BYTES {
                bail!(
                    "kernel-test group {} filter is {filter_bytes} bytes, over the \
                     {CI_KERNEL_TEST_FILTER_BUDGET_BYTES}-byte kernel cmdline budget",
                    spec.label
                );
            }
        }
        groups.push(CiKernelTestGroup {
            // Index-prefixed: distinct labels (`drivers/fs` vs
            // `drivers-fs`) can slugify identically, and artifact
            // names must be unique per job.
            slug: format!("{idx}-{}", ci_group_slug(&spec.label)),
            label: spec.label,
            subsystems: spec.include.join(","),
            exclude: spec.exclude.join(","),
        });
    }
    Ok(groups)
}

/// `cargo narf ci kernel-test-groups`: print the groups as one JSON
/// array on stdout for the workflow matrix. An empty array is a
/// real outcome (every affected tag is excluded from the primary
/// jobs, e.g. a GPU-only change) and is printed as `[]`, never
/// swallowed: the workflow summary names it as skipped, not passed.
fn ci_kernel_test_groups_cmd(args: &KernelTestGroupsArgs) -> Result<()> {
    let groups = ci_kernel_test_groups(
        args.subsystems.as_deref(),
        args.exclude_subsystem.as_deref(),
    )?;
    let json: Vec<serde_json::Value> = groups
        .iter()
        .map(|group| {
            serde_json::json!({
                "label": group.label,
                "slug": group.slug,
                "subsystems": group.subsystems,
                "exclude": group.exclude,
            })
        })
        .collect();
    println!("{}", serde_json::Value::Array(json));
    Ok(())
}

/// Test results recovered from a kernel-test boot that never printed
/// its `── summary` line (host kill, guest crash, fatal exception):
/// the tests that did complete, plus the one left in flight. Counts
/// from a partial parse are real printed results, not estimates — the
/// in-flight test is reported separately by the caller as one failure.
#[derive(Default)]
struct PartialBootResults {
    passed: u64,
    failed: u64,
    skipped: u64,
    failing: Vec<(String, String, String)>,
    in_flight: Option<(String, String)>,
}

/// Parse the guest's per-test stream (`verification/src/lib.rs`) from a
/// boot that died before its summary. Handles both live formats: the
/// filtered run's `  [run] {subsystem} / {name}` (completions carry the
/// subsystem too) and the unfiltered run's bare `  [run] {name}` under
/// `── {subsystem} ─` headers (completions are bare, so the subsystem
/// comes from the header / the in-flight entry).
fn parse_partial_boot_results(text: &str) -> PartialBootResults {
    let mut out = PartialBootResults::default();
    let mut current_sub = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        if let Some(mid) = line
            .strip_prefix("── ")
            .and_then(|rest| rest.strip_suffix(" ─"))
        {
            // Subsystem group header. Other `── … ─` banners (the
            // filtered-run banner, the failing-tests header) contain
            // spaces or parentheses; subsystem paths never do.
            if !mid.is_empty() && !mid.contains(' ') && !mid.contains('(') {
                current_sub = mid.to_string();
            }
            continue;
        }
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("[run] ") {
            out.in_flight = Some(split_run_target(rest, &current_sub));
        } else if t.starts_with("[ OK ] ") {
            out.passed += 1;
            out.in_flight = None;
        } else if let Some(rest) = t.strip_prefix("[FAIL] ") {
            out.failed += 1;
            out.failing
                .push(parse_fail_line(rest, &current_sub, out.in_flight.as_ref()));
            out.in_flight = None;
        } else if t.starts_with("[skip] ") {
            out.skipped += 1;
            out.in_flight = None;
        }
    }
    out
}

/// Split a `[run]` target into (subsystem, name): the filtered format
/// is `{subsystem} / {name}`; the unfiltered format is a bare name
/// under the current `── {subsystem} ─` header.
fn split_run_target(rest: &str, current_sub: &str) -> (String, String) {
    match rest.split_once(" / ") {
        Some((sub, name)) => (sub.to_string(), name.to_string()),
        None => (
            if current_sub.is_empty() {
                "(unknown)".to_string()
            } else {
                current_sub.to_string()
            },
            rest.to_string(),
        ),
    }
}

/// Parse one `[FAIL]` payload (`{name}: {why}` or
/// `{subsystem} / {name}: {why}`) into (subsystem, name, why). When the
/// failed test is the one in flight, its identity wins: the unfiltered
/// format's bare FAIL line carries no subsystem of its own.
fn parse_fail_line(
    rest: &str,
    current_sub: &str,
    in_flight: Option<&(String, String)>,
) -> (String, String, String) {
    if let Some((sub, name)) = in_flight {
        if let Some(pos) = rest.find(&format!("{name}: ")) {
            return (
                sub.clone(),
                name.clone(),
                rest[pos + name.len() + 2..].to_string(),
            );
        }
    }
    let (sub, tail) = match rest.split_once(" / ") {
        Some((sub, tail)) => (sub.to_string(), tail),
        None => (
            if current_sub.is_empty() {
                "(unknown)".to_string()
            } else {
                current_sub.to_string()
            },
            rest,
        ),
    };
    match tail.split_once(": ") {
        Some((name, why)) => (sub, name.to_string(), why.to_string()),
        None => (sub, tail.to_string(), String::new()),
    }
}

/// The guest's own `── failing tests ──` list, printed by the
/// unfiltered run after its summary; `(subsystem, name, why)` per line.
/// Filtered runs do not print one (their `[FAIL]` lines are the
/// record), so this is empty for them.
fn parse_failing_list(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut in_list = false;
    for raw_line in text.lines() {
        let line = raw_line.trim_end();
        if line.starts_with("── failing tests ──") {
            in_list = true;
            continue;
        }
        if !in_list {
            continue;
        }
        let t = line.trim();
        match t.split_once(" / ") {
            Some((sub, tail)) => match tail.split_once(": ") {
                Some((name, why)) => out.push((sub.to_string(), name.to_string(), why.to_string())),
                None => break,
            },
            None => break,
        }
    }
    out
}

/// How one split-mode group boot turned out.
#[derive(Debug, PartialEq, Eq)]
enum GroupVerdict {
    Passed,
    Failed,
    /// QEMU exited on its own but the guest never printed a summary
    /// (crash / fatal exception mid-suite).
    Died,
    /// The host killed the boot at the per-group cap.
    TimedOut,
}

/// One group's aggregated result, in the guest's own accounting.
struct GroupOutcome {
    label: String,
    verdict: GroupVerdict,
    passed: u64,
    failed: u64,
    skipped: u64,
    failing: Vec<(String, String, String)>,
    elapsed_secs: u64,
    serial: Vec<u8>,
}

/// Turn one group's raw boot outcome into counts and a verdict. A boot
/// that produced a guest summary is judged by it (plus the exit-status
/// check the single-boot gate applies). A boot without one — killed at
/// the cap, or dead on its own — is accounted from the tests that did
/// complete, and the test left in flight (or the boot itself, when no
/// test was in flight) counts as exactly one failure with a `why` that
/// names the containment event: a timeout is a failure, never a skip,
/// and the phase continues with the next group either way.
fn interpret_boot(
    label: &str,
    outcome: BootOutcome,
    arch: Arch,
    group_cap: u64,
    elapsed_secs: u64,
) -> GroupOutcome {
    let base = GroupOutcome {
        label: label.to_string(),
        verdict: GroupVerdict::Failed,
        passed: 0,
        failed: 0,
        skipped: 0,
        failing: Vec::new(),
        elapsed_secs,
        serial: Vec::new(),
    };
    match outcome {
        BootOutcome::Exited { status, serial } => {
            let text = String::from_utf8_lossy(&serial);
            match kernel_test_summary(&text) {
                Some(summary) => {
                    let mut failing = parse_failing_list(&text);
                    // Filtered boots print inline FAIL records without a
                    // trailing failure list. Keep their identities even when
                    // emit_serial_tail omits the earlier part of the stream.
                    if failing.is_empty() && summary.fail != 0 {
                        failing = parse_partial_boot_results(&text).failing;
                    }
                    let mut out = GroupOutcome {
                        passed: summary.pass,
                        failed: summary.fail,
                        skipped: summary.skip,
                        failing,
                        serial,
                        ..base
                    };
                    if summary.fail == 0 && status.code() == expected_all_pass_status(arch) {
                        out.verdict = GroupVerdict::Passed;
                    } else if summary.fail == 0 {
                        // The guest claims all-pass but QEMU's exit
                        // status disagrees — the same mismatch the
                        // single-boot gate bails on. Host-attributed:
                        // one synthetic failure so the counts stay
                        // honest.
                        out.failed += 1;
                        out.failing.push((
                            "(boot)".to_string(),
                            label.to_string(),
                            format!(
                                "QEMU exited with {status} (all-pass is {:?} on this arch) \
                                 but the guest summary reported no failures",
                                expected_all_pass_status(arch)
                            ),
                        ));
                    }
                    out
                }
                None => {
                    let partial = parse_partial_boot_results(&text);
                    let mut out = GroupOutcome {
                        passed: partial.passed,
                        failed: partial.failed,
                        skipped: partial.skipped,
                        failing: partial.failing,
                        verdict: GroupVerdict::Died,
                        serial,
                        ..base
                    };
                    out.failed += 1;
                    match partial.in_flight {
                        Some((sub, name)) => out.failing.push((
                            sub,
                            name,
                            format!(
                                "guest exited ({status}) mid-test — no result reported; \
                                 the rest of this group did not run"
                            ),
                        )),
                        None => out.failing.push((
                            "(boot)".to_string(),
                            label.to_string(),
                            format!(
                                "guest exited ({status}) without printing a summary — \
                                 no result for this group"
                            ),
                        )),
                    }
                    out
                }
            }
        }
        BootOutcome::Killed {
            reason,
            cpu_state,
            serial,
            ..
        } => {
            let text = String::from_utf8_lossy(&serial);
            let partial = parse_partial_boot_results(&text);
            let timed_out = reason.starts_with("timed out");
            let why = if timed_out {
                format!(
                    "timeout after {group_cap}s — host per-group cap \
                     (XTASK_QEMU_GROUP_TIMEOUT_SECS); the test never reported a result \
                     and its group boot was killed (QEMU CPU at kill: {cpu_state})"
                )
            } else {
                format!(
                    "host killed the boot ({reason}; QEMU CPU at kill: {cpu_state}); \
                     the test never reported a result"
                )
            };
            let mut out = GroupOutcome {
                passed: partial.passed,
                failed: partial.failed,
                skipped: partial.skipped,
                failing: partial.failing,
                verdict: if timed_out {
                    GroupVerdict::TimedOut
                } else {
                    GroupVerdict::Failed
                },
                serial,
                ..base
            };
            out.failed += 1;
            match partial.in_flight {
                Some((sub, name)) => out.failing.push((sub, name, why)),
                None => out
                    .failing
                    .push(("(boot)".to_string(), label.to_string(), why)),
            }
            out
        }
    }
}

/// Phase 1 of `cargo narf test test --split`: boot the kernel once per
/// group, each boot capped at [`kernel_test_group_timeout_secs`], and
/// aggregate the per-group results into the same
/// `── summary: P pass, F fail, S skip ──` + `── failing tests ──`
/// contract the guest's own unfiltered run prints, so CI tooling and
/// humans read split and single-boot runs identically. A group that
/// hangs, dies, or fails costs its own boot only; the remaining groups
/// still run. Bails when any group did not pass, like the single-boot
/// gate.
fn run_kernel_test_phase_split(
    smoke_args: &BuildArgs,
    subsystem: Option<&str>,
    exclude_subsystem: Option<&str>,
    prebuilt: Option<&Path>,
) -> Result<()> {
    let caller_exclude = split_filter_list(exclude_subsystem);
    let groups: Vec<GroupSpec> = match subsystem {
        Some(raw) => dedupe_subsystem_prefixes(&split_filter_list(Some(raw)))
            .into_iter()
            .map(|entry| GroupSpec {
                label: entry.clone(),
                include: vec![entry],
                exclude: caller_exclude.clone(),
            })
            .collect(),
        None => full_suite_groups(&caller_exclude),
    };
    let cap = kernel_test_group_timeout_secs();
    // The caller's own XTASK_QEMU_APPEND (usually unset) is the base
    // every group boot starts from; group filters are appended per
    // boot and the base is restored after each one.
    let base_append = std::env::var("XTASK_QEMU_APPEND").ok();
    println!(
        "cargo narf: kernel-test phase (split): {} group(s), per-group cap {cap}s",
        groups.len()
    );
    let mut outcomes: Vec<GroupOutcome> = Vec::new();
    for (idx, group) in groups.iter().enumerate() {
        let mut parts: Vec<String> = Vec::new();
        if let Some(base) = base_append.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(base.to_string());
        }
        if !group.include.is_empty() {
            parts.push(format!("test_subsystem={}", group.include.join(",")));
        }
        if !group.exclude.is_empty() {
            parts.push(format!(
                "test_subsystem_exclude={}",
                group.exclude.join(",")
            ));
        }
        if parts.is_empty() {
            std::env::remove_var("XTASK_QEMU_APPEND");
        } else {
            std::env::set_var("XTASK_QEMU_APPEND", parts.join(" "));
        }
        println!(
            "cargo narf: kernel-test group {}/{} ({}) — booting",
            idx + 1,
            groups.len(),
            group.label
        );
        let started = std::time::Instant::now();
        let boot = run_boot(smoke_args, true, cap, prebuilt);
        let elapsed = started.elapsed().as_secs();
        match base_append.as_deref() {
            Some(value) => std::env::set_var("XTASK_QEMU_APPEND", value),
            None => std::env::remove_var("XTASK_QEMU_APPEND"),
        }
        // A spawn-level error (QEMU missing, image missing) aborts the
        // phase like the single-boot path; a guest that merely hung or
        // died is an outcome, not an error.
        let outcome = interpret_boot(&group.label, boot?, smoke_args.arch, cap, elapsed);
        let text = String::from_utf8_lossy(&outcome.serial);
        for line in text.lines() {
            if line.contains("NETBENCH_RESULT ") || line.contains("NETBENCH_JSON ") {
                println!("{line}");
            }
        }
        println!(
            "── group {}/{} ({}): {} pass, {} fail, {} skip in {}s ──",
            idx + 1,
            groups.len(),
            outcome.label,
            outcome.passed,
            outcome.failed,
            outcome.skipped,
            outcome.elapsed_secs
        );
        if outcome.verdict == GroupVerdict::Passed && outcome.passed == 0 {
            println!(
                "cargo narf test test: warning: kernel-test group {} reported zero passing \
                 tests — check the group filter",
                outcome.label
            );
        }
        if outcome.verdict != GroupVerdict::Passed {
            emit_serial_tail(&outcome.serial);
        }
        outcomes.push(outcome);
    }

    let (mut total_pass, mut total_fail, mut total_skip) = (0u64, 0u64, 0u64);
    let mut failing_all: Vec<&(String, String, String)> = Vec::new();
    for outcome in &outcomes {
        total_pass += outcome.passed;
        total_fail += outcome.failed;
        total_skip += outcome.skipped;
        failing_all.extend(outcome.failing.iter());
    }
    println!("── summary: {total_pass} pass, {total_fail} fail, {total_skip} skip ──");
    if !failing_all.is_empty() {
        println!("── failing tests ──");
        for (sub, name, why) in failing_all.iter().take(32) {
            println!(" {sub} / {name}: {why}");
        }
        if failing_all.len() > 32 {
            println!(" ... and {} more", failing_all.len() - 32);
        }
    }
    let bad: Vec<&GroupOutcome> = outcomes
        .iter()
        .filter(|o| o.verdict != GroupVerdict::Passed)
        .collect();
    if !bad.is_empty() {
        let names: Vec<String> = bad
            .iter()
            .map(|o| format!("{} ({:?})", o.label, o.verdict))
            .collect();
        bail!(
            "cargo narf test test: kernel-test phase (split) failed — {} of {} group(s) did not \
             pass: {}. See the per-group lines and the `── failing tests ──` list above.",
            bad.len(),
            outcomes.len(),
            names.join(", ")
        );
    }
    Ok(())
}

/// How long to let a boot-smoke run take before calling it a hang.
///
/// This MUST stay above the largest per-initcall budget the kernel itself
/// declares, or the harness kills a boot the kernel considers healthy and
/// reports it as "possible kernel hang" — which is what the 90-second default
/// did to `btrfs-write-smoke`. That initcall registers a 120 000 ms budget and
/// measures 80–160 s depending on host load, so a 90-second cap could never
/// pass it reliably: the failure looked like a hang in the btrfs write path
/// and was really the harness being stricter than the workload it launched.
///
/// The headroom above 120 s is for host load, not for the workload growing
/// into it.
///
/// This used to record that `btrfs-write-smoke`'s per-file cost ROSE with
/// tree size — 12.4e9 cycles for the first sixteen files, 29.9e9 for the next
/// sixteen — because every write drove a full `commit_txn`, and noted that as
/// worth fixing. It was fixed: writes now accumulate into a batched
/// transaction, so a commit is amortised across operations instead of paid
/// per write, and the smoke measures around 2.9e9 cycles rather than the
/// 19e9 it did. The bound is kept where it is anyway — it exists to catch a
/// hang, and there is no reason to make it tighter than the kernel's own
/// 120 000 ms initcall budget plus room for a loaded host.
fn boot_smoke_timeout_secs() -> u64 {
    std::env::var("XTASK_BOOT_SMOKE_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(300)
}

/// The kernel's line about a staged module that did not autoload, if the
/// boot has one.
///
/// The autoload initcall stops at the first module it cannot load, and the
/// boot carries on without that module and every one after it, so it still
/// ends cleanly. A boot without `modules_load=` reports `not-present` and
/// never matches.
fn module_autoload_failure(transcript: &str) -> Option<&str> {
    let line_with = |marker: &str| transcript.lines().find(|line| line.contains(marker));
    let initcall = line_with("modules-initramfs-autoload -> error")?;
    // The line before it names the module and the reason.
    Some(line_with("modules: autoload ").unwrap_or(initcall).trim())
}

#[cfg(test)]
mod module_autoload_failure_tests {
    use super::{module_autoload_failure, workspace_root};

    #[test]
    fn a_refused_module_is_reported_with_its_reason() {
        let boot = "  init: subsys / modules-initramfs-autoload ...\r\n  \
            modules: autoloaded e1000 from lib/modules/a.ko in DRIVER_0\r\n  \
            modules: autoload failed for lib/modules/b.ko: Load(Manifest(Missing))\r\n  \
            init: subsys / modules-initramfs-autoload -> error: module autoload failed\r\n\
            boot-smoke: clean exit\r\n";
        assert_eq!(
            module_autoload_failure(boot),
            Some("modules: autoload failed for lib/modules/b.ko: Load(Manifest(Missing))")
        );
        // An error that names no module still fails the boot.
        let bare = "init: subsys / modules-initramfs-autoload -> error: \
            modules_load requires an initramfs\n";
        assert_eq!(module_autoload_failure(bare), Some(bare.trim()));
    }

    #[test]
    fn a_boot_that_loads_its_modules_or_stages_none_passes() {
        for end in ["ok", "not-present"] {
            let boot = format!("init: subsys / modules-initramfs-autoload -> {end}\n");
            assert_eq!(module_autoload_failure(&boot), None, "{end}");
        }
    }

    #[test]
    fn markers_match_the_kernel_source() {
        // A renamed initcall or message would make the check pass on
        // every boot, so pin both to the code that prints them.
        let source = workspace_root().unwrap().join("modules/src/lib.rs");
        let text = std::fs::read_to_string(source).unwrap();
        assert!(text.contains("\"modules-initramfs-autoload\""));
        assert!(text.contains("modules: autoload failed for {}"));
        assert!(text.contains("modules: autoload path not found"));
    }
}

/// Validate a QEMU boot that was built with the `boot-smoke` feature.
///
/// The reader is joined only after QEMU has exited (or has been killed);
/// joining it while a timed-out QEMU still owns the pipe would deadlock.
fn wait_for_boot_smoke(
    mut child: std::process::Child,
    label: &'static str,
    timeout_secs: u64,
    arch: Arch,
) -> Result<()> {
    // Panic markers — any one of these in stdout triggers failure
    // even if QEMU then exits cleanly.
    let panic_markers = PANIC_MARKERS;

    // Capture stdout. Successful gates stay concise by default; CI can tee the
    // stream live while retaining the same marker parsing and failure tail.
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdout"))?;
    let tee_stdout = serial_tee_enabled();
    let reader_handle =
        std::thread::spawn(move || capture_serial_stream(stdout, None, tee_stdout, None));

    // Wait for QEMU to exit naturally after the guest powers itself off,
    // OR force-kill on timeout.
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, false);
        }
        if std::time::Instant::now() >= deadline {
            child.kill()?;
            break (child.wait()?, true);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let transcript = reader_handle
        .join()
        .map_err(|_| anyhow!("cargo narf {label}: serial-reader thread panicked"))?;
    let transcript_text = String::from_utf8_lossy(&transcript);
    let panic_line = transcript_text
        .lines()
        .find(|line| panic_markers.iter().any(|marker| line.contains(marker)));
    let clean_exit_seen = transcript_text.contains("boot-smoke: clean exit");

    if let Some(p) = panic_line {
        emit_serial_tail(&transcript);
        bail!("cargo narf {label}: kernel panic during boot — '{}'", p);
    }
    if timed_out {
        emit_serial_tail(&transcript);
        bail!(
            "cargo narf {label}: kernel did not power off within {}s — possible boot hang",
            timeout_secs
        );
    }
    if !clean_exit_seen {
        emit_serial_tail(&transcript);
        bail!("cargo narf {label}: QEMU exited without the kernel clean-exit marker");
    }
    if let Some(line) = module_autoload_failure(&transcript_text) {
        emit_serial_tail(&transcript);
        bail!("cargo narf {label}: a staged driver module did not load — '{line}'");
    }
    // What a debug kernel prints when it takes locks in an order that can
    // deadlock (lib/src/lockdep.rs).
    let lock_order = transcript_text
        .lines()
        .find(|line| line.contains("WARNING: lock order:"));
    if let Some(line) = lock_order {
        emit_serial_tail(&transcript);
        bail!("cargo narf {label}: '{line}'");
    }
    // ACPI S5 and PSCI SYSTEM_OFF both make QEMU exit naturally with status
    // zero. This deliberately differs from the test-only x86 isa-debug-exit
    // status (1), so accidentally falling back to exit_kernel cannot pass.
    let expected = Some(0);
    if status.code() != expected {
        emit_serial_tail(&transcript);
        bail!(
            "cargo narf {label}: QEMU exited with non-success status {:?} (expected {:?} on {})",
            status.code(),
            expected,
            arch.triple(),
        );
    }
    println!("cargo narf {label}: kernel cleanly exited, no panic markers");
    Ok(())
}

/// Boot the mounted /mnt rootfs's `/lib/systemd/systemd` as REAL PID 1.
/// Threads `init=/usr/lib/systemd/systemd` onto the kernel cmdline
/// (boot-init then spawns the chroot launcher as the first user task, so
/// systemd inherits PID 1 down the execve chain) and captures serial for a
/// bounded window before killing QEMU — systemd as PID 1 never exits, so
/// unlike `boot-smoke` there is no clean-shutdown to wait on. Requires a
/// systemd rootfs disk at `target/narf-vblk.img` (built out-of-band; not
/// committed).
fn systemd_pid1_cmd(args: &BuildArgs) -> Result<()> {
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf run systemd-pid1: only x86_64 is wired (aarch64 boot-init is a stub)");
    }
    // XTASK_SYSTEMD_PID1_NET_CHECK=1 turns the boot into a network
    // acceptance run: a host-side listener answers the in-guest
    // `narf-net-check` gate through the SLIRP gateway, and the gate's
    // single verdict line becomes the run's success/failure contract.
    let net_check = std::env::var("XTASK_SYSTEMD_PID1_NET_CHECK")
        .map(|v| v == "1")
        .unwrap_or(false);
    let mut args = args.clone();
    configure_distro_pid1_build(&mut args, net_check);

    let root = workspace_root()?;
    let disk = virtio_blk_image_path();
    if !disk.exists() {
        bail!(
            "cargo narf run systemd-pid1: no rootfs disk at {} — build a systemd rootfs image first",
            disk.display()
        );
    }

    let net_check_port = if net_check {
        let port = spawn_net_check_listener()?;
        println!(
            "cargo narf run systemd-pid1: net-check listener on 127.0.0.1:{port} \
             (guest fetches http://10.0.2.2:{port}/)"
        );
        Some(port)
    } else {
        None
    };

    // Thread `init=/usr/lib/systemd/systemd` (and the opt-in net-check tokens) onto the
    // kernel cmdline (multiboot2 -append), preserving any caller-provided
    // XTASK_QEMU_APPEND. Set BEFORE qemu_args() runs — it reads
    // XTASK_QEMU_APPEND.
    let existing = std::env::var("XTASK_QEMU_APPEND").unwrap_or_default();
    std::env::set_var(
        "XTASK_QEMU_APPEND",
        systemd_pid1_cmdline(&existing, net_check_port),
    );

    let out_dir = cargo_build(&args, &root)?;
    let kernel = out_dir.join(&args.package);
    if !kernel.exists() {
        bail!(
            "expected kernel binary at {} — did `cargo build` succeed?",
            kernel.display()
        );
    }

    let qemu = args.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&args, &kernel)?);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());

    let secs = std::env::var("XTASK_SYSTEMD_PID1_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);
    // The net-check gate prints exactly one verdict line; key the run's
    // pass/fail to it unless the caller pinned explicit markers.
    let success_marker = std::env::var("XTASK_SYSTEMD_PID1_SUCCESS_MARKER")
        .ok()
        .filter(|marker| !marker.is_empty())
        .or_else(|| net_check.then(|| "NARF-NET-CHECK: OK".to_string()));
    let failure_marker = std::env::var("XTASK_SYSTEMD_PID1_FAILURE_MARKER")
        .ok()
        .filter(|marker| !marker.is_empty())
        .or_else(|| net_check.then(|| "NARF-NET-CHECK: FAIL".to_string()));

    println!(
        "cargo narf run systemd-pid1: launching {} {} (capturing serial for {}s)",
        qemu,
        kernel.display(),
        secs
    );

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;

    let panic_markers = PANIC_MARKERS;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdout"))?;
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap2 = captured.clone();
    // 0 = no marker, 1 = success, 2 = failure. The reader owns classification;
    // the control loop only observes this byte and terminates QEMU promptly.
    let marker_state = Arc::new(AtomicU8::new(0));
    let marker_state_reader = marker_state.clone();
    let success_marker_reader = success_marker.clone();
    let failure_marker_reader = failure_marker.clone();
    let reader_handle = std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        let stdout = std::io::stdout();
        let mut host_stdout = stdout.lock();
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.contains("Closing set fd ") {
                continue;
            }
            emit_serial_line(&mut host_stdout, &line);
            if let Ok(mut g) = cap2.lock() {
                g.push(line.clone());
            }
            match classify_serial_marker(
                &line,
                success_marker_reader.as_deref(),
                failure_marker_reader.as_deref(),
            ) {
                SerialMarkerMatch::None => {}
                SerialMarkerMatch::Success => {
                    // Preserve a failure observed on an earlier line.
                    let _ = marker_state_reader.compare_exchange(
                        0,
                        1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
                SerialMarkerMatch::Failure => {
                    // Failure is sticky even if a later line contains success.
                    marker_state_reader.store(2, Ordering::Release);
                }
            }
        }
    });

    // Bounded capture window, then kill — systemd PID 1 does not exit.
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            break; // kernel died / exited early
        }
        if marker_state.load(Ordering::Acquire) != 0 {
            let _ = child.kill();
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.wait();
    let _ = reader_handle.join();

    // Digest: surface the systemd-relevant lines + any panic marker.
    let lines = captured.lock().map(|g| g.clone()).unwrap_or_default();
    let panic_hit = lines
        .iter()
        .find(|l| panic_markers.iter().any(|m| l.contains(m)))
        .cloned();
    let needles = [
        "systemd",
        "Reached target",
        "Queued start job",
        "Started ",
        "Failed to",
        "PID 1",
        "Freezing",
        "entire root",
        "Welcome to",
        "default target",
    ];
    let hits: Vec<&String> = lines
        .iter()
        .filter(|l| needles.iter().any(|n| l.contains(n)))
        .collect();
    println!(
        "\nxtask systemd-pid1: ==== digest ({} systemd-relevant lines) ====",
        hits.len()
    );
    for l in &hits {
        println!("  {l}");
    }
    if let Some(p) = panic_hit {
        bail!("cargo narf run systemd-pid1: kernel panic during boot — {p}");
    }
    match marker_state.load(Ordering::Acquire) {
        2 => bail!(
            "cargo narf run systemd-pid1: observed failure marker {:?}",
            failure_marker.unwrap_or_default()
        ),
        1 => println!(
            "cargo narf run systemd-pid1: observed success marker {:?}",
            success_marker.as_deref().unwrap_or_default()
        ),
        _ if success_marker.is_some() => bail!(
            "cargo narf run systemd-pid1: timed out without success marker {:?}",
            success_marker.unwrap_or_default()
        ),
        _ => {}
    }
    println!(
        "cargo narf run systemd-pid1: capture window elapsed ({} total serial lines)",
        lines.len()
    );
    Ok(())
}

/// Add the kernel features required by an installed distro PID 1.
///
/// A distro boots like Linux without `ip=`: its NICs come up down and
/// unconfigured, and the distro's network manager (NetworkManager on
/// CachyOS) brings them up and runs DHCP against QEMU's user-mode network.
/// The kernel's static `qemu-net` autoconfiguration must stay off for that —
/// NetworkManager adopts an already-configured interface as "external" and
/// never manages it. Only the `narf-net-check` acceptance run (`net_check`)
/// keeps `qemu-net`, the gate that proves that static bring-up works.
fn configure_distro_pid1_build(args: &mut BuildArgs, net_check: bool) {
    // boot-init launches the selected distro init. systemd and OpenRC with
    // elogind both need cgroup.procs on a real cgroup2 filesystem.
    // firmware-allow-unsigned mirrors the run-interactive boot;
    // container turns on the namespace layer so systemd sandboxing
    // (PrivateNetwork= and friends) gets a real CLONE_NEWNET with an
    // isolated loopback instead of EINVAL.
    ensure_feature(&mut args.features, "boot-init");
    ensure_feature(&mut args.features, "cgroup-all");
    ensure_feature(&mut args.features, "firmware-allow-unsigned");
    if net_check {
        ensure_feature(&mut args.features, "qemu-net");
    }
    ensure_feature(&mut args.features, "container");
}

/// Thread `init=/usr/lib/systemd/systemd` — and, for net-check runs, the `narf_net_check`
/// gate flag plus its listener port — onto the kernel cmdline without
/// duplicating tokens the caller already provided. A caller that already
/// selected an init via `init=` (systemd or OpenRC) is left alone.
fn systemd_pid1_cmdline(existing: &str, net_check_port: Option<u16>) -> String {
    let mut tokens: Vec<String> = existing
        .split_ascii_whitespace()
        .map(str::to_string)
        .collect();
    if !tokens.iter().any(|t| t.starts_with("init=")) {
        tokens.push("init=/usr/lib/systemd/systemd".to_string());
    }
    if let Some(port) = net_check_port {
        if !tokens.iter().any(|t| t == "narf_net_check") {
            tokens.push("narf_net_check".to_string());
        }
        if !tokens.iter().any(|t| t.starts_with("narf_net_check_port=")) {
            tokens.push(format!("narf_net_check_port={port}"));
        }
    }
    tokens.join(" ")
}

/// Serve the fixed token the in-guest `narf-net-check` gate fetches through
/// the SLIRP gateway (guest `10.0.2.2:<port>` lands on host
/// `127.0.0.1:<port>` — no hostfwd needed for guest-to-host). Returns the
/// bound port; the accept loop runs on a detached thread for the life of
/// the cargo narf process.
fn spawn_net_check_listener() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .context("cargo narf run systemd-pid1: cannot bind the net-check listener")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // Drain the request head so curl sees an orderly exchange,
            // then answer with the token the gate compares against.
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            let body = "narf-net-ok";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    Ok(port)
}

/// Boot the kernel under QEMU with `boot-init` on, then drive the
/// serial console programmatically — wait for the shell prompt
/// (`narf> `), type `echo hello world\n`, and assert that the
/// payload `hello world\n` appears on the serial stdout afterwards.
///
/// This closes the end-to-end interactive loop the in-kernel smoke
/// `smoke_echo_hello_world_end_to_end` proved one syscall at a time:
/// keystrokes typed on `qemu -serial stdio` land in narf_input's
/// global byte ring via IRQ 4, get drained by /dev/console reads
/// from the shell's `read_byte` loop, get parsed by the shell, and
/// the `echo` built-in writes the result back out fd 1 → klog
/// → UART → QEMU stdout.
///
/// Success criteria: `narf> ` prompt observed within `prompt_secs`,
/// then `hello world\n` observed within `echo_secs` after typing.
/// Failure: any panic marker, OR either deadline missed.
/// Wave-78 — boot both `/bin/hello` (hand-rolled `syscall` asm)
/// and `/bin/hello_musl` (real musl-static) through the live
/// shell + execve + ELF loader + syscall-instruction path. Each
/// binary is a separate QEMU run since `run-interactive` types one
/// command and exits on first match — driving two distinct
/// commands in a single boot would race against the shell's
/// prompt re-emission.
///
/// Failure on either binary is failure for the whole smoke.
/// x86_64 only: `hello_musl` is a stock musl-built ELF and the
/// CR4.OSFXSR / arch_prctl / syscall-instruction plumbing is all
/// x86-specific; the aarch64 mirror is a separate sub-wave.
/// Bucket a musl-demo case into a coarse subsystem group, so CI can fan
/// the ~80 cases out across a handful of parallel jobs by subsystem
/// (`--group`) rather than one long serial boot. This is a total function
/// — every case maps to exactly one group, so the union of all groups is
/// the whole suite regardless of how a given case is bucketed (an
/// imprecise match only shifts load, never drops coverage). First match
/// wins; order matters.
fn musl_case_group(cmd: &str) -> &'static str {
    if matches!(
        cmd,
        "userns_smoke"
            | "unix_listen_wake_smoke --proc-netns"
            | "unix_listen_wake_glibc --proc-netns"
    ) {
        return "userns";
    }
    let has = |needles: &[&str]| needles.iter().any(|n| cmd.contains(n));
    if has(&[
        "wl_",
        "mini_compositor",
        "drm_smoke",
        "dmabuf_sync",
        "modetest",
        "fb_smoke",
        "kms",
        "tfd_epoll",
    ]) {
        "gui"
    } else if has(&[
        "net_smoke",
        "net6",
        "unix_smoke",
        "epoll_smoke",
        "sockpair",
        "accept4",
        "mmsg",
        "ppoll_smoke",
        "scm_smoke",
    ]) {
        "net"
    } else if has(&[
        "sig",
        "setxid",
        "alarmloop",
        "fifoeintr",
        "profloop",
        "preemptsched",
    ]) {
        "signals"
    } else if has(&[
        "futex",
        "cond",
        "xthread",
        "barrier",
        "robust",
        "notify_epoll",
        "sysvipc",
        "shm_smoke",
        "eventfd",
        "keyring",
    ]) {
        "ipc"
    } else if has(&[
        "fs_smoke",
        "navfs",
        "relpaths",
        "pipeof",
        "pipeblk",
        "xattr",
        "renameat2",
        "mountapi",
        "fhandle",
        "inotify",
        "fanotify",
        "splice",
        "sendfile",
        "sync_smoke",
        "fsmisc",
        "landlock",
        "lsm",
    ]) {
        "fs"
    } else if has(&[
        "mremap",
        "mcore",
        "mem2",
        "mempolicy",
        "pkey",
        "pvm",
        "jitrwx",
        "uaccessfile",
    ]) {
        "mem"
    } else if has(&[
        "hello",
        "busybox",
        "fork",
        "sh -c",
        "pty",
        "jobctl",
        "creds",
        "waitid",
        "pidfd",
        "strace",
        "sched",
        "nice_thread",
        "closerange",
        "dup3",
        "fd_cloexec",
        "oci",
    ]) {
        "process"
    } else {
        "linux-compat"
    }
}

// The default musl-demo machine deliberately contains both the legacy Bochs
// adapter and VirtIO GPU.  Name the VirtIO DRM driver explicitly so the
// modetest regression covers the 1280x800 transport scanout rather than the
// legacy adapter's 1024x768 console mode.
const VIRTIO_MODETEST_CASE: (&str, &str) = ("modetest -M virtio_gpu", "(1280x800)");

/// How long the console has to stay silent, with the shell's prompt back,
/// before a program that has not printed its success line counts as ended.
///
/// The shell waits for the program that it runs, so nothing should follow the
/// prompt. The silence is for a program that leaves a child behind, which may
/// still have something to print.
const DEMO_QUIET: std::time::Duration = std::time::Duration::from_secs(20);

/// What the console did while a demo runs.
struct DemoProgress {
    /// How much output there was at the last look.
    seen: usize,
    /// When it last grew, since the program was started.
    grew_at: std::time::Duration,
}

impl DemoProgress {
    fn new(seen: usize) -> Self {
        Self {
            seen,
            grew_at: std::time::Duration::ZERO,
        }
    }

    /// With `len` bytes of output after `elapsed`: is the program over, and
    /// nothing more to come from it?
    fn ended(&mut self, len: usize, prompt_is_back: bool, elapsed: std::time::Duration) -> bool {
        if len != self.seen {
            self.seen = len;
            self.grew_at = elapsed;
        }
        prompt_is_back && elapsed.saturating_sub(self.grew_at) >= DEMO_QUIET
    }
}

#[cfg(test)]
mod demo_progress_tests {
    use super::{DemoProgress, DEMO_QUIET};
    use std::time::Duration;

    #[test]
    fn a_demo_ends_after_a_silence_at_the_prompt() {
        let second = Duration::from_secs(1);
        let mut progress = DemoProgress::new(10);
        // Silent without a prompt: it still runs.
        assert!(!progress.ended(10, false, DEMO_QUIET * 5));
        // The failure and the prompt come together. The silence starts there.
        let at = DEMO_QUIET * 6;
        assert!(!progress.ended(50, true, at));
        assert!(!progress.ended(50, true, at + DEMO_QUIET - second));
        // Output after the prompt starts it again.
        assert!(!progress.ended(60, true, at + DEMO_QUIET));
        assert!(!progress.ended(60, true, at + DEMO_QUIET * 2 - second));
        assert!(progress.ended(60, true, at + DEMO_QUIET * 2));
    }
}

/// Boot a single musl-demo case up to `attempts` times, returning true once
/// it passes. Retries on BOTH an assertion miss and a boot-level error
/// (e.g. "QEMU EOF before login" — GHA's TCG occasionally dies before the
/// shell), which is the dominant musl-demo flake. A genuinely-broken case
/// fails every attempt and returns false.
fn run_case_with_retry(
    build: &BuildArgs,
    case: (&str, &str),
    kernel: Option<&Path>,
    attempts: u32,
) -> bool {
    for attempt in 1..=attempts {
        match run_interactive_multi(build, core::slice::from_ref(&case), kernel) {
            Ok((_, 0, _)) => return true,
            Ok((_, f, _)) => eprintln!(
                "musl-demo: `{}` failed ({f} err) on attempt {attempt}/{attempts}",
                case.0
            ),
            Err(e) => eprintln!(
                "musl-demo: `{}` boot error on attempt {attempt}/{attempts}: {e:#}",
                case.0
            ),
        }
    }
    false
}

fn musl_demo_cmd(args: &MuslDemoArgs) -> Result<()> {
    // The shared CI image carries `qemu-net` for net-smoke; musl-demo
    // boots must not spawn netserve/redis or take the static SLIRP
    // config, so suppress that bring-up by cmdline.
    {
        let existing = std::env::var("XTASK_QEMU_APPEND").unwrap_or_default();
        if !existing.split_whitespace().any(|f| f == "no_qemu_net") {
            std::env::set_var(
                "XTASK_QEMU_APPEND",
                if existing.is_empty() {
                    "no_qemu_net".to_string()
                } else {
                    format!("{existing} no_qemu_net")
                },
            );
        }
    }
    if !matches!(args.build.arch, Arch::X86_64) {
        bail!("musl-demo is x86_64 only (hello_musl is not built for aarch64)");
    }

    // Lightweight cases run in a SINGLE shared boot (the TCG boot dwarfs
    // per-command runtime, so amortizing across commands is the win). The
    // heavy GUI cases each need their own fresh boot (see GUI_FRESH_BOOT).
    let lightweight: &[(&str, &str)] = &[
        ("hello", "hello"),
        // IA-32 compat: an i386 static ELF32 (`hello_i386.S`, assembled at
        // build time) loaded into a TASK_SIZE_32 address space, entered in
        // compatibility mode and making `write`/`exit_group` through the
        // i386 `int 0x80` gate. Seeded at /bin/hello_i386 from
        // `narf_verification::NARF_HELLO_I386_ELF`.
        ("hello_i386", "hello i386"),
        ("hello_musl", "hello from musl"),
        ("hello_musl_dyn", "hello from musl dyn"),
        // BusyBox demo cases. Each applet exercises a different
        // chunk of the linux-compat surface:
        //   * `echo hello` — raw `write(2)` only; the lightest
        //     possible musl-dyn end-to-end (PT_INTERP, ld-musl
        //     reloc, narf_libc syscall stub).
        //   * `pwd` — stdio path: musl's `puts(buf)` triggers
        //     `__stdout_write` → `ioctl(TIOCGWINSZ)` → `writev`.
        //     This is the case that surfaced the syscall-entry
        //     register-preservation bug; if a future change
        //     re-introduces the r8/r9/r10/rdi/rsi/rdx clobber
        //     across `syscall` instruction, this case will
        //     #PF inside ld-musl long before reaching writev.
        //   * `uname -a` — exercises the `uname(2)` syscall and
        //     stdio together.
        ("busybox echo hello", "hello"),
        ("busybox pwd", "/"),
        // `busybox uname -a` prints
        // `NARF narf 0.1 narf x86_64 GNU/Linux\n`. The
        // run-interactive matcher requires the needle to be
        // followed by `\r`/`\n`, so we anchor on `Linux` (the
        // last token before the newline) rather than `narf`
        // (which is followed by ` ` mid-line, or `>` if the
        // shell prompt redraws first).
        ("busybox uname -a", "Linux"),
        // Threading smoke. `hello_pthread` spawns one pthread, both
        // threads `write(2)` to fd 1, parent `pthread_join`s. End-
        // to-end exercises Linux's x86_64 clone(2) ABI
        // (arg3=ctid, arg4=tls — NOT the x86_32 CLONE_BACKWARDS
        // ordering), the full UserState snapshot in the syscall-
        // instruction fast path (needed so `sys_futex` can park
        // and resume cleanly), per-thread TLS (FS_BASE), and the
        // CLONE_CHILD_CLEARTID + futex_wake exit-observer chain
        // that wakes `pthread_join`.
        ("hello_pthread", "joined"),
        // sh smoke — `busybox sh -c '<script>'` runs sequential
        // commands. End-to-end exercises fork(2), waitpid(2),
        // and the rdx-preserving syscall ABI: Linux requires rdx
        // to survive `syscall`, but the previous NARF convention
        // returned `(rax=value, rdx=status)` which clobbered rdx
        // with 0 on success. musl's `__init_tp` emits
        // `mov %fs:0, %rdx; syscall; movq $0, 0x98(%rdx)` and
        // every forked child #PF'd at CR2=0x98. Fix is to return
        // -EINVAL in rax on error and preserve rdx.
        ("busybox sh -c 'echo a; echo b'", "b"),
        // Pipes through fork+exec. busybox sh's pipeline
        // implementation forks two children, dup2's the pipe ends
        // to stdin/stdout, then `execve(2)`s into the named
        // binary. The Linux ABI cutover for execve (path, argv,
        // envp) — previously NARF-native (elf_ptr, elf_len, ...)
        // — plus the `stat(2)` cutover (NUL-terminated path
        // instead of (ptr, len)) get this end-to-end. Without
        // either, busybox sh's PATH search hits the
        // `Operation not permitted` (EPERM) wall every time.
        ("busybox sh -c 'echo hi | busybox cat'", "hi"),
        ("signal_smoke", "signal-ok"),
        // An interrupt gate preserves userspace DF. common_trap must clear the
        // live flag before Rust/REP MOVS while leaving the CPU-pushed RFLAGS
        // intact for iretq. The smoke sets DF around int80 uname and checks
        // both the forward kernel copy and restored user flag.
        ("df_trap_smoke", "df-trap-ok"),
        // Regression for the SYSRET rcx/r11 clobber on syscall-path
        // rt_sigreturn: an async SIGALRM interrupts an asm loop holding
        // sentinels in rcx/r11; the sigreturn must preserve them (full-register
        // iretq exit). See sigrcx_smoke_x86_64.c.
        ("sigrcx_smoke", "sigrcx-ok"),
        ("pipeblk_smoke", "pipeblk-ok"),
        // RT-signal regression for the stress-ng --sigrt fixes: si_pid on
        // SA_SIGINFO for a queued signal, a forked child's clean signal mask,
        // and rt_sigtimedwait reserving an UNBLOCKED in-set signal for the
        // waiter instead of a nop handler. See sigrt_smoke_x86_64.c.
        ("sigrt_smoke", "sigrt-ok"),
        // Live PTRACE_SYSCALL strace loop (TRACEME + syscall-stops + GETREGS).
        ("strace_smoke", "strace-ok"),
        // Remote process-memory access against a forked, COW-sharing tracee:
        // PTRACE_PEEK*/POKE* (FOLL_FORCE: PROT_NONE, read-only text, lazy and
        // unfaulted file pages; COW isolation), process_vm_readv/writev
        // (multi-iovec, partial transfer, EFAULT/ESRCH/EPERM) and
        // /proc/<pid>/mem pread/pwrite/lseek. See remotevm_smoke_x86_64.c.
        ("remotevm_smoke", "remotevm-ok"),
        // A kernel write into a read-only file mapping that first has to be read in is EFAULT, not a panic.
        ("uaccessfile_smoke", "uaccessfile-ok"),
        // /proc/<tid> resolves a non-leader thread (Linux proc_pid_lookup).
        ("proctid_smoke", "proctid-ok"),
        // /proc state letters: S for a task asleep in a syscall, T stopped, R for the reader.
        ("procstate_smoke", "procstate-ok"),
        // SIGKILL ends a job-control stop (paused and running children).
        ("killstopped_smoke", "killstopped-ok"),
        // seccomp(2): Chromium's EFAULT probes, filter validation, ERRNO/TRAP/KILL/strict, TSYNC.
        ("seccomp_smoke", "seccomp-ok"),
        // ptrace follow-fork: TRACEFORK/VFORK/CLONE events, auto-attached children, GETEVENTMSG/GETSIGINFO.
        ("ptracefork_smoke", "ptracefork-ok"),
        // no_new_privs / securebits / dumpable inherited by fork and threads; pdeathsig not.
        ("prctlinherit_smoke", "prctlinherit-ok"),
        // W|X JIT memory (V8's pkey_mprotect RWX code range) and its MDWE refusal.
        ("jitrwx_smoke", "jitrwx-ok"),
        // OCI container end-to-end: the `oci_smoke` runtime reads the
        // /oci bundle, unshares namespaces, sets the container hostname,
        // chroots into the bundle rootfs, and execs the contained
        // entrypoint. The entrypoint proves rootfs isolation (reads the
        // container's own /etc/os-release) + env propagation and prints
        // `oci-container-ok`; the runtime then prints `oci-smoke-ok`.
        // This default build (no `container` feature) exercises the
        // chroot-based rootfs isolation. The nightly OCI job
        // (.github/workflows/nightly-oci.yml) runs the same smoke WITH
        // `--features container`, where the runtime also prints the
        // stronger `oci-uts-isolated` token (the contained sethostname
        // did not leak to the host → a real UTS namespace).
        ("oci_smoke", "oci-smoke-ok"),
        ("fs_smoke", "fs-ok"),
        ("fork_pipe_smoke", "fork-ok"),
        // The mirror direction: the PARENT owns the last write end while a
        // forked child reads and closes its inherited copy — X server
        // Popen("w"), which is how Xwayland feeds xkbcomp its keymap.
        ("popenw_smoke", "popenw-ok"),
        // A Wayland compositor's exact wait shape: a server parked in
        // epoll_wait(-1) over its listening socket plus accepted clients,
        // and a client parked in poll(-1) for the reply.
        ("wlserve_smoke", "wlserve-ok"),
        // Early-systemd process topology: sixteen children are released
        // together across available CPUs, self-exec with one explicitly
        // preserved fd, report their post-exec identity, exit, and are reaped.
        ("fork_exec_burst_smoke", "fork-exec-burst-ok"),
        // Linux affinity masks are real scheduler constraints: self-migration,
        // remote-PID updates, a namespace boundary, and invalid masks.
        ("sched_affinity_smp_smoke", "sched-affinity-smp-ok"),
        ("pty_smoke", "pty-ok"),
        // Framebuffer smoke — opens /dev/fb0, FBIOGET_VSCREENINFO,
        // mmap MAP_SHARED, writes + reads back pixels through the
        // mapping. End-to-end proof of the device-mmap keystone +
        // the Linux fbdev ioctls from stock musl.
        ("fb_smoke", "fb-ok"),
        // AF_UNIX SCM_RIGHTS fd-passing — the Wayland transport primitive.
        ("scm_smoke", "scm-ok"),
        // libwayland (1.23 + libffi) client+server registry handshake over a
        // socketpair — proves the Wayland wire protocol + transport on NARF.
        ("wl_handshake", "wl-ok"),
        ("wl_shm", "shm-ok"),
        // NOTE: the multi-process Wayland compositor cases (mini_compositor,
        // wl_2proc, wl_multi, wl_xdg, wl_input, wl_kms, wl_evdev, wl_app) run
        // in their OWN fresh boots via GUI_FRESH_BOOT below — each forks a
        // compositor + client(s) and maps the framebuffer, and that state
        // accumulates across this single long-lived VM (a later case then
        // hangs nondeterministically). One boot per case keeps them reliable.
        // DRM/KMS dumb-buffer smoke — GET_CAP, CREATE_DUMB, MAP_DUMB,
        // mmap MAP_SHARED, ADDFB2, SETCRTC. Proves Rung-3 modeset
        // path end-to-end from stock musl.
        ("drm_smoke", "drm-ok"),
        // dma-buf implicit sync from ring 3: an atomic OUT_FENCE_PTR fence
        // imported into a PRIME dma-buf; DMA_BUF_IOCTL_SYNC(START) over it
        // restarts under SA_RESTART (-ERESTARTSYS) and EINTRs without it;
        // EXPORT_SYNC_FILE polls; SYNC_IOC_MERGE + FILE_INFO.
        ("dmabuf_sync_smoke", "dmabuf-sync-ok"),
        // VirGL 3D smoke — hand-rolled virgl command stream (clear + a
        // TGSI-shaded triangle) through renderD128, rendered by the HOST
        // GPU and pixel-verified after TRANSFER_FROM_HOST_3D. The token
        // is `virgl3d-done`: printed on success AND on the clean
        // environment skip (a 2D-only virtio-gpu prints `virgl3d-skip`
        // first), absent on any real failure — the case gates
        // correctness wherever it runs and needs no VirGL-capable QEMU
        // in CI. Full 3D verification: `--gpu-backend virgl --display
        // egl-headless` + expect `virgl3d-ok 64x64`.
        ("virgl3d_smoke", "virgl3d-done"),
        // timerfd-in-epoll wake — weston's repaint-loop driver: a timerfd
        // armed via timerfd_settime, blocked on by epoll_wait(-1). Guards the
        // path the whole desktop repaint cadence rides on.
        ("tfd_epoll_smoke", "tfd-epoll-ok"),
        // Pure-timeout poll/epoll park hammer — hundreds of no-fd timeout
        // windows (with timerfd-in-epoll churn) across 8 concurrent
        // processes. Pins the slab-canary false positive that
        // tfd_epoll_smoke's single 120 ms step-F window only tripped on
        // layout-cursed builds ("slab: double free ... class 32 B").
        ("polltmo_hammer", "polltmo-ok"),
        // modetest (real libdrm) enumerates the VirtIO DRM node end-to-end —
        // VERSION + GET_CAP + GETRESOURCES + GETCONNECTOR/ENCODER/CRTC +
        // OBJ_GETPROPERTIES. The full fixture also contains Bochs, whose
        // 1024x768 scanout is intentionally not this test's target.
        VIRTIO_MODETEST_CASE,
        // NOTE: `modetest -s` (set a mode + present an SMPTE pattern) is NOT
        // an auto case — it holds the mode and blocks on stdin (interactive),
        // so it never returns to the shell prompt. The CREATE_DUMB → ADDFB2 →
        // SETCRTC modeset path it exercises is already covered for CI by
        // `drm_smoke`.
        ("net_smoke", "net-ok"),
        ("net6_smoke", "net6-ok"),
        ("unix_smoke", "unix-ok"),
        ("epoll_smoke", "epoll-ok"),
        // Linux-compat round: eventfd2, getrandom, socketpair, accept4.
        ("eventfd_smoke", "eventfd-ok"),
        ("getrandom_smoke", "getrandom-ok"),
        ("sockpair_smoke", "sockpair-ok"),
        ("accept4_smoke", "accept4-ok"),
        // The terminal chain end to end (see ptyspawn_smoke_x86_64.c). Anchored
        // on its own success line, which the probe prints ONLY when the
        // child's output actually came back off the master — "probe done"
        // prints unconditionally and would pass a silent failure.
        ("ptyspawn_smoke", "ptyspawn-ok"),
        // Linux-compat round 2: mremap, sendfile, creds, waitid.
        ("mremap_smoke", "mremap-ok"),
        ("sendfile_smoke", "sendfile-ok"),
        ("creds_smoke", "creds-ok"),
        ("userns_smoke", "userns-ok"),
        ("waitid_smoke", "waitid-ok"),
        // Linux-compat round 3: ppoll, sysinfo, splice, membarrier+clock_getres.
        ("ppoll_smoke", "ppoll-ok"),
        ("sysinfo_smoke", "sysinfo-ok"),
        ("splice_smoke", "splice-ok"),
        ("barrier_smoke", "barrier-ok"),
        // Linux-compat round 4: close_range, sched-policy, msync+mincore, sync+syncfs+personality.
        ("closerange_smoke", "closerange-ok"),
        ("fd_cloexec_exec_smoke", "fd-cloexec-exec-ok"),
        // execve of a process that has threads (`de_thread`).
        ("exec_threads_smoke", "exec-threads-ok"),
        // setitimer, alarm and clock_nanosleep in a process with threads.
        ("process_timers_smoke", "process-timers-ok"),
        // A thread's /proc files, soft-dirty, PI owner death, lock deadlocks.
        ("proc_task_smoke", "proc-task-ok"),
        // A condition variable whose mutex is a PI futex.
        ("requeue_pi_smoke", "requeue-pi-ok"),
        // The order in which futex waiters are woken.
        ("futex_order_smoke", "futex-order-ok"),
        ("sched_smoke", "sched-ok"),
        ("mcore_smoke", "mcore-ok"),
        ("sync_smoke", "sync-ok"),
        // Linux-compat round 5: dup3+fadvise64+mlock2, robust lists, renameat2, pidfd_send_signal.
        ("dup3fam_smoke", "dup3-ok"),
        ("robust_smoke", "robust-ok"),
        ("renameat2_smoke", "renameat2-ok"),
        ("pidfdsig_smoke", "pidfdsig-ok"),
        // Linux-compat round 6: sethostname+setdomainname, sendmmsg+recvmmsg, openat2, preadv+pwritev.
        ("host_smoke", "host-ok"),
        ("mmsg_smoke", "mmsg-ok"),
        ("openat2_smoke", "openat2-ok"),
        ("pv_smoke", "pv-ok"),
        // Linux-compat round 7: capget+capset, setitimer+getitimer+alarm, xattr, readahead+sync_file_range.
        ("cap_smoke", "cap-ok"),
        ("itimer_smoke", "itimer-ok"),
        ("xattr_smoke", "xattr-ok"),
        ("perf_smoke", "perf_smoke: OK"),
        ("fhint_smoke", "fhint-ok"),
        // Linux-compat round 8: mq_*, inotify, pkey_*, process_vm_*.
        ("mq_smoke", "mq-ok"),
        ("inotify_smoke", "inotify-ok"),
        ("pkey_smoke", "pkey-ok"),
        ("pvm_smoke", "pvm-ok"),
        // Linux-compat round 9: mempolicy, sched_attr, adjtimex, introspection.
        ("mempolicy_smoke", "mpol-ok"),
        ("schedattr_smoke", "schedattr-ok"),
        ("adjtimex_smoke", "adjtimex-ok"),
        ("introspect_smoke", "introspect-ok"),
        // Linux-compat round 10: vectored + extended I/O.
        ("vio_smoke", "vio-ok"),
        // Linux-compat round 11: System V semaphores + message queues.
        ("sysvipc_smoke", "sysvipc-ok"),
        // Linux-compat round 12: System V shared memory.
        ("shm_smoke", "shm-ok"),
        // Linux-compat round 13: xattr l*/f*/remove variants.
        ("xattr2_smoke", "xattr2-ok"),
        // Linux-compat round 14: filesystem misc (creat/lchown/utime/utimes).
        ("fsmisc_smoke", "fsmisc-ok"),
        // Linux-compat round 15: credential gaps (real/effective/fs ids).
        ("creds2_smoke", "creds2-ok"),
        // Linux-compat round 16: signal queueing + signalfd4.
        ("sig2_smoke", "sig2-ok"),
        // Linux-compat round 18: mlockall/memfd_secret/NUMA/process_madvise.
        ("mem2_smoke", "mem2-ok"),
        // Linux-compat round 19: process & scheduling.
        ("psched_smoke", "psched-ok"),
        // Linux-compat round 20: futex2 wait/wake/requeue/waitv.
        ("futex2_smoke", "futex2-ok"),
        // Condvar broadcast handoff — the FUTEX_REQUEUE path. Regression
        // for the permanent broadcast-waiter strand (requeue silently
        // dropped + the park loop never re-reading the futex word).
        ("condbcast_smoke", "condbcast-ok"),
        // fork() racing condvar handoffs to file-I/O worker threads — the
        // Xwayland/Mesa disk-cache wedge that froze kwin under Plasma.
        ("forkcond_smoke", "forkcond-ok"),
        // set*id() broadcast to threads parked in blocking calls, musl
        // (__synccall) and static glibc (SIGSETXID) — the Xwayland
        // seteuid() hang behind the Plasma wedge.
        ("setxid_threads_smoke", "setxid-threads-ok"),
        ("setxid_threads_glibc", "setxid-threads-ok"),
        ("forkcond_glibc", "forkcond-ok"),
        // A thread parked in a readiness wait must wake when another thread
        // makes its fd readable (fish's startup hang that Ctrl-C unsticks).
        ("xthread_wake_smoke", "xthread-wake-ok"),
        ("xthread_wake_glibc", "xthread-wake-ok"),
        // Process-directed signals go to a thread that does not block them
        // (fish's SIGCHLD-driven topic_monitor wait).
        ("procsig_thread_smoke", "procsig-thread-ok"),
        ("procsig_thread_glibc", "procsig-thread-ok"),
        ("sigwake_wait_smoke", "sigwake-wait-ok"),
        ("sigwake_wait_glibc", "sigwake-wait-ok"),
        // SA_RESTART for a wait for a child, and sa_mask.
        ("sigaction_wait_smoke", "sigaction-wait-ok"),
        ("sigaction_wait_glibc", "sigaction-wait-ok"),
        ("flock_release_smoke", "flock-release-ok"),
        ("flock_release_glibc", "flock-release-ok"),
        ("inode_identity_smoke", "inode-identity-ok"),
        ("inode_identity_glibc", "inode-identity-ok"),
        ("tty_poll_timeout_smoke", "tty-poll-timeout-ok"),
        ("tty_poll_timeout_glibc", "tty-poll-timeout-ok"),
        ("pty_write_smoke", "pty-write-ok"),
        ("pty_wake_smoke", "pty-wake-ok"),
        ("pty_wake_glibc", "pty-wake-ok"),
        ("proc_fd_magiclink_smoke", "proc-fd-magiclink-ok"),
        ("proc_fd_magiclink_glibc", "proc-fd-magiclink-ok"),
        ("pthread_sched_smoke", "pthread-sched-ok"),
        ("pthread_sched_glibc", "pthread-sched-ok"),
        ("unix_listen_wake_smoke", "unix-listen-wake-ok"),
        ("unix_listen_wake_smoke --proc-netns", "proc-netns-ok"),
        ("unix_listen_wake_glibc", "unix-listen-wake-ok"),
        ("unix_listen_wake_glibc --proc-netns", "proc-netns-ok"),
        ("wlproxy_sockpair_smoke", "wlproxy-ok"),
        ("wlproxy_sockpair_glibc", "wlproxy-ok"),
        // A blocking AF_UNIX stream send queues the whole payload; signal,
        // SO_SNDTIMEO and peer close end it with Linux's prefix / errno.
        ("sockpair_block_smoke", "sockpair-block-ok"),
        ("sockpair_block_glibc", "sockpair-block-ok"),
        ("fd_inherit_exec_smoke", "fd-inherit-exec-ok"),
        ("fd_inherit_exec_glibc", "fd-inherit-exec-ok"),
        ("xserver_epoll_wake_smoke", "xserver-epoll-wake-ok"),
        ("xserver_epoll_wake_glibc", "xserver-epoll-wake-ok"),
        ("dev_tty_read_smoke", "dev-tty-read-ok"),
        ("dev_tty_read_glibc", "dev-tty-read-ok"),
        ("blocking_read_waits_smoke", "blocking-read-waits-ok"),
        ("blocking_read_waits_glibc", "blocking-read-waits-ok"),
        ("tiocgptpeer_smoke", "tiocgptpeer-ok"),
        ("tiocgptpeer_glibc", "tiocgptpeer-ok"),
        ("pts_chown_smoke", "pts-chown-ok"),
        ("pts_chown_glibc", "pts-chown-ok"),
        ("pty_session_smoke", "pty-session-ok"),
        ("devpts_instances_smoke", "devpts-instances-ok"),
        ("devpts_instances_glibc", "devpts-instances-ok"),
        ("overmount_pseudo_smoke", "overmount-pseudo-ok"),
        ("overmount_pseudo_glibc", "overmount-pseudo-ok"),
        // set-user-ID exec: credentials, AT_SECURE, dumpability, guards.
        ("setuid_exec_smoke", "setuid-exec-ok"),
        ("setuid_exec_glibc", "setuid-exec-ok"),
        // Daemon setsockopt/getsockopt sequences (resolved, avahi, userdbd)
        // and the Linux errno contract for IP/IPv6/SOL_SOCKET options.
        ("sockopt_daemon_smoke", "sockopt-daemon-ok"),
        ("sockopt_daemon_glibc", "sockopt-daemon-ok"),
        // libmount's remount sequence + MS_REMOUNT flags in mountinfo.
        ("remount_smoke", "remount-ok"),
        ("remount_glibc", "remount-ok"),
        // systemd-update-utmp: pututxline + updwtmpx leave errno clear.
        ("utmp_smoke", "utmp-ok"),
        ("utmp_glibc", "utmp-ok"),
        // tmpfiles writes to /sys/kernel/mm/transparent_hugepage knobs.
        ("thp_smoke", "thp-ok"),
        ("thp_glibc", "thp-ok"),
        // systemd-vconsole-setup: /dev/vcs1, KDGKBMODE, loadkeys' ioctls.
        ("vconsole_smoke", "vconsole-ok"),
        ("vconsole_glibc", "vconsole-ok"),
        // tmpfiles' ACLs via /proc/self/fd/N, inheritance, chmod mask sync.
        ("acl_smoke", "acl-ok"),
        ("acl_glibc", "acl-ok"),
        // Nice is per-thread: setpriority(PRIO_PROCESS, gettid()) renices
        // one thread, and new tasks inherit the forking thread's nice.
        ("nice_thread_smoke", "nice-thread-ok"),
        ("nice_thread_glibc", "nice-thread-ok"),
        // set*id() broadcast while every other thread is busy in one class of
        // work (file I/O, condvar waits, fork, pure compute).
        ("setxid_busy_smoke", "setxid-busy-ok"),
        ("setxid_busy_glibc", "setxid-busy-ok"),
        // Contended futex (N-thread mutex + join + condvar ping-pong).
        // Back in the shared-boot batch at the FULL 16-vCPU/2-socket-NUMA
        // topology: the strand class that forced its SMP=1 pin is fixed
        // (FUTEX_REQUEUE implemented, park-loop futex-word re-validation,
        // spawn→idle-AP resched kick) and the case hammers clean at
        // SMP=16 — see condbcast_smoke above for the permanent-strand
        // regression pin.
        ("futex_contend_smoke", "futex-contend-ok"),
        // FUTEX_WAKE_OP's read-modify-write on `uaddr2`. Linux does it with
        // one locked instruction on the user address; a plain
        // read-compute-write loses any update that lands in the gap, and a
        // lost futex-word update surfaces much later as a condvar that never
        // wakes. The case asserts an exact count instead, so a loss is a
        // number rather than a timeout.
        //
        // Only meaningful where user tasks actually run on several CPUs —
        // this batch boots `boot-init` at 16 vCPUs, where user-task SMP is
        // live. It would pass vacuously under `kernel-test`, which keeps
        // every user task on the BSP.
        ("futex_wakeop_smoke", "futex-wakeop-ok"),
        // Systemd Type=notify topology on live SMP: a service process pinned
        // to CPU 1 wakes PID-1-like epoll_wait on CPU 0 with SCM credentials.
        ("notify_epoll_smp_smoke", "notify-epoll-smp-ok"),
        // Linux-compat round 21: keyrings (add_key/request_key/keyctl).
        ("keyring_smoke", "keyring-ok"),
        // Linux-compat round 22: inotify real event delivery.
        ("inotify2_smoke", "inotify2-ok"),
        // Linux-compat round 23: fanotify (init/mark + fd events).
        ("fanotify_smoke", "fanotify-ok"),
        // Linux-compat round 24: Landlock path-rule enforcement.
        ("landlock_smoke", "landlock-ok"),
        // Linux-compat round 25: generic LSM self-attr syscalls.
        ("lsm_smoke", "lsm-ok"),
        // vDSO: real fast-path linux-vdso.so.1 (clock_gettime).
        ("vdso_smoke", "vdso-ok"),
        // New mount API round 1: file handles.
        ("fhandle_smoke", "fhandle-ok"),
        // New mount API round 2: fsopen/fsconfig/fsmount/move_mount.
        ("mountapi_smoke", "mountapi-ok"),
        // Job control + termios: pty termios round-trip + SIGTTIN.
        ("jobctl_smoke", "jobctl-ok"),
        // Job control stop/resume: SIGSTOP + SIGCONT via wait4 WUNTRACED.
        ("jobctl2_smoke", "jobctl2-ok"),
        // Filesystem navigation: chdir + getcwd + opendir/getdents64.
        ("navfs_smoke", "navfs-ok"),
        // Pipe blocking-read + EOF on writer exit (fd teardown on exit).
        ("pipeof_smoke", "pipeof-ok"),
        // Relative-path *at resolution (mkdir/rename/symlink/unlink/rmdir).
        ("relpaths_smoke", "relpaths-ok"),
        // Console is a tty: isatty + cooked tcgetattr + tcsetattr round-trip.
        ("consoletty_smoke", "consoletty-ok"),
        // (a) Preemptive SIGALRM raised+delivered to a CPU-bound busy loop.
        ("alarmloop_smoke", "alarmloop-ok"),
        // Blocking FIFO open EINTRs on a caught signal (fifo(7) interruptible
        // wait_for_partner) and still rendezvouses when a writer appears.
        ("fifoeintr_smoke", "fifoeintr-ok"),
        // CPU itimers: setitimer(ITIMER_PROF/VIRTUAL) delivers SIGPROF/
        // SIGVTALRM preemptively to a CPU-bound spin loop.
        ("profloop_smoke", "profloop-ok"),
        // (b) Timer-driven preemption: a CPU-bound child can't stall parent.
        ("preemptsched_smoke", "preemptsched-ok"),
        // x87 + AVX state survives real user sched_yield switches, peer
        // register use, and CPU migration under the own-stack scheduler.
        ("fpu_preempt_smoke", "fpu-preempt-ok"),
        // ZMM0-31 + opmask k1-k7 survive yield / migration / fork / signal
        // delivery (#3108). The token is `fpu-zmm-preempt-done`: printed
        // on success AND on the clean environment skip (a CPU without
        // AVX-512 prints `fpu-zmm-preempt-skip` first), absent on any real
        // failure — the case gates correctness wherever it runs and needs
        // no AVX-512-capable QEMU in CI. A green CI run does not prove
        // the ZMM path; the verdict is the run on the AMD 7600X host.
        ("fpu_zmm_preempt_smoke", "fpu-zmm-preempt-done"),
        // procfs breadth: /proc/stat + fuller /proc/<pid>/status.
        ("procfs2_smoke", "procfs2-ok"),
        // NUMA sysfs: node online range + per-node SLIT distance rows.
        ("numa_smoke", "numa-ok"),
        // multi-DSO dynamic linking: main -> libb -> liba -> libc.
        ("dso_smoke", "dso-ok"),
        // per-DSO TLS: thread-locals in a shared library (libtls).
        ("tls_smoke", "tls-ok"),
    ];

    // Heavy multi-process Wayland compositor cases — each forks a compositor
    // + client(s) and maps the framebuffer. That per-process state accumulates
    // across a single long-lived VM and makes a later case hang
    // nondeterministically, so each gets its OWN fresh boot. They pass
    // reliably in isolation.
    const GUI_FRESH_BOOT: &[(&str, &str)] = &[
        ("mini_compositor", "px=00c0ffee"),
        ("wl_2proc", "2proc-ok 1280x800 px=00c0ffee"),
        (
            "busybox sh -c 'wl_multi && echo wl-multi-ok'",
            "wl-multi-ok",
        ),
        ("wl_xdg", "xdg-ok 1280x800 px=00c0ffee"),
        ("wl_input", "input-ok 1280x800 key=30"),
        ("wl_kms", "kms-ok 1280x800 px=00c0ffee flip=1"),
        ("wl_evdev", "evdev-ok 1280x800 key=30"),
        ("wl_app", "app-ok 1280x800 win=250x250"),
    ];

    // `--list-groups`: emit the distinct subsystem groups over ALL cases so
    // the CI matrix runs exactly the non-empty groups (no drift, no gaps).
    // CI_EXCLUDED_GROUPS are omitted from the matrix but still runnable
    // locally via `--group <name>`: the GUI/Wayland compositor cases are
    // boot-flaky under GHA's TCG (multi-process fresh boots that
    // occasionally die before login), so they don't gate CI for now. Run
    // them by hand with `cargo narf smoke musl-demo --group gui`.
    // User namespaces run in nightly-oci with the container feature.
    const CI_EXCLUDED_GROUPS: &[&str] = &["gui", "userns"];
    if args.list_groups {
        let mut groups: Vec<&str> = lightweight
            .iter()
            .chain(GUI_FRESH_BOOT.iter())
            .map(|(cmd, _)| musl_case_group(cmd))
            .filter(|g| !CI_EXCLUDED_GROUPS.contains(g))
            .collect();
        groups.sort_unstable();
        groups.dedup();
        let json = groups
            .iter()
            .map(|g| format!("{g:?}"))
            .collect::<Vec<_>>()
            .join(",");
        println!("[{json}]");
        return Ok(());
    }

    if args.group.as_deref() == Some("userns")
        && !args.build.features.split(',').any(|f| f == "container")
    {
        bail!("--group=userns requires --features=container");
    }

    // Resolve the kernel once: a prebuilt artifact (the per-group CI jobs
    // boot the same downloaded image) or a fresh build (run_interactive_multi
    // builds on the first call, warm-incremental after).
    let prebuilt: Option<PathBuf> = match &args.prebuilt {
        Some(p) => {
            let k = PathBuf::from(p);
            if !k.exists() {
                bail!("--prebuilt kernel not found at {}", k.display());
            }
            Some(k)
        }
        None => None,
    };
    let kernel_override = prebuilt.as_deref();

    // A typo'd `--smoke` name must fail loudly instead of running nothing.
    for name in &args.smoke {
        if !lightweight
            .iter()
            .chain(GUI_FRESH_BOOT.iter())
            .any(|(cmd, _)| cmd == name)
        {
            bail!("--smoke: no musl-demo case named `{name}`");
        }
    }

    // Select this invocation's group (or all groups when unset).
    let want = |cmd: &str| {
        (musl_case_group(cmd) != "userns"
            || args.build.features.split(',').any(|f| f == "container"))
            && args
                .group
                .as_deref()
                .is_none_or(|g| musl_case_group(cmd) == g)
            && (args.smoke.is_empty() || args.smoke.iter().any(|name| name == cmd))
    };
    if let Some(g) = &args.group {
        eprintln!("cargo narf smoke musl-demo: running subsystem group `{g}`");
    }

    // Lightweight cases in this group → one shared boot. A boot-level flake
    // (a "QEMU EOF before login" — GHA's TCG occasionally dies before the
    // shell) retries the whole batch once rather than aborting the group.
    let selected: Vec<(&str, &str)> = lightweight.iter().copied().filter(|t| want(t.0)).collect();
    let (mut passed, mut failed, main_failed) = if selected.is_empty() {
        (0usize, 0usize, Vec::new())
    } else {
        let mut out = None;
        for attempt in 1..=2u32 {
            match run_interactive_multi(&args.build, &selected, kernel_override) {
                Ok(t) => {
                    out = Some(t);
                    break;
                }
                Err(e) if attempt < 2 => {
                    eprintln!("musl-demo: shared-boot error (attempt {attempt}/2): {e:#}; retrying")
                }
                Err(e) => return Err(e),
            }
        }
        out.expect("shared boot returned after the retry loop")
    };

    // Retry any shared-boot case that failed once, alone in a fresh boot: a
    // genuinely-broken case still fails (and stays counted), but a one-off
    // environmental flake (host scheduling jitter on a loaded runner, SLIRP
    // timing) clears.
    for (cmdline, expect) in &main_failed {
        eprintln!("\nmusl-demo (retry): {cmdline}");
        if run_case_with_retry(
            &args.build,
            (cmdline.as_str(), expect.as_str()),
            kernel_override,
            2,
        ) {
            // Cleared on the isolated retry → reclassify as a pass.
            passed += 1;
            failed -= 1;
        }
    }

    // GUI cases in this group → one fresh boot each, retried on a boot flake
    // or a miss (the multi-process compositor cases are the boot-flakiest;
    // wl_xdg once hit a bare "QEMU EOF before login" on GHA TCG).
    for case in GUI_FRESH_BOOT.iter().filter(|t| want(t.0)) {
        eprintln!("\nmusl-demo (fresh boot): {}", case.0);
        if run_case_with_retry(&args.build, *case, kernel_override, 3) {
            passed += 1;
        } else {
            failed += 1;
        }
    }

    eprintln!(
        "\nmusl-demo summary ({}): {} passed, {} failed",
        args.group.as_deref().unwrap_or("all"),
        passed,
        failed
    );
    if failed > 0 {
        bail!("musl-demo failed ({} errors)", failed);
    }
    Ok(())
}

/// `cargo narf smoke nvme-poweroff-check` (see the `Cmd` doc).
fn nvme_poweroff_check_cmd(args: &RunInteractiveArgs) -> Result<()> {
    const TOKEN: &str = "NARF-FLUSH-TOKEN-7";
    let root = workspace_root()?;
    let img = root.join("target").join("narf-nvme-flushchk.img");
    let _ = std::fs::remove_file(&img);
    std::fs::File::create(&img)?.set_len(64 * 1024)?;
    let prior = std::env::var("NARF_QEMU_EXTRA").ok();
    // Listed before the default NVMe disk, so it probes as nvme0.
    std::env::set_var(
        "NARF_QEMU_EXTRA",
        format!(
            "{} -drive if=none,id=fchk,format=raw,cache=writeback,file={} \
             -device nvme,drive=fchk,serial=flushchk",
            prior.clone().unwrap_or_default(),
            img.display()
        ),
    );
    let result = (|| -> Result<()> {
        let mut first = args.clone();
        first.cmd = format!("/bin/echo {TOKEN} > /dev/nvme0n1; poweroff");
        first.expect = "CC.SHN normal shutdown: Complete".into();
        println!("cargo narf smoke nvme-poweroff-check: boot 1 — write the token, poweroff");
        run_interactive_cmd(&first)?;
        let bytes = std::fs::read(&img)?;
        if !bytes.starts_with(TOKEN.as_bytes()) {
            bail!("the token is not on the host image after poweroff");
        }
        let mut second = args.clone();
        second.cmd = "cat /dev/nvme0n1".into();
        second.expect = TOKEN.into();
        println!("cargo narf smoke nvme-poweroff-check: boot 2 — read the token back");
        run_interactive_cmd(&second)
    })();
    match prior {
        Some(v) => std::env::set_var("NARF_QEMU_EXTRA", v),
        None => std::env::remove_var("NARF_QEMU_EXTRA"),
    }
    result?;
    println!(
        "cargo narf smoke nvme-poweroff-check: ok — flushed write survived poweroff + restart"
    );
    Ok(())
}

fn run_interactive_cmd(args: &RunInteractiveArgs) -> Result<()> {
    if !matches!(args.build.arch, Arch::X86_64) {
        // The shell + boot_userspace_init are x86_64-only today
        // (`cfg(all(feature = "boot-init", target_arch = "x86_64"))`).
        bail!("cargo narf run run-interactive: only x86_64 is wired (aarch64 boot-init is a stub)");
    }

    let root = workspace_root()?;

    // Resolve the kernel image: a prebuilt artifact (the split per-case
    // `musl-demo` jobs download one and boot it) or a fresh cross-build.
    let (kernel, out_dir) = match &args.prebuilt {
        Some(path) => {
            let kernel = PathBuf::from(path);
            if !kernel.exists() {
                bail!("--prebuilt kernel not found at {}", kernel.display());
            }
            let out_dir = kernel
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| root.clone());
            (kernel, out_dir)
        }
        None => {
            let mut build = args.build.clone();
            ensure_feature(&mut build.features, "boot-init");
            // Bring up at least the firmware ack the boot-init flow assumes;
            // matches `Cmd::IsoBoot` / `Cmd::Image` defaults so the shell
            // actually loads.
            ensure_feature(&mut build.features, "firmware-allow-unsigned");
            let out_dir = cargo_build(&build, &root)?;
            let kernel = out_dir.join(&build.package);
            if !kernel.exists() {
                bail!(
                    "expected kernel binary at {} — did `cargo build` succeed?",
                    kernel.display()
                );
            }
            (kernel, out_dir)
        }
    };

    let fw_dir = root.join("target").join("firmware");
    let (fw_initramfs, _) = collect_firmware_blobs(&fw_dir, &args.build.initramfs_firmware)?;

    // `XTASK_STAGE_BIN=/host/path[:guest/name]` puts an arbitrary host file
    // into the guest's initramfs, so a Linux binary can be driven with
    // `--cmd` without teaching cargo narf about that binary. The default guest path
    // is `/usr/bin/<basename>` because boot-init mounts baked coreutils over
    // `/bin`; explicit destinations hidden by a boot mount are rejected.
    // Used for the stress-ng sweep, where the SAME file has to reach NARF and
    // a real Linux kernel for the comparison to mean anything.
    let staged: Option<(String, Vec<u8>)> = match std::env::var("XTASK_STAGE_BIN") {
        Ok(spec) if !spec.is_empty() => {
            let (host, guest) = parse_stage_bin_spec(&spec)?;
            let bytes =
                std::fs::read(&host).with_context(|| format!("XTASK_STAGE_BIN: reading {host}"))?;
            println!(
                "cargo narf: staging {host} ({} bytes) -> guest /{guest}",
                bytes.len()
            );
            Some((guest, bytes))
        }
        _ => None,
    };

    let mut cpio_path = None;
    if !fw_initramfs.is_empty() || staged.is_some() {
        let mut cpio_entries: Vec<(&str, &[u8], u32)> = Vec::new();
        for (path, bytes) in &fw_initramfs {
            cpio_entries.push((path.as_str(), bytes.as_slice(), 0o100644));
        }
        if let Some((name, bytes)) = &staged {
            cpio_entries.push((name.as_str(), bytes.as_slice(), 0o100755));
        }
        let cpio = encode_cpio_newc_with_modes(&cpio_entries);
        let p = out_dir.join("initramfs.cpio");
        std::fs::write(&p, &cpio)
            .with_context(|| format!("writing initramfs CPIO to {}", p.display()))?;
        cpio_path = Some(p);
    }

    // Retry loop: each attempt is a fresh QEMU boot. A flake (e.g. a
    // TCG-timing echo miss) passes on a re-boot; a genuine break fails
    // after every attempt. `--retries 0` (default) means a single boot.
    let attempts = args.retries + 1;
    let mut last_err = None;
    for attempt in 1..=attempts {
        if attempts > 1 {
            eprintln!(
                "cargo narf run run-interactive: attempt {attempt}/{attempts} for `{}`",
                args.cmd
            );
        }
        match run_interactive_boot(
            &kernel,
            cpio_path.as_ref(),
            &args.build,
            &args.cmd,
            &args.expect,
        ) {
            Ok(_) => return Ok(()),
            Err(e) => {
                eprintln!("cargo narf run run-interactive: attempt {attempt} failed: {e:#}");
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("run-interactive: no attempts made")))
}

/// Boot `kernel` under QEMU, log in as root, type `typed_cmd`, and assert
/// `expect` appears on the serial console. One attempt; the caller retries.
/// Returns the full captured serial transcript so callers that measure
/// (stress) can parse guest-printed metrics out of it.
fn run_interactive_boot(
    kernel: &Path,
    cpio_path: Option<&PathBuf>,
    build: &BuildArgs,
    typed_cmd: &str,
    expect: &str,
) -> Result<String> {
    use std::io::Write;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Mutex};

    let qemu = build.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    let mut qemu_args = qemu_boot_args(build, kernel)?;
    if let Some(cpio) = cpio_path {
        qemu_args.push("-initrd".into());
        qemu_args.push(cpio.display().to_string());
    }
    cmd.args(qemu_args);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    println!(
        "cargo narf run run-interactive: launching {} {}",
        qemu,
        kernel.display()
    );

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;

    // Forward QEMU's stderr to ours as it arrives. The pipe used to be
    // created and never drained, which both swallowed device-backend
    // diagnostics (virglrenderer's VREND_DEBUG output prints there) and
    // — once the 64 KiB pipe buffer filled — blocked QEMU mid-write,
    // wedging the guest under any chatty debug env.
    if let Some(child_err) = child.stderr.take() {
        std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            let reader = std::io::BufReader::new(child_err);
            let mut err = std::io::stderr();
            for line in reader.split(b'\n') {
                let Ok(mut line) = line else { break };
                line.push(b'\n');
                if err.write_all(&line).is_err() {
                    break;
                }
            }
        });
    }

    let prompt_secs = std::env::var("XTASK_RI_PROMPT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);
    // Per-command echo timeout. Generous by default: a CI runner
    // without KVM emulates 5-10x slower than a local KVM host, so the
    // slowest cases (dynamic-linked musl binaries that run the full
    // ld-musl relocation path, pthread join, busybox fork/exec) can
    // take well over the old 30s there even though they finish in a
    // few seconds locally. Override with XTASK_RI_ECHO_TIMEOUT_SECS.
    let echo_secs = std::env::var("XTASK_RI_ECHO_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);

    // Channel events from the reader thread. The reader doesn't
    // try to detect the echo reply — main does that off the shared
    // buffer after typing finishes. Splitting the responsibilities
    // sidesteps the race between local-echo arrival and the main
    // thread setting a "stop counting" flag.
    enum Ev {
        Prompt,
        Panic(String),
        Eof,
    }
    let (tx, rx) = mpsc::channel::<Ev>();
    // Shared sink: every byte QEMU prints to its serial stdout
    // lands here. Main inspects this after typing to assert the
    // echo built-in's reply.
    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(64 * 1024)));

    // Reader thread: streams QEMU stdout byte by byte (the shell
    // prompt has no newline, so a BufRead::lines() iterator would
    // never surface it until the user typed Enter). Forwards each
    // byte to our own stdout for live tailing, and runs a tiny
    // state machine to detect:
    //   1. `narf> ` prompt → send Ev::Prompt once.
    //   2. `hello world\n` substring → send Ev::EchoHit once.
    //   3. Panic markers per line → send Ev::Panic.
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdout"))?;
    let tx_reader = tx.clone();
    let captured_reader = captured.clone();
    let reader_handle = std::thread::spawn(move || {
        use std::io::Read;
        const PROMPT: &[u8] = b"narf> ";
        let panic_markers: &[&[u8]] = &[
            b"*** KERNEL PANIC ***",
            b"panicked at",
            b"double fault",
            b"general protection",
            b"kernel page fault",
            b"unsafe precondition",
        ];
        // Per-line buffer used only for the panic marker scan + the
        // human-readable echoed log line.
        let mut line: Vec<u8> = Vec::with_capacity(256);
        let mut prompt_sent = false;

        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut out = std::io::stdout();
        loop {
            let n = match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            // Mirror to our own stdout so the user sees the boot
            // chatter live (handy when debugging).
            let _ = out.write_all(&buf[..n]);
            let _ = out.flush();
            // Persist for main-side post-typing inspection.
            if let Ok(mut g) = captured_reader.lock() {
                g.extend_from_slice(&buf[..n]);
            }
            for &b in &buf[..n] {
                // Per-line panic scan.
                if b == b'\n' {
                    for m in panic_markers {
                        if line.windows(m.len()).any(|w| w == *m) {
                            let s = String::from_utf8_lossy(&line).into_owned();
                            let _ = tx_reader.send(Ev::Panic(s));
                        }
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
                // Prompt detection via a small ring of recent bytes:
                // a 32-byte window is enough to catch "narf> "
                // straddling a read boundary.
                if !prompt_sent {
                    let tail_from = line.len().saturating_sub(PROMPT.len() * 2);
                    if line[tail_from..].windows(PROMPT.len()).any(|w| w == PROMPT) {
                        prompt_sent = true;
                        let _ = tx_reader.send(Ev::Prompt);
                    }
                }
            }
        }
        let _ = tx_reader.send(Ev::Eof);
    });

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdin"))?;

    // Stage 0: log in, tolerating a garbled attempt. getty prints
    // "NARF login:" then "Password:", checks the reply against /etc/shadow
    // (root / narf), and on a mismatch prints "Login incorrect" and re-prompts.
    // Machine-speed keystrokes can garble under slow TCG — a byte-reordering
    // race in the console line discipline turns `root` into e.g. `orot` — so
    // rather than send the credentials once and then block for the full prompt
    // timeout on a login that has already failed, retry the exchange a few
    // times, watching for the "Login incorrect" re-prompt and trying again. The
    // reader thread only signals "narf> ", so poll the shared capture buffer for
    // the login-flow strings directly.
    {
        // Poll the capture buffer for `needle` at or after byte offset `from`,
        // within `timeout`. Returns the offset just past the match, or `None`.
        let find_from = |from: usize, needle: &[u8], timeout: Duration| -> Option<usize> {
            let start = std::time::Instant::now();
            loop {
                if let Ok(g) = captured.lock() {
                    let lo = from.min(g.len()).saturating_sub(needle.len());
                    if let Some(pos) = g[lo..].windows(needle.len()).position(|w| w == needle) {
                        return Some(lo + pos + needle.len());
                    }
                }
                if start.elapsed() >= timeout {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        // Type `bytes` slowly enough that the console line discipline keeps up:
        // a wider inter-byte gap than the post-login typing uses, because the
        // login prompt's cooked-mode echo is where the reordering race bites.
        let mut send = |bytes: &[u8]| -> bool {
            for &b in bytes {
                if stdin.write_all(&[b]).is_err() {
                    return false;
                }
                let _ = stdin.flush();
                std::thread::sleep(Duration::from_millis(25));
            }
            true
        };

        // The first "login:" only appears once boot reaches getty — allow the
        // full prompt budget for it. Re-prompts after a failed attempt come in
        // seconds, so those get a short per-step timeout below.
        let step = Duration::from_secs(30);
        let mut mark = match find_from(0, b"login: ", Duration::from_secs(prompt_secs)) {
            Some(m) => m,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!(
                    "cargo narf run run-interactive: did not see login prompt within {}s",
                    prompt_secs
                );
            }
        };

        const MAX_LOGIN_ATTEMPTS: usize = 8;
        let mut logged_in = false;
        for _ in 0..MAX_LOGIN_ATTEMPTS {
            if !send(b"root\n") {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!("cargo narf run run-interactive: stdin write failed during login");
            }
            // The password prompt should follow even a garbled username (the
            // line still completes at the newline). If it doesn't, wait for the
            // next login prompt and start the attempt over.
            let Some(after_pw) = find_from(mark, b"Password: ", step) else {
                if let Some(m) = find_from(mark, b"login: ", step) {
                    mark = m;
                }
                continue;
            };
            if !send(b"narf\n") {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!("cargo narf run run-interactive: stdin write failed during login");
            }
            // Success prints "Welcome to NARF"; a bad (garbled) attempt prints
            // "Login incorrect" and re-prompts. Poll for whichever comes first so
            // a failed attempt retries at once instead of waiting out `step`.
            let verdict_start = std::time::Instant::now();
            let zero = Duration::from_millis(0);
            loop {
                if find_from(after_pw, b"Welcome to NARF", zero).is_some() {
                    logged_in = true;
                    break;
                }
                if find_from(after_pw, b"Login incorrect", zero).is_some()
                    || verdict_start.elapsed() >= step
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if logged_in {
                break;
            }
            // Failed or timed out — resync on the next login prompt and retry.
            if let Some(m) = find_from(after_pw, b"login: ", step) {
                mark = m;
            }
        }
        if !logged_in {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_handle.join();
            bail!(
                "cargo narf run run-interactive: could not log in after {} attempts",
                MAX_LOGIN_ATTEMPTS
            );
        }
    }

    // Stage 1: wait for the prompt.
    let prompt_deadline = Duration::from_secs(prompt_secs);
    let mut got_prompt = false;
    let start = std::time::Instant::now();
    while start.elapsed() < prompt_deadline {
        let left = prompt_deadline - start.elapsed();
        match rx.recv_timeout(left) {
            Ok(Ev::Prompt) => {
                got_prompt = true;
                break;
            }
            Ok(Ev::Panic(p)) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!(
                    "cargo narf run run-interactive: kernel panic before prompt — '{}'",
                    p
                );
            }
            Ok(Ev::Eof) => {
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!("cargo narf run run-interactive: QEMU stdout EOF before prompt appeared");
            }
            Err(RecvTimeoutError::Timeout) => break,
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    if !got_prompt {
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader_handle.join();
        bail!(
            "cargo narf run run-interactive: did not see `narf> ` prompt within {}s — \
             is boot-init wired? did the shell crash before main()?",
            prompt_secs
        );
    }

    println!(
        "\nxtask run-interactive: prompt seen, typing `{}`...",
        typed_cmd
    );

    // Drain the kernel's late-boot log noise (USB-HID enumeration
    // typically lands a few hundred ms after the shell prompt is
    // first printed). If we type while the keyboard is attaching,
    // the local-echo gets interleaved with `usb-hid: kbd attached`
    // and the substring `hello world` straddles a kernel log line,
    // which defeats the detector.
    std::thread::sleep(Duration::from_millis(750));

    // Stage 2: type the command. Write byte-by-byte with brief
    // pauses so the shell's `read_byte` loop has a chance to drain
    // each character through the input ring + line editor without
    // overflowing the bounded ring.
    // Mark the byte position in the capture buffer where typing
    // begins. Anything before this is pre-typing boot chatter +
    // the shell prompt itself; "hello world" detection only needs
    // to consider bytes from here onwards.
    let pre_type_pos = captured.lock().map(|g| g.len()).unwrap_or(0);

    // Typed line is the configurable command with a trailing newline.
    let mut typed: Vec<u8> = typed_cmd.as_bytes().to_vec();
    typed.push(b'\n');
    for &b in &typed {
        if stdin.write_all(&[b]).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_handle.join();
            bail!("cargo narf run run-interactive: stdin write failed while typing line");
        }
        let _ = stdin.flush();
        std::thread::sleep(Duration::from_millis(5));
    }

    // Stage 3: poll the captured-output buffer for the echo reply.
    //
    // The kernel UART maps `\n` to `\r\n`, so the byte sequence on
    // the wire is `hello world\r\n`. Two `hello world` substrings
    // appear after typing: one from the shell's local-echo loop
    // (proves the keystroke → fd-0 path) and one from the `echo`
    // built-in's sys_write (proves the fd-1 path). The local-echo
    // copy can be broken by an interleaved kernel log line (e.g.
    // `usb-hid: kbd attached on port 5` lands mid-typing on a cold
    // boot), so we can't rely on counting matches.
    //
    // Instead: require a `hello world` substring that is NOT
    // immediately followed by a typed-character byte. The echo
    // built-in's output is terminated by `\r\n` (the kernel UART
    // expansion of the trailing `\n`), so we accept a match
    // followed by `\r` or `\n`. The local-echo's "hello world"
    // is followed by a typed ` ` or, once the trailing `\n` is
    // echoed, by `\r\n` — so a strict "followed by \r or \n" check
    // matches BOTH variants. That's still better than the prior
    // window-clear heuristic: in the worst case we trigger on the
    // local-echo copy when it arrives intact, which only happens
    // when the keystroke→shell→UART loop is working end to end
    // anyway. Either way, the test asserts what it claims to.
    // The expected substring is configurable via `expect`.
    let needle: Vec<u8> = expect.as_bytes().to_vec();
    let echo_deadline = Duration::from_secs(echo_secs);
    let echo_start = std::time::Instant::now();
    let mut got_echo = false;
    while echo_start.elapsed() < echo_deadline {
        // Drain pending events first so a panic short-circuits the
        // loop instead of waiting out the full timeout.
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Ev::Panic(p)) => {
                std::thread::sleep(Duration::from_millis(1500));
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                let g = captured.lock().unwrap();
                let cap_str = String::from_utf8_lossy(&g);
                let tail = if cap_str.len() > 4096 {
                    &cap_str[cap_str.len() - 4096..]
                } else {
                    &cap_str
                };
                bail!(
                    "cargo narf run run-interactive: panic after typing — '{}'\nCapture Tail:\n{}",
                    p,
                    tail
                );
            }
            Ok(Ev::Prompt) => {}
            Ok(Ev::Eof) => {
                // QEMU stdout closed. Before treating it as a hard
                // failure, sweep the captured buffer one more time
                // for the expect needle — the kernel might have
                // printed the expected output AND then halted/exited
                // (e.g. clean Wave-78+3 dynamic-musl exit through
                // `exit_group` racing with the reader loop). If the
                // needle's there with a terminator, count it as
                // success.
                if let Ok(g) = captured.lock() {
                    if g.len() > pre_type_pos {
                        let tail = &g[pre_type_pos..];
                        let mut idx = 0usize;
                        while idx + needle.len() < tail.len() {
                            if &tail[idx..idx + needle.len()] == needle.as_slice() {
                                let next = tail[idx + needle.len()];
                                if next == b'\r' || next == b'\n' {
                                    got_echo = true;
                                    break;
                                }
                            }
                            idx += 1;
                        }
                    }
                }
                if got_echo {
                    break;
                }
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!("cargo narf run run-interactive: QEMU stdout EOF before echo reply");
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if let Ok(g) = captured.lock() {
            if g.len() > pre_type_pos {
                let tail = &g[pre_type_pos..];
                // Find any occurrence of NEEDLE in `tail` whose
                // next byte is `\r` or `\n` (or EOF on the buffer
                // — but in that case keep waiting).
                let mut idx = 0usize;
                while idx + needle.len() < tail.len() {
                    if &tail[idx..idx + needle.len()] == needle.as_slice() {
                        let next = tail[idx + needle.len()];
                        if next == b'\r' || next == b'\n' {
                            got_echo = true;
                            break;
                        }
                    }
                    idx += 1;
                }
            }
        }
        if got_echo {
            break;
        }
    }

    // Done — tear down cleanly. The shell loops forever, so QEMU
    // never exits on its own from this command; killing the child
    // is the only termination path.
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();

    if !got_echo {
        bail!(
            "cargo narf run run-interactive: typed `{}` but did not \
             see `{}` echoed back within {}s",
            typed_cmd,
            expect,
            echo_secs
        );
    }

    println!(
        "\nxtask run-interactive: ok — typed `{}`, saw `{}`",
        typed_cmd, expect,
    );
    let transcript = captured
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();
    Ok(transcript)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NetSmokeNic {
    Virtio,
    E1000Module,
    /// Built-in igb driver bound to QEMU's `-device igb` (82576, 0x10C9)
    /// on the same advanced one-buffer-descriptor datapath as the i210.
    Igb,
}

/// Live network-stack smoke — see [`Cmd::NetSmoke`],
/// [`Cmd::E1000ModuleNetSmoke`], and [`Cmd::IgbNetSmoke`]. All variants drive
/// the same host-to-guest TCP/UDP echo and guest-to-SLIRP DNS checks; only the
/// NIC ownership and QEMU backend differ.
fn net_smoke_cmd(args: &NetSmokeArgs) -> Result<()> {
    net_smoke_cmd_with_nic(&args.build, NetSmokeNic::Virtio, args.prebuilt.as_deref())
}

/// `cargo narf smoke ftdi-module-serial-smoke` — see [`Cmd::FtdiModuleSerialSmoke`].
fn ftdi_module_serial_smoke_cmd(args: &BuildArgs) -> Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const PING: &[u8] = b"NARF-FTDI-PING";
    const PONG: &[u8] = b"HOST-FTDI-PONG";
    if !matches!(args.arch, Arch::X86_64) {
        bail!(
            "cargo narf smoke ftdi-module-serial-smoke: only x86_64 is wired (boot-init is x86_64-only)"
        );
    }
    let root = workspace_root()?;
    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    ensure_feature(&mut build.features, "module-allow-unsigned");
    ensure_feature(&mut build.features, "narf-drivers-usb/ftdi-module-only");

    let abi = kernel_abi_hash_from_source(&root)?;
    let module =
        build_module_fixture_with_abi("narf-drivers-usb-ftdi", build.arch, &root, Some(abi))?;
    let cpio = encode_cpio_newc(&[("lib/modules/ftdi.ko", module.as_slice())]);
    let initrd = root
        .join("target")
        .join("ftdi-module-serial-smoke-initramfs.cpio");
    std::fs::write(&initrd, cpio).with_context(|| format!("writing {}", initrd.display()))?;
    println!(
        "cargo narf smoke ftdi-module-serial-smoke: staged ABI 0x{abi:08x} ftdi.ko for autoload"
    );

    let out_dir = cargo_build(&build, &root)?;
    let kernel = out_dir.join(&build.package);
    if !kernel.exists() {
        bail!("expected kernel binary at {}", kernel.display());
    }

    // The far end of the FT232's serial line. QEMU connects as a client
    // (`server=off`), so listen before launching it. Every byte the guest
    // writes through the module's bulk-OUT lands here; once the ping
    // arrives the host answers, and that answer must come back through the
    // module's bulk-IN to the guest shell's `cat`.
    let sock = root.join("target").join("ftdi-module-serial-smoke.sock");
    let _ = std::fs::remove_file(&sock);
    let listener =
        UnixListener::bind(&sock).with_context(|| format!("binding {}", sock.display()))?;
    let received: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let received = received.clone();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let mut answered = false;
            let mut buf = [0u8; 256];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => {
                        let saw_ping = {
                            let Ok(mut g) = received.lock() else { return };
                            g.extend_from_slice(&buf[..n]);
                            g.windows(PING.len()).any(|w| w == PING)
                        };
                        if saw_ping && !answered {
                            answered = true;
                            let _ = stream.write_all(PONG);
                            let _ = stream.write_all(b"\r\n");
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => return,
                }
            }
        });
    }
    std::env::set_var("XTASK_QEMU_USB_SERIAL_SOCKET", &sock);
    {
        let existing = std::env::var("XTASK_QEMU_APPEND").unwrap_or_default();
        let extra = "no_redis modules_load=lib/modules/ftdi.ko";
        let combined = if existing.is_empty() {
            extra.to_string()
        } else {
            format!("{existing} {extra}")
        };
        std::env::set_var("XTASK_QEMU_APPEND", combined);
    }

    // The sleeps give the USB supervisor time to attach the FT232 and the
    // module time to finish its completion-driven bring-up after the shell
    // prompt appears; then one write and one read through the module node.
    let typed = "sleep 4; echo NARF-FTDI-PING > /dev/ttyUSB0; sleep 2; cat /dev/ttyUSB0";
    let transcript = run_interactive_boot(
        &kernel,
        Some(&initrd),
        &build,
        typed,
        std::str::from_utf8(PONG).expect("ASCII"),
    );
    let _ = std::fs::remove_file(&sock);
    let transcript = transcript?;

    let host_saw_ping = received
        .lock()
        .map(|g| g.windows(PING.len()).any(|w| w == PING))
        .unwrap_or(false);
    let required: [(&str, &str); 3] = [
        (
            "modules: autoloaded ftdi_sio from lib/modules/ftdi.ko",
            "ftdi.ko was not autoloaded from the initramfs",
        ),
        (
            "claimed by module ftdi_sio-module",
            "the FT232 was not claimed through the module match",
        ),
        (
            "ftdi_sio: module driver bound ttyUSB",
            "the module did not finish its bring-up",
        ),
    ];
    for (needle, why) in required {
        if !transcript.contains(needle) {
            bail!("cargo narf smoke ftdi-module-serial-smoke: {why} (missing `{needle}`)");
        }
    }
    if !host_saw_ping {
        bail!("cargo narf smoke ftdi-module-serial-smoke: the host end never received the guest's bytes");
    }
    println!(
        "cargo narf smoke ftdi-module-serial-smoke: PASS — guest→host bulk-OUT and host→guest bulk-IN through ftdi.ko"
    );
    Ok(())
}

/// What one module block smoke boots and expects.
struct ModuleBlockSmoke {
    name: &'static str,
    /// Module crate and its initramfs path.
    package: &'static str,
    ko_path: &'static str,
    /// Kernel feature that steps the built-in claimant aside.
    module_only: &'static str,
    /// Env var `qemu_args` reads to attach the served image.
    image_env: &'static str,
    /// The module's disk node and the log lines a passing boot prints.
    node: &'static str,
    required: &'static [(&'static str, &'static str)],
    /// Seconds the guest waits before touching the disk (device attach).
    settle_secs: u32,
    token: &'static str,
}

/// `cargo narf smoke nvme-module-block-smoke` — see [`Cmd::NvmeModuleBlockSmoke`].
fn nvme_module_block_smoke_cmd(args: &BuildArgs) -> Result<()> {
    module_block_smoke(
        args,
        &ModuleBlockSmoke {
            name: "nvme-module-block-smoke",
            package: "narf-drivers-nvme",
            ko_path: "lib/modules/nvme.ko",
            module_only: "narf-drivers-nvme/nvme-module-only",
            image_env: "NARF_NVME_IMG",
            node: "/dev/nvme0n1",
            required: &[
                (
                    "modules: autoloaded nvme from lib/modules/nvme.ko",
                    "nvme.ko was not autoloaded from the initramfs",
                ),
                (
                    "nvme(.ko): polled controller live, registered nvme0n1",
                    "the module did not bring the controller up and register nvme0n1",
                ),
            ],
            settle_secs: 0,
            token: "NARF-NVME-WRITE",
        },
    )
}

/// `cargo narf smoke usb-storage-module-block-smoke` — see
/// [`Cmd::UsbStorageModuleBlockSmoke`].
fn usb_storage_module_block_smoke_cmd(args: &BuildArgs) -> Result<()> {
    module_block_smoke(
        args,
        &ModuleBlockSmoke {
            name: "usb-storage-module-block-smoke",
            package: "narf-drivers-usb-storage",
            ko_path: "lib/modules/usb-storage.ko",
            module_only: "narf-drivers-usb/msc-module-only",
            image_env: "XTASK_QEMU_USB_STORAGE_IMG",
            node: "/dev/usb-msc0",
            required: &[
                (
                    "modules: autoloaded usb_storage from lib/modules/usb-storage.ko",
                    "usb-storage.ko was not autoloaded from the initramfs",
                ),
                (
                    "usb-storage(.ko): BOT device live, registered usb-msc0",
                    "the module did not bring the stick up and register usb-msc0",
                ),
            ],
            // The USB supervisor attaches the stick after the shell is up.
            settle_secs: 4,
            token: "NARF-USB-WRITE",
        },
    )
}

/// Boot with a module driving the only claimant of a disk. The guest writes
/// a token into sector 0 (a partial-sector read-modify-write) and reads the
/// whole disk back: the token and a host-only marker in sector 1 must come
/// back. After QEMU exits the image must hold the token at byte 0 with
/// every other byte unchanged.
fn module_block_smoke(args: &BuildArgs, smoke: &ModuleBlockSmoke) -> Result<()> {
    /// Sector 1 of the served image starts with this. Only the host writes
    /// it, so seeing it on the console proves a read through the module.
    const MARK: &[u8] = b"HOST-DISK-MARK\n";
    const IMAGE_LEN: usize = 32 * 1024;
    let name = smoke.name;
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf {name}: only x86_64 is wired (boot-init is x86_64-only)");
    }
    let root = workspace_root()?;
    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    ensure_feature(&mut build.features, "module-allow-unsigned");
    ensure_feature(&mut build.features, smoke.module_only);

    let abi = kernel_abi_hash_from_source(&root)?;
    let module = build_module_fixture_with_abi(smoke.package, build.arch, &root, Some(abi))?;
    let cpio = encode_cpio_newc(&[(smoke.ko_path, module.as_slice())]);
    let initrd = root.join("target").join(format!("{name}-initramfs.cpio"));
    std::fs::write(&initrd, cpio).with_context(|| format!("writing {}", initrd.display()))?;
    println!(
        "cargo narf {name}: staged ABI 0x{abi:08x} {} for autoload",
        smoke.ko_path
    );

    // Printable filler (64-byte lines) so `cat` of the whole disk stays a
    // readable transcript; the marker opens sector 1.
    let mut image = vec![b'.'; IMAGE_LEN];
    for line in image.chunks_mut(64) {
        if let Some(last) = line.last_mut() {
            *last = b'\n';
        }
    }
    image[512..512 + MARK.len()].copy_from_slice(MARK);
    let before = image.clone();
    let disk = root.join("target").join(format!("{name}.img"));
    std::fs::write(&disk, &image).with_context(|| format!("writing {}", disk.display()))?;
    std::env::set_var(smoke.image_env, &disk);
    {
        let existing = std::env::var("XTASK_QEMU_APPEND").unwrap_or_default();
        let extra = format!("no_redis modules_load={}", smoke.ko_path);
        let combined = if existing.is_empty() {
            extra
        } else {
            format!("{existing} {extra}")
        };
        std::env::set_var("XTASK_QEMU_APPEND", combined);
    }

    let out_dir = cargo_build(&build, &root)?;
    let kernel = out_dir.join(&build.package);
    if !kernel.exists() {
        bail!("expected kernel binary at {}", kernel.display());
    }

    // Write first, then read the whole disk: the read must return the token
    // (read-after-write through the module) and, after it, the host marker.
    let settle = if smoke.settle_secs == 0 {
        String::new()
    } else {
        format!("sleep {}; ", smoke.settle_secs)
    };
    let typed = format!(
        "{settle}echo {} > {node}; sleep 1; cat {node}",
        smoke.token,
        node = smoke.node
    );
    let transcript = run_interactive_boot(
        &kernel,
        Some(&initrd),
        &build,
        &typed,
        std::str::from_utf8(MARK.trim_ascii_end()).expect("ASCII"),
    )?;

    for (needle, why) in smoke.required {
        if !transcript.contains(needle) {
            bail!("cargo narf {name}: {why} (missing `{needle}`)");
        }
    }
    // Once in the typed command line, once from `cat` of sector 0.
    if transcript.matches(smoke.token).count() < 2 {
        bail!("cargo narf {name}: reading the disk back did not return the guest's write");
    }

    let written = format!("{}\n", smoke.token);
    let after = std::fs::read(&disk).with_context(|| format!("reading {}", disk.display()))?;
    if after.len() != IMAGE_LEN || !after.starts_with(written.as_bytes()) {
        bail!("cargo narf {name}: the guest's write did not reach the image at byte 0");
    }
    if after[written.len()..] != before[written.len()..] {
        bail!(
            "cargo narf {name}: the write disturbed bytes past the token \
             (the partial-sector read-modify-write lost data)"
        );
    }
    let _ = std::fs::remove_file(&disk);
    let _ = std::fs::remove_file(&initrd);
    println!(
        "cargo narf {name}: PASS — reads, a partial-sector write and read-back through {}",
        smoke.ko_path
    );
    Ok(())
}

fn e1000_module_net_smoke_cmd(args: &BuildArgs) -> Result<()> {
    net_smoke_cmd_with_nic(args, NetSmokeNic::E1000Module, None)
}

fn igb_net_smoke_cmd(args: &BuildArgs) -> Result<()> {
    net_smoke_cmd_with_nic(args, NetSmokeNic::Igb, None)
}

fn net_smoke_cmd_with_nic(
    args: &BuildArgs,
    nic: NetSmokeNic,
    prebuilt: Option<&Path>,
) -> Result<()> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let smoke_name = match nic {
        NetSmokeNic::Virtio => "net-smoke",
        NetSmokeNic::E1000Module => "e1000-module-net-smoke",
        NetSmokeNic::Igb => "igb-net-smoke",
    };
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf {smoke_name}: only x86_64 is wired (boot-init is x86_64-only)");
    }

    let tcp_host_port: u16 = 17777;
    let tcp_guest_port: u16 = 7777;
    let udp_host_port: u16 = 17778;
    let udp_guest_port: u16 = 7778;
    let bulk_host_port: u16 = 17779;
    let bulk_guest_port: u16 = 7779;
    // Host-side servers the GUEST dials (via SLIRP's 10.0.2.2 host alias).
    // Ports and every size/seed below must match netserve_smoke_x86_64.c.
    let download_port: u16 = 17780;
    let udp_client_port: u16 = 17781;
    let parallel_port: u16 = 17782;
    const PARALLEL_LEN: u64 = 16 << 20;
    const BULK_LEN: u64 = 4 << 20;
    const BULK_SEED: u8 = 0x5a;
    const DOWNLOAD_LEN: u64 = 8 << 20;
    const DOWNLOAD_SEED: u8 = 0xc3;
    const UDP_SIZES: [usize; 7] = [1, 100, 512, 1400, 1472, 4000, 8000];
    const UDP_BURST: usize = 64;
    const UDP_BURST_LEN: usize = 1200;
    const UDP_CLIENT_ROUNDS: usize = 16;
    // The UDP GSO phase: UDP_GSO_SEGS datagrams of UDP_GSO_LEN bytes, segment
    // `i` filled with `pat(k, UDP_GSO_SEED + i)`, sent in one sendmsg.
    const UDP_GSO_SEGS: usize = 5;
    const UDP_GSO_LEN: usize = 1200;
    const UDP_GSO_SEED: u8 = 0x90;
    // netserve's stream pattern: byte `i` of a stream seeded `seed`.
    fn pat(i: u64, seed: u8) -> u8 {
        ((i.wrapping_mul(2_654_435_761) >> 13) as u8) ^ ((i >> 20) as u8) ^ seed
    }
    fn fill(buf: &mut [u8], off: u64, seed: u8) {
        for (k, b) in buf.iter_mut().enumerate() {
            *b = pat(off + k as u64, seed);
        }
    }

    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    ensure_feature(&mut build.features, "qemu-net");

    let root = workspace_root()?;
    if nic == NetSmokeNic::E1000Module {
        build.hw_profile = HwProfile::LegacyOnly;
        ensure_feature(&mut build.features, "module-allow-unsigned");
        ensure_feature(&mut build.features, "narf-drivers-net/e1000-module-only");
        ensure_feature(&mut build.features, "narf-drivers-net/qemu-static-ipv4");

        let abi = kernel_abi_hash_from_source(&root)?;
        let module =
            build_module_fixture_with_abi("narf-drivers-net-e1000", build.arch, &root, Some(abi))?;
        let cpio = encode_cpio_newc(&[("lib/modules/e1000.ko", module.as_slice())]);
        let initrd = root
            .join("target")
            .join("e1000-module-net-smoke-initramfs.cpio");
        std::fs::write(&initrd, cpio).with_context(|| format!("writing {}", initrd.display()))?;
        *TEST_INITRD
            .lock()
            .map_err(|_| anyhow!("e1000 module smoke initramfs state is poisoned"))? = Some(initrd);
        println!(
            "cargo narf smoke e1000-module-net-smoke: staged ABI 0x{abi:08x} e1000.ko for pre-probe autoload"
        );
    }
    if nic == NetSmokeNic::Igb {
        // Built-in igb on QEMU's `-device igb` (82576). LegacyOnly keeps
        // virtio-net out of the picture so igb is the sole NIC, and the
        // static-IPv4 late initcall drops 10.0.2.15 on it so SLIRP hostfwd
        // + DNS work. `XTASK_QEMU_IGB=1` makes `qemu_args` emit the igb
        // device model on the legacy `n1` netdev (which carries the hostfwd).
        build.hw_profile = HwProfile::LegacyOnly;
        ensure_feature(&mut build.features, "narf-drivers-net/qemu-static-ipv4");
        std::env::set_var("XTASK_QEMU_IGB", "1");
        println!(
            "cargo narf smoke igb-net-smoke: QEMU -device igb (82576) on the legacy n1 backend"
        );
    }
    // A prebuilt image (CI's shared musl-demo kernel, which carries
    // boot-init + firmware-allow-unsigned + qemu-net) is booted as-is.
    let kernel = match prebuilt {
        Some(kernel) => kernel.to_path_buf(),
        None => cargo_build(&build, &root)?.join(&build.package),
    };
    if !kernel.exists() {
        bail!(
            "expected kernel binary at {} — did `cargo build` succeed?",
            kernel.display()
        );
    }

    // Set in THIS process's env: `qemu_args` (called below, in-process)
    // reads it to splice `hostfwd` into the user-mode netdev. Setting it
    // on the child Command would be too late — the arg list is built here.
    let mut forwards = format!(
        "tcp:127.0.0.1:{tcp_host_port}-:{tcp_guest_port},\
         hostfwd=udp:127.0.0.1:{udp_host_port}-:{udp_guest_port},\
         hostfwd=tcp:127.0.0.1:{bulk_host_port}-:{bulk_guest_port}"
    );

    // TCP robustness phases (net_robust.rs): SLIRP-side servers, plus the
    // Linux peer in a network namespace on the second NIC (virtio run only;
    // the e1000-module run owns that NIC).
    let robust_cfg = net_robust::RobustConfig::from_env();
    let robust_report = net_robust::Report::default();
    let mut ns_peer = None;
    if nic == NetSmokeNic::Virtio {
        if robust_cfg.ns != 0 {
            let sock = root.join("target").join("net-smoke-ns-peer.sock");
            ns_peer = net_robust::spawn_ns_peer(&sock, robust_cfg);
            if ns_peer.is_some() {
                std::env::set_var("XTASK_QEMU_LEGACY_STREAM", &sock);
            }
        }
        net_robust::start_slirp_servers(robust_cfg, ns_peer.is_some(), &robust_report)?;
        forwards.push_str(&format!(
            ",hostfwd=tcp:127.0.0.1:{}-:{}",
            net_robust::CHURN_FWD_PORT,
            net_robust::CHURN_GUEST_PORT
        ));
    } else {
        net_robust::start_slirp_servers(
            net_robust::RobustConfig {
                long: false,
                slirp: 0,
                ns: 0,
            },
            false,
            &robust_report,
        )?;
    }
    let robust_tokens = net_robust::expected_tokens(
        if nic == NetSmokeNic::Virtio {
            robust_cfg
        } else {
            net_robust::RobustConfig {
                long: false,
                slirp: 0,
                ns: 0,
            }
        },
        ns_peer.is_some(),
    );

    // The servers the guest dials must exist before it boots. The download
    // server streams DOWNLOAD_LEN patterned bytes then closes; the UDP server
    // echoes every datagram until the smoke ends.
    let download_listener = std::net::TcpListener::bind(("127.0.0.1", download_port))
        .with_context(|| {
            format!("cargo narf {smoke_name}: binding download server :{download_port}")
        })?;
    let download_server = std::thread::spawn(move || -> Result<u64, String> {
        let (mut conn, _) = download_listener
            .accept()
            .map_err(|e| format!("accept: {e}"))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut off = 0u64;
        while off < DOWNLOAD_LEN {
            let n = buf.len().min((DOWNLOAD_LEN - off) as usize);
            fill(&mut buf[..n], off, DOWNLOAD_SEED);
            conn.write_all(&buf[..n])
                .map_err(|e| format!("write at offset {off}: {e}"))?;
            off += n as u64;
        }
        Ok(off)
    });
    // The parallel-download server: every connection names its stream seed in
    // one byte, then gets PARALLEL_LEN patterned bytes and a close. Each is
    // served on its own thread so the streams genuinely run concurrently.
    let parallel_listener = std::net::TcpListener::bind(("127.0.0.1", parallel_port))
        .with_context(|| {
            format!("cargo narf {smoke_name}: binding parallel server :{parallel_port}")
        })?;
    let parallel_served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let served = parallel_served.clone();
        std::thread::spawn(move || {
            for conn in parallel_listener.incoming() {
                let Ok(mut conn) = conn else { continue };
                let served = served.clone();
                std::thread::spawn(move || {
                    let mut seed = [0u8; 1];
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                    if conn.read_exact(&mut seed).is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut off = 0u64;
                    while off < PARALLEL_LEN {
                        let n = buf.len().min((PARALLEL_LEN - off) as usize);
                        fill(&mut buf[..n], off, seed[0]);
                        if conn.write_all(&buf[..n]).is_err() {
                            return;
                        }
                        off += n as u64;
                    }
                    served.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                });
            }
        });
    }
    let udp_client_server = UdpSocket::bind(("127.0.0.1", udp_client_port)).with_context(|| {
        format!("cargo narf {smoke_name}: binding UDP server :{udp_client_port}")
    })?;
    udp_client_server.set_read_timeout(Some(Duration::from_millis(200)))?;
    let udp_server_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let udp_server_echoed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Every datagram the server received, as it arrived: the GSO phase is
    // judged by what reached this host, not only by the guest's echoes.
    let udp_server_seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let stop = udp_server_stop.clone();
        let echoed = udp_server_echoed.clone();
        let seen = udp_server_seen.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((n, peer)) = udp_client_server.recv_from(&mut buf) {
                    if let Ok(mut seen) = seen.lock() {
                        seen.push(buf[..n].to_vec());
                    }
                    if udp_client_server.send_to(&buf[..n], peer).is_ok() {
                        echoed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        });
    }
    match nic {
        NetSmokeNic::Virtio => std::env::set_var("XTASK_QEMU_HOSTFWD", forwards),
        NetSmokeNic::E1000Module | NetSmokeNic::Igb => {
            std::env::set_var("XTASK_QEMU_LEGACY_HOSTFWD", forwards)
        }
    }
    // Suppress the redis-server auto-spawn: net-smoke only exercises
    // netserve, and redis's heavy multi-threaded startup starves
    // netserve's RX forwarder on a single (CI) vcpu under TCG, dragging
    // the off-box echo past the host read deadline — the historical ~20%
    // net-smoke flake. redis-smoke keeps redis (it doesn't set this).
    // Preserve any caller-provided kernel cmdline.
    {
        let existing = std::env::var("XTASK_QEMU_APPEND").unwrap_or_default();
        let extra = match nic {
            NetSmokeNic::Virtio | NetSmokeNic::Igb => "no_redis",
            NetSmokeNic::E1000Module => {
                "no_redis modules_load=lib/modules/e1000.ko modules_domain=driver2"
            }
        };
        let combined = if existing.is_empty() {
            extra.to_string()
        } else {
            format!("{existing} {extra}")
        };
        std::env::set_var("XTASK_QEMU_APPEND", combined);
    }

    let qemu = build.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&build, &kernel)?);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    // Serial is captured from stdout for prompt matching.  Keep QEMU's
    // diagnostics on the invoking terminal: hiding an immediate launch
    // failure (such as an image lock or unavailable accelerator) behind an
    // indistinguishable stdout EOF turns a one-line host error into a blind
    // 120-second test retry.
    cmd.stderr(Stdio::inherit());

    println!(
        "cargo narf {smoke_name}: launching {} {} (TCP 127.0.0.1:{tcp_host_port} -> guest :{tcp_guest_port}; UDP 127.0.0.1:{udp_host_port} -> guest :{udp_guest_port})",
        qemu,
        kernel.display()
    );

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;

    // Forward QEMU's stderr to ours as it arrives. The pipe used to be
    // created and never drained, which both swallowed device-backend
    // diagnostics (virglrenderer's VREND_DEBUG output prints there) and
    // — once the 64 KiB pipe buffer filled — blocked QEMU mid-write,
    // wedging the guest under any chatty debug env.
    if let Some(child_err) = child.stderr.take() {
        std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            let reader = std::io::BufReader::new(child_err);
            let mut err = std::io::stderr();
            for line in reader.split(b'\n') {
                let Ok(mut line) = line else { break };
                line.push(b'\n');
                if err.write_all(&line).is_err() {
                    break;
                }
            }
        });
    }

    let timeout_secs = std::env::var("XTASK_RI_PROMPT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(180);

    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(64 * 1024)));
    let panic_flag: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdout"))?;
    let cap_r = captured.clone();
    let panic_r = panic_flag.clone();
    let reader = std::thread::spawn(move || {
        let panic_markers: &[&[u8]] = &[
            b"*** KERNEL PANIC ***",
            b"panicked at",
            b"double fault",
            b"general protection",
            b"kernel page fault",
            b"unsafe precondition",
        ];
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut line: Vec<u8> = Vec::with_capacity(256);
        let mut out = std::io::stdout();
        loop {
            let n = match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let _ = out.write_all(&buf[..n]);
            let _ = out.flush();
            if let Ok(mut g) = cap_r.lock() {
                g.extend_from_slice(&buf[..n]);
            }
            for &b in &buf[..n] {
                if b == b'\n' {
                    for m in panic_markers {
                        if line.windows(m.len()).any(|w| w == *m) {
                            if let Ok(mut p) = panic_r.lock() {
                                if p.is_none() {
                                    *p = Some(String::from_utf8_lossy(&line).into_owned());
                                }
                            }
                        }
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
    });

    let wait_for = |needle: &[u8], secs: u64| -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(secs) {
            if panic_flag.lock().ok().map(|p| p.is_some()).unwrap_or(false) {
                return false;
            }
            if let Ok(g) = captured.lock() {
                if g.windows(needle.len()).any(|w| w == needle) {
                    return true;
                }
                // A userspace fixture failure is terminal too. Without this,
                // net-smoke waited for the full boot timeout after the guest
                // had already printed an exact failure and exited.
                if g.windows(b"netserve-fail:".len())
                    .any(|w| w == b"netserve-fail:")
                {
                    return false;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    };

    if nic == NetSmokeNic::E1000Module
        && !wait_for(
            b"e1000(.ko): DMA rings + copy-mode netif live in selected frame",
            timeout_secs,
        )
    {
        let panic = panic_flag.lock().ok().and_then(|g| g.clone());
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        if let Some(p) = panic {
            bail!("cargo narf {smoke_name}: kernel panic before module probe — '{p}'");
        }
        bail!(
            "cargo narf {smoke_name}: e1000.ko did not reach its live datapath within {timeout_secs}s"
        );
    }
    if nic == NetSmokeNic::E1000Module {
        let transcript = captured
            .lock()
            .map_err(|_| anyhow!("cargo narf {smoke_name}: serial transcript state is poisoned"))?;
        let placed_in_driver2 = transcript
            .windows(b"modules: autoloaded e1000 from lib/modules/e1000.ko in DomainId(11)".len())
            .any(|window| {
                window == b"modules: autoloaded e1000 from lib/modules/e1000.ko in DomainId(11)"
            });
        let builtin_registered = transcript
            .windows(b"init: subsys / e1000 ...".len())
            .any(|window| window == b"init: subsys / e1000 ...");
        drop(transcript);
        if !placed_in_driver2 || builtin_registered {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            if !placed_in_driver2 {
                bail!("cargo narf {smoke_name}: autoload did not confirm placement in driver2");
            }
            bail!("cargo narf {smoke_name}: built-in e1000 registration was not suppressed");
        }
    }

    // 1. Wait for the auto-spawned server to announce it is listening.
    if !wait_for(b"netserve: listening", timeout_secs) {
        let panic = panic_flag.lock().ok().and_then(|g| g.clone());
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        if let Some(p) = panic {
            bail!("cargo narf {smoke_name}: kernel panic before listen — '{p}'");
        }
        bail!(
            "cargo narf {smoke_name}: guest server did not print `netserve: listening` within {timeout_secs}s"
        );
    }
    println!(
        "\nxtask {smoke_name}: guest TCP is listening; connecting from host to 127.0.0.1:{tcp_host_port}..."
    );

    // 2. Connect from the host, retrying — SLIRP forwarding + the guest
    //    accept loop may need a moment to be ready.
    let mut stream: Option<TcpStream> = None;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        match TcpStream::connect(("127.0.0.1", tcp_host_port)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    let mut stream = match stream {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("cargo narf {smoke_name}: could not connect to 127.0.0.1:{tcp_host_port} within 20s");
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));

    // 3. Round-trip a line and assert the echo.
    let payload = b"hello-narf\n";
    if stream.write_all(payload).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: host write failed");
    }
    let _ = stream.flush();
    let mut got = Vec::new();
    let mut rbuf = [0u8; 256];
    loop {
        match stream.read(&mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                got.extend_from_slice(&rbuf[..n]);
                if got.len() >= payload.len() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if !got.windows(payload.len()).any(|w| w == payload) {
        let _ = child.kill();
        let _ = child.wait();
        bail!(
            "cargo narf {smoke_name}: echo mismatch — sent {:?}, got {:?}",
            String::from_utf8_lossy(payload),
            String::from_utf8_lossy(&got)
        );
    }
    println!(
        "cargo narf {smoke_name}: host received the echo ({:?})",
        String::from_utf8_lossy(&got)
    );

    // Every failure below must stop QEMU and the host UDP server.
    macro_rules! abort {
        ($($t:tt)*) => {{
            udp_server_stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = child.kill();
            let _ = child.wait();
            bail!($($t)*);
        }};
    }

    // 4. Wait until the guest has completed the TCP echo.
    if !wait_for(b"netserve-tcp-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest did not confirm the TCP round-trip");
    }

    // 4a. Bulk echo: stream BULK_LEN patterned bytes in while reading the
    //     guest's echo out, then verify every echoed byte and the EOF.
    if !wait_for(b"netserve: bulk listening", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest bulk server did not become ready");
    }
    let bulk_start = Instant::now();
    let mut bulk = None;
    while bulk_start.elapsed() < Duration::from_secs(20) {
        match TcpStream::connect(("127.0.0.1", bulk_host_port)) {
            Ok(s) => {
                bulk = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    let Some(bulk) = bulk else {
        abort!("cargo narf {smoke_name}: could not connect to the bulk port within 20s");
    };
    let _ = bulk.set_read_timeout(Some(Duration::from_secs(30)));
    let mut bulk_writer = match bulk.try_clone() {
        Ok(w) => w,
        Err(e) => abort!("cargo narf {smoke_name}: cloning the bulk stream: {e}"),
    };
    let bulk_tx = std::thread::spawn(move || -> Result<(), String> {
        let mut buf = vec![0u8; 64 * 1024];
        let mut off = 0u64;
        while off < BULK_LEN {
            let n = buf.len().min((BULK_LEN - off) as usize);
            fill(&mut buf[..n], off, BULK_SEED);
            bulk_writer
                .write_all(&buf[..n])
                .map_err(|e| format!("write at offset {off}: {e}"))?;
            off += n as u64;
        }
        bulk_writer
            .shutdown(std::net::Shutdown::Write)
            .map_err(|e| format!("shutdown: {e}"))
    });
    let mut bulk_reader = bulk;
    let mut echoed = 0u64;
    let mut rbuf = vec![0u8; 64 * 1024];
    loop {
        match bulk_reader.read(&mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(k) = (0..n).find(|&k| rbuf[k] != pat(echoed + k as u64, BULK_SEED)) {
                    abort!(
                        "cargo narf {smoke_name}: bulk echo byte mismatch at offset {}",
                        echoed + k as u64
                    );
                }
                echoed += n as u64;
            }
            Err(e) => {
                abort!("cargo narf {smoke_name}: bulk echo stalled after {echoed} bytes: {e}")
            }
        }
    }
    match bulk_tx.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => abort!("cargo narf {smoke_name}: bulk send failed: {e}"),
        Err(_) => abort!("cargo narf {smoke_name}: bulk sender panicked"),
    }
    if echoed != BULK_LEN {
        abort!("cargo narf {smoke_name}: bulk echo returned {echoed} of {BULK_LEN} bytes");
    }
    drop(bulk_reader);
    println!(
        "cargo narf {smoke_name}: bulk echo verified ({BULK_LEN} bytes each way in {:.2?})",
        bulk_start.elapsed()
    );
    if !wait_for(b"netserve-bulk-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest did not confirm the bulk echo");
    }

    // 4b. The guest now downloads from the host server as a client.
    if !wait_for(b"netserve-download-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest did not verify the {DOWNLOAD_LEN}-byte download");
    }
    match download_server.join() {
        Ok(Ok(n)) => println!("cargo narf {smoke_name}: guest downloaded and verified {n} bytes"),
        Ok(Err(e)) => abort!("cargo narf {smoke_name}: download server: {e}"),
        Err(_) => abort!("cargo narf {smoke_name}: download server panicked"),
    }

    // 4c. Concurrent downloads: 8 then 16 streams, read by one epoll loop and
    //     by one thread per socket, then a fresh connection. The guest checks
    //     every byte, the EOFs and that no stream lags far behind the others.
    if !wait_for(b"netserve-parallel-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest parallel downloads did not all complete");
    }
    let par_streams = parallel_served.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "cargo narf {smoke_name}: served {par_streams} concurrent {PARALLEL_LEN}-byte streams"
    );

    if !wait_for(b"netserve: udp listening", timeout_secs) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: guest UDP server did not become ready");
    }

    // 5. Round-trip a datagram through QEMU's independent UDP forwarding
    // path. Exact bytes and length matter: UDP must preserve message framing.
    let udp = match UdpSocket::bind(("127.0.0.1", 0)) {
        Ok(socket) => socket,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("cargo narf {smoke_name}: could not bind the host UDP socket: {e}");
        }
    };
    if let Err(e) = udp.set_read_timeout(Some(Duration::from_secs(20))) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: could not set the host UDP timeout: {e}");
    }
    let udp_payload = b"hello-narf-udp\n";
    if let Err(e) = udp.send_to(udp_payload, ("127.0.0.1", udp_host_port)) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: host UDP send failed: {e}");
    }
    let mut udp_buf = [0u8; 256];
    let (udp_len, _) = match udp.recv_from(&mut udp_buf) {
        Ok(received) => received,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("cargo narf {smoke_name}: host UDP receive failed: {e}");
        }
    };
    if &udp_buf[..udp_len] != udp_payload {
        let _ = child.kill();
        let _ = child.wait();
        bail!(
            "cargo narf {smoke_name}: UDP echo mismatch — sent {:?}, got {:?}",
            String::from_utf8_lossy(udp_payload),
            String::from_utf8_lossy(&udp_buf[..udp_len])
        );
    }
    println!(
        "cargo narf {smoke_name}: host received the UDP echo ({:?})",
        String::from_utf8_lossy(&udp_buf[..udp_len])
    );

    // 5a. Datagrams of many sizes, each echoed exactly. 4000 and 8000 exceed
    //     the 1500-byte MTU: they reach the guest as IPv4 fragments and the
    //     echo leaves it fragmented, so both reassembly and fragmentation run.
    let mut big = vec![0u8; 65536];
    for (i, &len) in UDP_SIZES.iter().enumerate() {
        let mut out = vec![0u8; len];
        fill(&mut out, 0, 0x10 + i as u8);
        if let Err(e) = udp.send_to(&out, ("127.0.0.1", udp_host_port)) {
            abort!("cargo narf {smoke_name}: host UDP send of {len} bytes failed: {e}");
        }
        match udp.recv_from(&mut big) {
            Ok((n, _)) if n == len && big[..n] == out[..] => {}
            Ok((n, _)) => {
                abort!("cargo narf {smoke_name}: UDP {len}-byte echo came back as {n} wrong bytes")
            }
            Err(e) => {
                abort!("cargo narf {smoke_name}: no echo for the {len}-byte UDP datagram: {e}")
            }
        }
    }
    // 5b. A back-to-back burst; the echoes may reorder but none may be lost
    //     or altered (SLIRP on loopback does not drop).
    for i in 0..UDP_BURST {
        let mut out = vec![0u8; UDP_BURST_LEN];
        fill(&mut out, 0, 0x80);
        out[..2].copy_from_slice(&(i as u16).to_be_bytes());
        if let Err(e) = udp.send_to(&out, ("127.0.0.1", udp_host_port)) {
            abort!("cargo narf {smoke_name}: host UDP burst send {i} failed: {e}");
        }
    }
    let mut seen = [false; UDP_BURST];
    for _ in 0..UDP_BURST {
        let n = match udp.recv_from(&mut big) {
            Ok((n, _)) => n,
            Err(e) => abort!(
                "cargo narf {smoke_name}: UDP burst lost datagrams ({} of {UDP_BURST} echoed): {e}",
                seen.iter().filter(|s| **s).count()
            ),
        };
        let idx = u16::from_be_bytes([big[0], big[1]]) as usize;
        let mut want = vec![0u8; UDP_BURST_LEN];
        fill(&mut want, 0, 0x80);
        if n != UDP_BURST_LEN || idx >= UDP_BURST || seen[idx] || big[2..n] != want[2..] {
            abort!(
                "cargo narf {smoke_name}: UDP burst echo corrupt or duplicated (len {n}, index {idx})"
            );
        }
        seen[idx] = true;
    }
    println!(
        "cargo narf {smoke_name}: UDP sizes {UDP_SIZES:?} and a {UDP_BURST}-datagram burst echoed intact"
    );
    if !wait_for(b"netserve-udp-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest did not confirm the UDP round-trip");
    }

    // 5c. The guest's connect()ed UDP client round-trips with our server.
    if !wait_for(b"netserve-udp-client-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest connected-UDP client did not complete");
    }
    let echoed_client = udp_server_echoed.load(std::sync::atomic::Ordering::Relaxed);
    if echoed_client < UDP_CLIENT_ROUNDS {
        abort!("cargo narf {smoke_name}: host UDP server echoed {echoed_client} of {UDP_CLIENT_ROUNDS}");
    }

    // 5d. UDP GSO: the guest sent UDP_GSO_SEGS x UDP_GSO_LEN bytes in ONE
    // sendmsg with a UDP_SEGMENT cmsg; this host must have received them as
    // UDP_GSO_SEGS separate UDP_GSO_LEN-byte datagrams, each exactly once.
    if !wait_for(b"netserve-udp-gso-ok", timeout_secs) {
        abort!("cargo narf {smoke_name}: guest UDP GSO phase did not complete");
    }
    let gso_seen: Vec<Vec<u8>> = udp_server_seen
        .lock()
        .map(|seen| seen.clone())
        .unwrap_or_default();
    if gso_seen
        .iter()
        .any(|d| d.len() == UDP_GSO_SEGS * UDP_GSO_LEN)
    {
        abort!(
            "cargo narf {smoke_name}: host received the GSO batch as one {}-byte datagram",
            UDP_GSO_SEGS * UDP_GSO_LEN
        );
    }
    let mut gso_sizes = Vec::new();
    for i in 0..UDP_GSO_SEGS {
        let mut want = vec![0u8; UDP_GSO_LEN];
        fill(&mut want, 0, UDP_GSO_SEED + i as u8);
        let copies = gso_seen.iter().filter(|d| **d == want).count();
        if copies != 1 {
            abort!(
                "cargo narf {smoke_name}: host received GSO segment {i} {copies} times (want exactly 1)"
            );
        }
        gso_sizes.push(want.len());
    }
    println!(
        "cargo narf {smoke_name}: UDP GSO sendmsg arrived as {} separate datagrams of {:?} bytes",
        gso_sizes.len(),
        gso_sizes
    );

    // 6. The guest now issues a real DNS query to SLIRP's 10.0.2.3 proxy.
    if !wait_for(b"netserve-dns-ok", timeout_secs) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: guest DNS query did not return a valid answer");
    }

    // 6a. connect(2): non-blocking (EINPROGRESS → POLLOUT → SO_ERROR), refused
    // (POLLERR|POLLHUP, ECONNREFUSED, then ECONNABORTED), and a reconnect
    // after a failed blocking connect.
    if !wait_for(b"netserve-nbconnect-ok", timeout_secs) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: guest connect(2) state checks failed");
    }

    // 6b. The TCP robustness phases, in the guest's order.
    for (token, secs) in &robust_tokens {
        if !wait_for(token.as_bytes(), *secs) {
            let mut why = robust_report.failures();
            if let Some(p) = ns_peer.as_ref() {
                why.extend(p.failures());
            }
            abort!(
                "cargo narf {smoke_name}: guest did not print `{token}` within {secs}s; host-side: {why:?}"
            );
        }
        let mut why = robust_report.failures();
        if let Some(p) = ns_peer.as_ref() {
            why.extend(p.failures());
        }
        if !why.is_empty() {
            abort!(
                "cargo narf {smoke_name}: robustness phase failed host-side after `{token}`: {why:?}"
            );
        }
    }
    if let Some(mut p) = ns_peer.take() {
        p.kill();
    }
    std::env::remove_var("XTASK_QEMU_LEGACY_STREAM");

    // 7. Require the aggregate guest verdict as well as each path token.
    if !wait_for(b"netserve-ok", timeout_secs) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cargo narf {smoke_name}: guest did not print `netserve-ok` within {timeout_secs}s");
    }

    udp_server_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    let transport = match nic {
        NetSmokeNic::Virtio => "virtio-net",
        NetSmokeNic::E1000Module => "module-owned e1000",
        NetSmokeNic::Igb => "built-in igb (QEMU 82576)",
    };
    println!(
        "cargo narf {smoke_name}: ok — live TCP (echo, {BULK_LEN}-byte bulk echo, {DOWNLOAD_LEN}-byte client download), UDP (sizes incl. fragmented, burst, connected client, GSO) and DNS passed over {transport}"
    );
    Ok(())
}

/// Off-box redis smoke — see [`Cmd::RedisSmoke`]. Boots `qemu-net` + a
/// QEMU `hostfwd`, waits for the auto-spawned unmodified `redis-server`
/// to announce readiness, then drives RESP `SET`/`GET` from the host.
fn redis_smoke_cmd(args: &BuildArgs) -> Result<()> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf smoke redis-smoke: only x86_64 is wired (boot-init is x86_64-only)");
    }

    let host_port: u16 = 16379;
    let guest_port: u16 = 6379;

    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    ensure_feature(&mut build.features, "qemu-net");

    let root = workspace_root()?;
    let out_dir = cargo_build(&build, &root)?;
    let kernel = out_dir.join(&build.package);
    if !kernel.exists() {
        bail!(
            "expected kernel binary at {} — did the build succeed?",
            kernel.display()
        );
    }

    std::env::set_var(
        "XTASK_QEMU_HOSTFWD",
        format!("tcp:127.0.0.1:{host_port}-:{guest_port}"),
    );

    // redis spawns background (bio) threads at startup via clone(2). The
    // SMP user-task *migration* path (task #87) is still being hardened —
    // under the default 16-vCPU machine those threads intermittently
    // fault when migrated/stolen across APs (a #PF with a corrupt resumed
    // context; not a redis/TCP bug — the same crash never reproduces
    // single-CPU). Until #87 lands, pin redis to one vCPU so the off-box
    // serving + sustained-stress guarantees are deterministic. The full
    // kernel SMP plumbing is otherwise unchanged; override with
    // `NARF_QEMU_SMP=<n>` to reproduce the migration race on purpose.
    if std::env::var_os("NARF_QEMU_SMP").is_none() {
        std::env::set_var("NARF_QEMU_SMP", "1");
    }

    let qemu = build.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&build, &kernel)?);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    println!(
        "cargo narf smoke redis-smoke: launching {} {} (hostfwd 127.0.0.1:{host_port} -> guest :{guest_port})",
        qemu,
        kernel.display()
    );

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;

    let timeout_secs = std::env::var("XTASK_RI_PROMPT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(300);

    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(64 * 1024)));
    let panic_flag: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdout"))?;
    let cap_r = captured.clone();
    let panic_r = panic_flag.clone();
    let reader = std::thread::spawn(move || {
        let panic_markers: &[&[u8]] = &[
            b"*** KERNEL PANIC ***",
            b"panicked at",
            b"double fault",
            b"general protection",
            b"kernel page fault",
            b"unsafe precondition",
        ];
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut line: Vec<u8> = Vec::with_capacity(256);
        let mut out = std::io::stdout();
        loop {
            let n = match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let _ = out.write_all(&buf[..n]);
            let _ = out.flush();
            if let Ok(mut g) = cap_r.lock() {
                g.extend_from_slice(&buf[..n]);
            }
            for &b in &buf[..n] {
                if b == b'\n' {
                    for m in panic_markers {
                        if line.windows(m.len()).any(|w| w == *m) {
                            if let Ok(mut p) = panic_r.lock() {
                                if p.is_none() {
                                    *p = Some(String::from_utf8_lossy(&line).into_owned());
                                }
                            }
                        }
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
    });

    let wait_for = |needle: &[u8], secs: u64| -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(secs) {
            if panic_flag.lock().ok().map(|p| p.is_some()).unwrap_or(false) {
                return false;
            }
            if let Ok(g) = captured.lock() {
                if g.windows(needle.len()).any(|w| w == needle) {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    };

    // 1. Wait for redis to announce readiness.
    if !wait_for(b"Ready to accept connections", timeout_secs) {
        let panic = panic_flag.lock().ok().and_then(|g| g.clone());
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        if let Some(p) = panic {
            bail!("cargo narf smoke redis-smoke: kernel panic before redis ready — '{p}'");
        }
        bail!(
            "cargo narf smoke redis-smoke: redis-server did not print `Ready to accept connections` within {timeout_secs}s"
        );
    }
    println!(
        "\nxtask redis-smoke: redis is ready; connecting from host to 127.0.0.1:{host_port}..."
    );

    // 2. Connect from the host.
    let mut stream: Option<TcpStream> = None;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        match TcpStream::connect(("127.0.0.1", host_port)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    let mut stream = match stream {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("cargo narf smoke redis-smoke: could not connect to 127.0.0.1:{host_port} within 20s");
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));

    // RESP-encode an array of bulk strings.
    let resp = |args: &[&str]| -> Vec<u8> {
        let mut b = format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            b.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            b.extend_from_slice(a.as_bytes());
            b.extend_from_slice(b"\r\n");
        }
        b
    };
    // Read exactly ONE complete RESP reply (handles +simple, -error,
    // :integer, $bulk, *array — recursively), returning the raw bytes.
    fn read_one_resp<R: std::io::BufRead>(r: &mut R) -> std::io::Result<Vec<u8>> {
        let mut line = Vec::new();
        r.read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Ok(line);
        }
        let mut out = line.clone();
        let num = |l: &[u8]| -> i64 {
            std::str::from_utf8(&l[1..])
                .ok()
                .map(|s| s.trim())
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(-1)
        };
        match line[0] {
            b'$' => {
                let len = num(&line);
                if len >= 0 {
                    let mut data = vec![0u8; len as usize + 2]; // payload + CRLF
                    r.read_exact(&mut data)?;
                    out.extend_from_slice(&data);
                }
            }
            b'*' => {
                let n = num(&line);
                for _ in 0..n.max(0) {
                    out.extend_from_slice(&read_one_resp(r)?);
                }
            }
            _ => {} // +, -, : are single-line
        }
        Ok(out)
    }

    let fail = |child: &mut std::process::Child, msg: String| -> anyhow::Error {
        let _ = child.kill();
        let _ = child.wait();
        anyhow!(msg)
    };

    // A representative command battery across every redis data type +
    // server/keyspace commands — proves the RESP protocol and command
    // dispatch work broadly, not just SET/GET. Each entry is
    // (args, check-on-raw-reply).
    let sub = |s: &'static [u8]| -> Box<dyn Fn(&[u8]) -> bool> {
        Box::new(move |r: &[u8]| r.windows(s.len()).any(|w| w == s))
    };
    let posint = || -> Box<dyn Fn(&[u8]) -> bool> {
        Box::new(|r: &[u8]| r.first() == Some(&b':') && r.get(1).is_some_and(u8::is_ascii_digit))
    };
    let battery: Vec<(Vec<&str>, Box<dyn Fn(&[u8]) -> bool>)> = vec![
        (vec!["PING"], sub(b"+PONG")),
        // strings
        (vec!["SET", "k:str", "hello-narf"], sub(b"+OK")),
        (vec!["GET", "k:str"], sub(b"hello-narf")),
        (vec!["APPEND", "k:str", "!"], sub(b":11")), // "hello-narf!" = 11
        (vec!["STRLEN", "k:str"], sub(b":11")),
        (vec!["EXISTS", "k:str"], sub(b":1")),
        (vec!["GETRANGE", "k:str", "0", "4"], sub(b"hello")),
        // integers
        (vec!["SET", "k:num", "10"], sub(b"+OK")),
        (vec!["INCR", "k:num"], sub(b":11")),
        (vec!["INCRBY", "k:num", "5"], sub(b":16")),
        (vec!["DECR", "k:num"], sub(b":15")),
        (vec!["DEL", "k:num"], sub(b":1")),
        (vec!["EXISTS", "k:num"], sub(b":0")),
        // lists
        (vec!["RPUSH", "k:list", "a", "b", "c"], sub(b":3")),
        (vec!["LPUSH", "k:list", "z"], sub(b":4")),
        (vec!["LLEN", "k:list"], sub(b":4")),
        (vec!["LRANGE", "k:list", "0", "-1"], sub(b"a")),
        (vec!["LPOP", "k:list"], sub(b"z")),
        // hashes
        (vec!["HSET", "k:hash", "f1", "v1", "f2", "v2"], sub(b":2")),
        (vec!["HGET", "k:hash", "f1"], sub(b"v1")),
        (vec!["HLEN", "k:hash"], sub(b":2")),
        (vec!["HGETALL", "k:hash"], sub(b"v2")),
        // sets
        (vec!["SADD", "k:set", "x", "y", "z"], sub(b":3")),
        (vec!["SCARD", "k:set"], sub(b":3")),
        (vec!["SISMEMBER", "k:set", "y"], sub(b":1")),
        // sorted sets
        (vec!["ZADD", "k:zset", "1", "one", "2", "two"], sub(b":2")),
        (vec!["ZCARD", "k:zset"], sub(b":2")),
        (vec!["ZSCORE", "k:zset", "two"], sub(b"2")),
        // expiry + introspection
        (vec!["EXPIRE", "k:str", "1000"], sub(b":1")),
        (vec!["TTL", "k:str"], posint()),
        (vec!["PERSIST", "k:str"], sub(b":1")),
        (vec!["TYPE", "k:list"], sub(b"+list")),
        (vec!["DBSIZE"], posint()),
        // server / config
        (vec!["INFO", "server"], sub(b"redis_version:7.2.5")),
        (vec!["CONFIG", "GET", "maxmemory"], sub(b"maxmemory")),
        (vec!["COMMAND", "COUNT"], posint()),
        (vec!["DBSIZE"], posint()),
    ];

    let mut reader_io = std::io::BufReader::new(stream.try_clone().map_err(|e| {
        fail(
            &mut child,
            format!("cargo narf smoke redis-smoke: clone stream: {e}"),
        )
    })?);

    let total = battery.len();
    for (i, (args, check)) in battery.iter().enumerate() {
        if stream.write_all(&resp(args)).is_err() {
            return Err(fail(
                &mut child,
                format!(
                    "cargo narf smoke redis-smoke: host write failed for {:?}",
                    args
                ),
            ));
        }
        let _ = stream.flush();
        let reply = read_one_resp(&mut reader_io).map_err(|e| {
            anyhow!(
                "cargo narf smoke redis-smoke: read reply for {:?}: {e}",
                args
            )
        })?;
        if !check(&reply) {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "cargo narf smoke redis-smoke: command {:?} got unexpected reply: {:?}",
                args,
                String::from_utf8_lossy(&reply)
            );
        }
        println!(
            "  redis [{:2}/{}] {:<28} -> {}",
            i + 1,
            total,
            args.join(" "),
            String::from_utf8_lossy(&reply).trim().replace("\r\n", " ")
        );
    }

    // 3. Optional sustained stress phase. `XTASK_REDIS_STRESS_SECS=120`
    //    hammers redis with mixed-type round-trips for ~2 minutes to
    //    prove the TCP/epoll path stays healthy under sustained load:
    //    no stall (the failure mode was a stuck read after ~34 RTs), no
    //    leak, no crash. Keys are segregated per data type so a RESP
    //    error reply (`-...`) is always a real failure (never a benign
    //    WRONGTYPE from cross-type access). Default 0 = skip, keeping
    //    the quick smoke fast.
    let stress_secs: u64 = std::env::var("XTASK_REDIS_STRESS_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if stress_secs > 0 {
        println!(
            "\nxtask redis-smoke: starting {stress_secs}s sustained stress (mixed-type round-trips)..."
        );
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let start = Instant::now();
        let deadline = Duration::from_secs(stress_secs);
        // xorshift64 — deterministic host-side PRNG (no rand crate).
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut ops: u64 = 0;
        let mut last_report = Instant::now();
        while start.elapsed() < deadline {
            let r = next();
            let n = (r % 512).to_string(); // bounded keyspace → bounded memory
            let v = format!("v{}", r & 0xffff_ffff);
            // Command words. Each key prefix is touched by exactly one
            // data type, so a `-...` error reply is always a real bug
            // (never a benign cross-type WRONGTYPE).
            let mk = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<String>>();
            let words: Vec<String> = match (r >> 9) % 16 {
                0 => mk(&["SET", &format!("ss:{n}"), &v]),
                1 => mk(&["GET", &format!("ss:{n}")]),
                2 => mk(&["APPEND", &format!("ss:{n}"), "x"]),
                3 => mk(&["STRLEN", &format!("ss:{n}")]),
                4 => mk(&["INCR", &format!("si:{n}")]),
                5 => mk(&["INCRBY", &format!("si:{n}"), "3"]),
                6 => mk(&["RPUSH", &format!("sl:{n}"), &v]),
                7 => mk(&["LLEN", &format!("sl:{n}")]),
                8 => mk(&["LPOP", &format!("sl:{n}")]),
                9 => mk(&["HSET", &format!("sh:{n}"), "f", &v]),
                10 => mk(&["HGET", &format!("sh:{n}"), "f"]),
                11 => mk(&["SADD", &format!("sx:{n}"), &v]),
                12 => mk(&["SCARD", &format!("sx:{n}")]),
                13 => mk(&["ZADD", &format!("sz:{n}"), &(r % 100).to_string(), &v]),
                14 => mk(&["EXPIRE", &format!("ss:{n}"), "300"]),
                _ => mk(&["PING"]),
            };
            let refs: Vec<&str> = words.iter().map(|s| s.as_str()).collect();
            if stream.write_all(&resp(&refs)).is_err() {
                return Err(fail(
                    &mut child,
                    format!(
                        "cargo narf smoke redis-smoke: stress write failed after {ops} ops ({:?})",
                        refs
                    ),
                ));
            }
            let _ = stream.flush();
            let reply = read_one_resp(&mut reader_io).map_err(|e| {
                fail(
                    &mut child,
                    format!(
                        "cargo narf smoke redis-smoke: STALL/read failure after {ops} ops on {:?}: {e} \
                         (sustained-load regression)",
                        refs
                    ),
                )
            })?;
            if reply.is_empty() || reply[0] == b'-' {
                return Err(fail(
                    &mut child,
                    format!(
                        "cargo narf smoke redis-smoke: stress error reply after {ops} ops on {:?}: {:?}",
                        refs,
                        String::from_utf8_lossy(&reply)
                    ),
                ));
            }
            ops += 1;
            if last_report.elapsed() >= Duration::from_secs(10) {
                let el = start.elapsed().as_secs_f64().max(0.001);
                println!(
                    "  redis stress: {ops} ops in {:.0}s ({:.0} ops/s), 0 errors",
                    el,
                    ops as f64 / el
                );
                last_report = Instant::now();
            }
        }
        // Final liveness check: a clean PING after the stress proves the
        // connection + server survived intact (not merely "didn't error
        // mid-loop because we stopped looping").
        let _ = stream.write_all(&resp(&["PING"]));
        let _ = stream.flush();
        let pong = read_one_resp(&mut reader_io).map_err(|e| {
            fail(
                &mut child,
                format!("cargo narf smoke redis-smoke: post-stress PING failed: {e}"),
            )
        })?;
        if !pong.windows(5).any(|w| w == b"+PONG") {
            return Err(fail(
                &mut child,
                format!(
                    "cargo narf smoke redis-smoke: post-stress PING unexpected: {:?}",
                    String::from_utf8_lossy(&pong)
                ),
            ));
        }
        let el = start.elapsed().as_secs_f64().max(0.001);
        println!(
            "cargo narf smoke redis-smoke: stress ok — {ops} sustained round-trips in {:.0}s \
             ({:.0} ops/s), 0 errors, server live after",
            el,
            ops as f64 / el
        );
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    println!(
        "cargo narf smoke redis-smoke: ok — unmodified redis-server served {total} commands \
         (strings/lists/hashes/sets/zsets/expiry/server) to an off-box client over virtio-net"
    );
    Ok(())
}

// ── redis shared helpers ──────────────────────────────────────

/// RESP-encode a command as an array of bulk strings.
fn resp_encode(parts: &[&str]) -> Vec<u8> {
    let mut b = format!("*{}\r\n", parts.len()).into_bytes();
    for p in parts {
        b.extend_from_slice(format!("${}\r\n", p.len()).as_bytes());
        b.extend_from_slice(p.as_bytes());
        b.extend_from_slice(b"\r\n");
    }
    b
}

/// Read exactly ONE complete RESP reply (handles +simple, -error,
/// :integer, $bulk, *array — recursively), returning the raw bytes.
fn read_one_resp_full<R: std::io::BufRead>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Ok(line);
    }
    let mut out = line.clone();
    let num = |l: &[u8]| -> i64 {
        std::str::from_utf8(&l[1..])
            .ok()
            .map(|s| s.trim())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1)
    };
    match line[0] {
        b'$' => {
            let len = num(&line);
            if len >= 0 {
                let mut data = vec![0u8; len as usize + 2];
                r.read_exact(&mut data)?;
                out.extend_from_slice(&data);
            }
        }
        b'*' => {
            let n = num(&line);
            for _ in 0..n.max(0) {
                out.extend_from_slice(&read_one_resp_full(r)?);
            }
        }
        _ => {}
    }
    Ok(out)
}

/// One benchmark result for a single redis target.
#[derive(Clone, Copy)]
struct BenchMetrics {
    set_ops_s: f64,
    get_ops_s: f64,
    lat_min_us: u64,
    lat_avg_us: u64,
    lat_p50_us: u64,
    lat_p99_us: u64,
    lat_p999_us: u64,
    lat_max_us: u64,
}

/// Drive an identical workload against a connected redis stream:
///   • pipelined SET throughput, • pipelined GET throughput,
///   • sequential single-command PING latency (p50/p99/avg/min).
/// Any error reply (`-...`), short read, or stall fails the bench.
fn redis_bench_workload(
    stream: &mut std::net::TcpStream,
    throughput_ops: usize,
    pipeline_depth: usize,
    latency_ops: usize,
) -> Result<BenchMetrics> {
    use std::io::{BufReader, Write};
    use std::time::{Duration, Instant};

    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_nodelay(true).ok();
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| anyhow!("bench: clone stream: {e}"))?,
    );

    // Working-set size (distinct keys). Default 4096; XTASK_REDIS_BENCH_KEYS=1
    // shrinks the working set to a single key (TLB/cache-hypothesis control).
    let bench_keys: usize = std::env::var("XTASK_REDIS_BENCH_KEYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&k| k > 0)
        .unwrap_or(4096);

    // Pipelined throughput for a given command builder.
    let mut throughput = |verb: &str| -> Result<f64> {
        let val = "v".repeat(16);
        let start = Instant::now();
        let mut done = 0usize;
        while done < throughput_ops {
            let batch = pipeline_depth.min(throughput_ops - done);
            let mut out = Vec::with_capacity(batch * 48);
            for i in 0..batch {
                let key = format!("bench:{}", (done + i) % bench_keys);
                let cmd = if verb == "SET" {
                    resp_encode(&["SET", &key, &val])
                } else {
                    resp_encode(&["GET", &key])
                };
                out.extend_from_slice(&cmd);
            }
            stream
                .write_all(&out)
                .map_err(|e| anyhow!("bench {verb}: write after {done}: {e}"))?;
            stream.flush().ok();
            for _ in 0..batch {
                let reply = read_one_resp_full(&mut reader)
                    .map_err(|e| anyhow!("bench {verb}: read after {done}: {e}"))?;
                if reply.is_empty() || reply[0] == b'-' {
                    bail!(
                        "bench {verb}: error reply after {done}: {:?}",
                        String::from_utf8_lossy(&reply)
                    );
                }
            }
            done += batch;
        }
        Ok(throughput_ops as f64 / start.elapsed().as_secs_f64().max(1e-6))
    };

    let set_ops_s = throughput("SET")?;
    let get_ops_s = throughput("GET")?;

    // Sequential single-command latency.
    let mut samples: Vec<u64> = Vec::with_capacity(latency_ops);
    for _ in 0..latency_ops {
        let t = Instant::now();
        stream
            .write_all(&resp_encode(&["PING"]))
            .map_err(|e| anyhow!("bench PING: write: {e}"))?;
        stream.flush().ok();
        let reply =
            read_one_resp_full(&mut reader).map_err(|e| anyhow!("bench PING: read: {e}"))?;
        if !reply.windows(5).any(|w| w == b"+PONG") {
            bail!(
                "bench PING: unexpected {:?}",
                String::from_utf8_lossy(&reply)
            );
        }
        samples.push(t.elapsed().as_micros() as u64);
    }
    samples.sort_unstable();
    let n = samples.len().max(1);
    let sum: u64 = samples.iter().sum();
    Ok(BenchMetrics {
        set_ops_s,
        get_ops_s,
        lat_min_us: *samples.first().unwrap_or(&0),
        lat_avg_us: sum / n as u64,
        lat_p50_us: samples[n / 2],
        lat_p99_us: samples[(n * 99 / 100).min(n - 1)],
        lat_p999_us: samples[(n * 999 / 1000).min(n - 1)],
        lat_max_us: *samples.last().unwrap_or(&0),
    })
}

/// Boot NARF's `redis-server` under QEMU (qemu-net + hostfwd, pinned to
/// 1 vCPU per the migration caveat) and return the child, its serial
/// reader thread, and a connected host `TcpStream`.
fn boot_narf_redis(
    args: &BuildArgs,
    host_port: u16,
    guest_port: u16,
) -> Result<(
    std::process::Child,
    std::thread::JoinHandle<()>,
    std::net::TcpStream,
)> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    ensure_feature(&mut build.features, "qemu-net");
    // XTASK_PERF_DUMP=1 enables the periodic per-CPU perf-stat dump.
    if std::env::var_os("XTASK_PERF_DUMP").is_some() {
        ensure_feature(&mut build.features, "perf-dump");
    }

    let root = workspace_root()?;
    let out_dir = cargo_build(&build, &root)?;
    let kernel = out_dir.join(&build.package);
    if !kernel.exists() {
        bail!("expected kernel at {}", kernel.display());
    }
    // Tap mode (XTASK_QEMU_TAP): the host reaches the guest directly at its
    // static IP — no hostfwd, and the readiness check connects to the guest
    // IP:guest_port instead of 127.0.0.1:host_port (task #127).
    let tap_mode = std::env::var_os("XTASK_QEMU_TAP").is_some();
    if !tap_mode {
        std::env::set_var(
            "XTASK_QEMU_HOSTFWD",
            format!("tcp:127.0.0.1:{host_port}-:{guest_port}"),
        );
    }
    if std::env::var_os("NARF_QEMU_SMP").is_none() {
        std::env::set_var("NARF_QEMU_SMP", "1");
    }

    let qemu = build.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&build, &kernel)?);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().with_context(|| format!("spawn {qemu}"))?;

    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(64 * 1024)));
    let panic_flag: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let cap_r = captured.clone();
    let panic_r = panic_flag.clone();
    let reader = std::thread::spawn(move || {
        let markers: &[&[u8]] = &[b"KERNEL PANIC", b"panicked at", b"double fault"];
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut line: Vec<u8> = Vec::new();
        loop {
            let nr = match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if let Ok(mut g) = cap_r.lock() {
                g.extend_from_slice(&buf[..nr]);
            }
            if std::env::var_os("XTASK_REDIS_TEE_SERIAL").is_some() {
                use std::io::Write as _;
                let _ = std::io::stdout().write_all(&buf[..nr]);
                let _ = std::io::stdout().flush();
            }
            for &b in &buf[..nr] {
                if b == b'\n' {
                    for m in markers {
                        if line.windows(m.len()).any(|w| w == *m) {
                            if let Ok(mut p) = panic_r.lock() {
                                if p.is_none() {
                                    *p = Some(String::from_utf8_lossy(&line).into_owned());
                                }
                            }
                        }
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
    });

    let timeout_secs = std::env::var("XTASK_RI_PROMPT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(300);
    let start = Instant::now();
    let mut ready = false;
    while start.elapsed() < Duration::from_secs(timeout_secs) {
        if panic_flag.lock().ok().and_then(|p| p.clone()).is_some() {
            break;
        }
        if let Ok(g) = captured.lock() {
            if g.windows(27).any(|w| w == b"Ready to accept connections") {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let panic = panic_flag.lock().ok().and_then(|g| g.clone());
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        if let Some(p) = panic {
            bail!("NARF redis: kernel panic before ready — '{p}'");
        }
        bail!("NARF redis: not ready within {timeout_secs}s");
    }

    let (conn_host, conn_port) = if tap_mode {
        ("10.0.2.15", guest_port)
    } else {
        ("127.0.0.1", host_port)
    };
    let mut stream = None;
    let cstart = Instant::now();
    while cstart.elapsed() < Duration::from_secs(20) {
        if let Ok(s) = TcpStream::connect((conn_host, conn_port)) {
            stream = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let stream = match stream {
        Some(s) => s,
        None => {
            // Debug aid (#127): keep the guest alive for off-box probing
            // when the host connect fails. `XTASK_TAP_HOLD=<secs>`.
            if let Ok(h) = std::env::var("XTASK_TAP_HOLD") {
                if let Ok(secs) = h.parse::<u64>() {
                    let _ = writeln!(
                        std::io::stdout(),
                        "  [NARF] connect failed; holding guest {secs}s for debug (pid {})",
                        child.id()
                    );
                    std::thread::sleep(Duration::from_secs(secs));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            bail!("NARF redis: could not connect to {conn_host}:{conn_port}");
        }
    };
    let _ = writeln!(std::io::stdout(), "  [NARF] redis ready, connected.");
    Ok((child, reader, stream))
}

/// Build a minimal initramfs (busybox + the SAME redis binary + musl
/// loader + an `/init` that brings up virtio-net and execs redis) and
/// boot a stock Linux kernel under QEMU with the same hostfwd. Returns
/// the QEMU child and a connected host `TcpStream`. This is the
/// Resolve the QEMU accelerator for the perf benches (redis, mt-echo).
/// `XTASK_QEMU_ACCEL` overrides verbatim; otherwise default to `kvm` when
/// `/dev/kvm` is usable. Bare QEMU does NOT auto-select KVM, and TCG inflates
/// the guest ~10x AND distorts the profile — running a perf bench under TCG
/// silently invalidates it (the redis TCG-vs-KVM confound). Returns `None`
/// only when no accelerator should be injected (no /dev/kvm, no override), i.e.
/// QEMU's TCG default. `label()` renders the same choice for the banner.
fn bench_accel() -> Option<String> {
    if let Ok(a) = std::env::var("XTASK_QEMU_ACCEL") {
        return Some(a);
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .ok()
        .map(|_| "kvm".to_string())
}

/// The accelerator string for the bench banner — the real choice `bench_accel`
/// makes, or `tcg (default)` when nothing is injected.
fn bench_accel_label() -> String {
    bench_accel().unwrap_or_else(|| "tcg (default)".into())
}

/// apples-to-apples Linux baseline: same redis binary, same QEMU +
/// virtio-net + SLIRP, just a Linux kernel in place of NARF.
fn boot_linux_redis(
    host_port: u16,
    guest_port: u16,
) -> Result<(std::process::Child, std::net::TcpStream)> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let root = workspace_root()?;
    let redis = root.join("verification/data/musl-demo/redis_server_x86_64");
    if !redis.exists() {
        bail!(
            "Linux baseline: redis binary missing at {}",
            redis.display()
        );
    }
    // busybox: prefer the committed static one, else the host's.
    let busybox = {
        let local = root.join("verification/data/musl-demo/busybox_static_x86_64");
        if local.exists() {
            local
        } else {
            PathBuf::from("/usr/bin/busybox")
        }
    };
    if !busybox.exists() {
        bail!("Linux baseline: need a static busybox (committed or /usr/bin/busybox)");
    }
    // musl loader the redis PIE asks for (/lib/ld-musl-x86_64.so.1).
    let musl_loader = PathBuf::from("/lib/ld-musl-x86_64.so.1");
    if !musl_loader.exists() {
        bail!("Linux baseline: musl loader /lib/ld-musl-x86_64.so.1 absent on host");
    }
    // A Linux kernel image. Override with XTASK_LINUX_KERNEL; else pick
    // the newest /boot/vmlinuz-*.
    let kernel = if let Ok(k) = std::env::var("XTASK_LINUX_KERNEL") {
        PathBuf::from(k)
    } else {
        let mut cands: Vec<PathBuf> = std::fs::read_dir("/boot")
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("vmlinuz-"))
                            .unwrap_or(false)
                    })
                    .collect()
            })
            .unwrap_or_default();
        cands.sort();
        cands
            .pop()
            .or_else(|| {
                let v = PathBuf::from("/boot/vmlinuz");
                v.exists().then_some(v)
            })
            .ok_or_else(|| anyhow!("Linux baseline: no /boot/vmlinuz* (set XTASK_LINUX_KERNEL)"))?
    };

    // Stage an initramfs tree.
    let stage = std::env::temp_dir().join(format!("narf-linux-redis-{host_port}"));
    let _ = std::fs::remove_dir_all(&stage);
    for d in ["bin", "lib", "proc", "sys", "dev"] {
        std::fs::create_dir_all(stage.join(d))?;
    }
    std::fs::copy(&busybox, stage.join("bin/busybox"))?;
    std::fs::copy(&redis, stage.join("bin/redis-server"))?;
    // Resolve the musl loader symlink to its real file.
    let musl_real = std::fs::canonicalize(&musl_loader).unwrap_or(musl_loader.clone());
    std::fs::copy(&musl_real, stage.join("lib/ld-musl-x86_64.so.1"))?;
    let init = "#!/bin/busybox sh\n\
         /bin/busybox mount -t proc proc /proc\n\
         /bin/busybox mount -t sysfs sysfs /sys\n\
         /bin/busybox mount -t devtmpfs dev /dev 2>/dev/null\n\
         /bin/busybox mknod /dev/null c 1 3 2>/dev/null\n\
         /bin/busybox ifconfig lo 127.0.0.1 up\n\
         /bin/busybox ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up\n\
         /bin/busybox route add default gw 10.0.2.2\n\
         echo NARF-LINUX-BASELINE-NET-UP\n\
         exec /bin/redis-server --bind 0.0.0.0 --protected-mode no --save \"\" \
         --appendonly no --loglevel notice\n";
    std::fs::write(stage.join("init"), init)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["init", "bin/busybox", "bin/redis-server"] {
            let p = stage.join(f);
            let mut perm = std::fs::metadata(&p)?.permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&p, perm)?;
        }
    }
    // Pack: `find . | cpio -o -H newc | gzip > initramfs`.
    let initramfs = std::env::temp_dir().join(format!("narf-linux-redis-{host_port}.cpio.gz"));
    let find = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "cd {} && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > {}",
            stage.display(),
            initramfs.display()
        ))
        .status()
        .with_context(|| "Linux baseline: building initramfs (need cpio + gzip)")?;
    if !find.success() {
        bail!("Linux baseline: initramfs pack failed");
    }

    let mem = std::env::var("NARF_QEMU_MEM_MB").unwrap_or_else(|_| "2048".into());
    // Mirror NARF's accelerator + CPU EXACTLY so the comparison is
    // apples-to-apples. NARF's qemu_args defaults to TCG (no `-accel`)
    // with `-cpu max`, and only adds `-accel <x>` when `XTASK_QEMU_ACCEL`
    // is set; we do the same here. (Earlier this hard-forced `-enable-kvm
    // -cpu host` for Linux while NARF ran TCG — a ~10-50x unfair tilt.)
    let cpu = std::env::var("NARF_QEMU_CPU").unwrap_or_else(|_| "max".into());
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args([
        "-nographic",
        "-no-reboot",
        "-kernel",
        &kernel.display().to_string(),
        "-initrd",
        &initramfs.display().to_string(),
        "-append",
        "console=ttyS0 panic=-1 quiet",
        "-m",
        mem.as_str(),
        "-smp",
        "1",
        "-cpu",
        cpu.as_str(),
    ]);
    // Tap mode: same real NIC NARF uses, so the Linux baseline is
    // apples-to-apples over a real backend (the guest self-assigns
    // 10.0.2.15 in its init). Else SLIRP + hostfwd.
    let linux_tap = std::env::var("XTASK_QEMU_TAP")
        .ok()
        .filter(|s| !s.is_empty());
    // Match a multi_queue tap (≥2 queues) just like the NARF side, else
    // QEMU can't open it and the Linux baseline silently fails to boot.
    let lq = effective_qemu_queues();
    let (linux_netdev, linux_dev) = match &linux_tap {
        Some(tap) if lq > 1 => (
            format!("tap,id=n0,ifname={tap},script=no,downscript=no,queues={lq}"),
            format!(
                "virtio-net-pci,netdev=n0,tx=timer,mq=on,vectors={}",
                2 * lq + 2
            ),
        ),
        Some(tap) => (
            format!("tap,id=n0,ifname={tap},script=no,downscript=no"),
            "virtio-net-pci,netdev=n0,tx=timer".to_string(),
        ),
        None => (
            format!("user,id=n0,hostfwd=tcp:127.0.0.1:{host_port}-:{guest_port}"),
            "virtio-net-pci,netdev=n0,tx=timer".to_string(),
        ),
    };
    cmd.args(["-netdev", &linux_netdev, "-device", &linux_dev]);
    if let Some(accel) = bench_accel() {
        cmd.args(["-accel", accel.as_str()]);
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .context("Linux baseline: spawn qemu-system-x86_64")?;

    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let cap_r = captured.clone();
    let reader = std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut g) = cap_r.lock() {
                        g.extend_from_slice(&buf[..n]);
                    }
                }
            }
        }
    });

    let start = Instant::now();
    let mut ready = false;
    while start.elapsed() < Duration::from_secs(120) {
        if let Ok(g) = captured.lock() {
            if g.windows(27).any(|w| w == b"Ready to accept connections") {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let tail = captured
            .lock()
            .ok()
            .map(|g| String::from_utf8_lossy(&g[g.len().saturating_sub(800)..]).into_owned())
            .unwrap_or_default();
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        bail!("Linux baseline: redis not ready within 120s. Serial tail:\n{tail}");
    }
    drop(reader); // detach; QEMU keeps draining into the (now-dropped) pipe

    let (lconn_host, lconn_port) = match &linux_tap {
        Some(_) => ("10.0.2.15", guest_port),
        None => ("127.0.0.1", host_port),
    };
    let mut stream = None;
    let cstart = Instant::now();
    while cstart.elapsed() < Duration::from_secs(20) {
        if let Ok(s) = TcpStream::connect((lconn_host, lconn_port)) {
            stream = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let stream = match stream {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Linux baseline: could not connect to {lconn_host}:{lconn_port}");
        }
    };
    let _ = writeln!(
        std::io::stdout(),
        "  [Linux] kernel {} booted, redis ready, connected.",
        kernel.file_name().and_then(|n| n.to_str()).unwrap_or("?")
    );
    Ok((child, stream))
}

/// Linux baseline for the mt-echo workload: the SAME static
/// `mt_echo_server` binary under a stock Linux kernel, with the SAME
/// multi-queue virtio-net + tap + vCPU count NARF uses, so the
/// comparison is apples-to-apples on the real-NIC MQ path. busybox init
/// brings up `eth0 10.0.2.15`, best-effort activates all N virtio-net
/// queue pairs via `ethtool -L eth0 combined N` (so Linux gets the same
/// RX spread NARF does), then execs the server. Returns the QEMU child
/// once the readiness marker appears; the caller drives `loadgen`
/// against `10.0.2.15:<guest_port>` itself. Tap-only (MQ is moot over
/// SLIRP).
fn boot_linux_mt_echo(guest_port: u16, server_threads: usize) -> Result<std::process::Child> {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let tap = std::env::var("XTASK_QEMU_TAP")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Linux mt-echo baseline is tap-only (set XTASK_QEMU_TAP)"))?;

    let root = workspace_root()?;
    let server = root.join("verification/data/musl-demo/mt_echo_server_x86_64");
    if !server.exists() {
        bail!(
            "Linux baseline: mt-echo binary missing at {}",
            server.display()
        );
    }
    let busybox = {
        let local = root.join("verification/data/musl-demo/busybox_static_x86_64");
        if local.exists() {
            local
        } else {
            PathBuf::from("/usr/bin/busybox")
        }
    };
    if !busybox.exists() {
        bail!("Linux baseline: need a static busybox");
    }
    // ethtool (optional): activates all N virtio-net queue pairs so the
    // Linux side gets the same multi-queue RX spread NARF does. Without
    // it, Linux defaults to a single combined queue.
    let ethtool = ["/sbin/ethtool", "/usr/sbin/ethtool"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists());

    let kernel = if let Ok(k) = std::env::var("XTASK_LINUX_KERNEL") {
        PathBuf::from(k)
    } else {
        let mut cands: Vec<PathBuf> = std::fs::read_dir("/boot")
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("vmlinuz-"))
                            .unwrap_or(false)
                    })
                    .collect()
            })
            .unwrap_or_default();
        cands.sort();
        cands
            .pop()
            .or_else(|| {
                let v = PathBuf::from("/boot/vmlinuz");
                v.exists().then_some(v)
            })
            .ok_or_else(|| anyhow!("Linux baseline: no /boot/vmlinuz* (set XTASK_LINUX_KERNEL)"))?
    };

    let stage = std::env::temp_dir().join(format!("narf-linux-mtecho-{guest_port}"));
    let _ = std::fs::remove_dir_all(&stage);
    for d in ["bin", "proc", "sys", "dev"] {
        std::fs::create_dir_all(stage.join(d))?;
    }
    std::fs::copy(&busybox, stage.join("bin/busybox"))?;
    std::fs::copy(&server, stage.join("bin/mt-echo"))?;
    let mut exec_files: Vec<&str> = vec!["init", "bin/busybox", "bin/mt-echo"];
    let ethtool_line = if let Some(et) = &ethtool {
        std::fs::copy(et, stage.join("bin/ethtool"))?;
        exec_files.push("bin/ethtool");
        format!("/bin/ethtool -L eth0 combined {server_threads} 2>/dev/null\n")
    } else {
        String::new()
    };
    let init = format!(
        "#!/bin/busybox sh\n\
         /bin/busybox mount -t proc proc /proc\n\
         /bin/busybox mount -t sysfs sysfs /sys\n\
         /bin/busybox mount -t devtmpfs dev /dev 2>/dev/null\n\
         /bin/busybox mknod /dev/null c 1 3 2>/dev/null\n\
         /bin/busybox ifconfig lo 127.0.0.1 up\n\
         /bin/busybox ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up\n\
         /bin/busybox route add default gw 10.0.2.2\n\
         {ethtool_line}\
         echo NARF-LINUX-BASELINE-NET-UP\n\
         exec /bin/mt-echo {guest_port} {server_threads}\n",
    );
    std::fs::write(stage.join("init"), init)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in &exec_files {
            let p = stage.join(f);
            let mut perm = std::fs::metadata(&p)?.permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&p, perm)?;
        }
    }
    let initramfs = std::env::temp_dir().join(format!("narf-linux-mtecho-{guest_port}.cpio.gz"));
    let pack = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "cd {} && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > {}",
            stage.display(),
            initramfs.display()
        ))
        .status()
        .with_context(|| "Linux baseline: building initramfs (need cpio + gzip)")?;
    if !pack.success() {
        bail!("Linux baseline: initramfs pack failed");
    }

    let mem = std::env::var("NARF_QEMU_MEM_MB").unwrap_or_else(|_| "2048".into());
    let cpu = std::env::var("NARF_QEMU_CPU").unwrap_or_else(|_| "max".into());
    // Match NARF's vCPU count (mt-echo defaults NARF_QEMU_SMP to
    // server_threads+1 too) so the comparison is on equal cores.
    let smp = std::env::var("NARF_QEMU_SMP").unwrap_or_else(|_| format!("{}", server_threads + 1));
    // ≥2 for a multi_queue tap (else QEMU can't open it single-queue).
    let queues: usize = effective_qemu_queues();
    let (netdev, device) = if queues > 1 {
        (
            format!("tap,id=n0,ifname={tap},script=no,downscript=no,queues={queues}"),
            format!(
                "virtio-net-pci,netdev=n0,tx=timer,mq=on,vectors={}",
                2 * queues + 2
            ),
        )
    } else {
        (
            format!("tap,id=n0,ifname={tap},script=no,downscript=no"),
            "virtio-net-pci,netdev=n0,tx=timer".to_string(),
        )
    };
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args([
        "-nographic",
        "-no-reboot",
        "-kernel",
        &kernel.display().to_string(),
        "-initrd",
        &initramfs.display().to_string(),
        "-append",
        "console=ttyS0 panic=-1 quiet",
        "-m",
        mem.as_str(),
        "-smp",
        smp.as_str(),
        "-cpu",
        cpu.as_str(),
        "-netdev",
        &netdev,
        "-device",
        &device,
    ]);
    if let Some(accel) = bench_accel() {
        cmd.args(["-accel", accel.as_str()]);
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .context("Linux baseline: spawn qemu-system-x86_64")?;

    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let cap_r = captured.clone();
    let reader = std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut g) = cap_r.lock() {
                        g.extend_from_slice(&buf[..n]);
                    }
                }
            }
        }
    });

    let marker = b"mt-echo: listening";
    let start = Instant::now();
    let mut ready = false;
    while start.elapsed() < Duration::from_secs(120) {
        if let Ok(g) = captured.lock() {
            if g.windows(marker.len()).any(|w| w == marker) {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let tail = captured
            .lock()
            .ok()
            .map(|g| String::from_utf8_lossy(&g[g.len().saturating_sub(800)..]).into_owned())
            .unwrap_or_default();
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        bail!("Linux baseline: mt-echo not ready within 120s. Serial tail:\n{tail}");
    }
    drop(reader);
    let _ = writeln!(
        std::io::stdout(),
        "  [Linux] kernel {} booted, mt-echo ready ({server_threads} thread(s)).",
        kernel.file_name().and_then(|n| n.to_str()).unwrap_or("?")
    );
    Ok(child)
}

/// Off-box redis performance benchmark — see [`Cmd::RedisBench`].
/// Run the host's `redis-benchmark` against a guest's hostfwd port with
/// real concurrency (`-c` clients). Unlike the single-connection cargo narf
/// workload (which idles the guest between synchronous batches → RTT-
/// bound), N concurrent clients keep the guest CPU-saturated, so this
/// measures COMPUTE-bound throughput. Gated on `XTASK_REDIS_BENCHMARK`.
fn run_redis_benchmark(host_port: u16, label: &str) {
    let env_u = |k: &str, d: u32| -> u32 {
        std::env::var(k)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(d)
    };
    let clients = env_u("XTASK_REDIS_BENCHMARK_C", 50);
    let pipeline = env_u("XTASK_REDIS_BENCHMARK_P", 16);
    let n = env_u("XTASK_REDIS_BENCHMARK_N", 100_000);
    println!("  [{label}] redis-benchmark -c {clients} -P {pipeline} -n {n} -t set,get,ping");
    let bin = ["/usr/bin/redis-benchmark", "/usr/local/bin/redis-benchmark"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or("redis-benchmark");
    // The host redis-benchmark is a buckos build with a non-standard ELF
    // interpreter path that doesn't exist here, so a direct exec fails with
    // ENOENT. Invoke via the real loader explicitly (libs still resolve).
    let loader = "/lib64/ld-linux-x86-64.so.2";
    let tests =
        std::env::var("XTASK_REDIS_BENCHMARK_T").unwrap_or_else(|_| "set,get,ping_inline".into());
    // Tap mode: both guests are reached directly at the static IP 10.0.2.15
    // (they boot sequentially on the same tap), not via a 127.0.0.1 hostfwd.
    let _ = label;
    let (bench_host, bench_port) = if std::env::var_os("XTASK_QEMU_TAP").is_some() {
        ("10.0.2.15".to_string(), "6379".to_string())
    } else {
        ("127.0.0.1".to_string(), host_port.to_string())
    };
    let bench_args = [
        "-h",
        &bench_host,
        "-p",
        &bench_port,
        "-c",
        &clients.to_string(),
        "-P",
        &pipeline.to_string(),
        "-n",
        &n.to_string(),
        "-t",
        &tests,
        "-q",
    ];
    let out = if std::path::Path::new(loader).exists() {
        std::process::Command::new(loader)
            .arg(bin)
            .args(bench_args)
            .output()
    } else {
        std::process::Command::new(bin).args(bench_args).output()
    };
    match out {
        Ok(o) => {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                if !line.trim().is_empty() {
                    println!("  [{label}] {line}");
                }
            }
            if !o.status.success() {
                println!("  [{label}] redis-benchmark exited {:?}", o.status.code());
            }
        }
        Err(e) => println!("  [{label}] redis-benchmark spawn failed: {e}"),
    }
}

// ── mt-echo multi-queue benchmark ──────────────────────────────────

/// One `loadgen` run's parsed aggregate metrics (from its RESULT line).
#[derive(Clone, Copy)]
struct LoadgenResult {
    requests: u64,
    errors: u64,
    rps: f64,
    p50_us: u64,
    p99_us: u64,
    p999_us: u64,
}

/// Compile the host-side `loadgen` (userspace/mt-echo/loadgen.c) once and
/// return its path. The server binary is the committed static ELF that
/// boots inside the guest; `loadgen` runs on the host, so it's built here
/// with the host cc rather than musl.
fn build_loadgen(root: &Path) -> Result<PathBuf> {
    let src = root.join("userspace/mt-echo/loadgen.c");
    if !src.exists() {
        bail!("loadgen source missing at {}", src.display());
    }
    let out = root.join("target").join("mt-echo-loadgen");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-O2", "-pthread", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .with_context(|| format!("invoking {cc} to build loadgen"))?;
    if !status.success() {
        bail!("loadgen build failed (cc exit {status})");
    }
    Ok(out)
}

/// Run `loadgen <host> <port> <conns> <secs> <client_threads>` and parse
/// its RESULT line.
fn run_loadgen(
    loadgen: &Path,
    host: &str,
    port: u16,
    conns: usize,
    secs: usize,
    client_threads: usize,
) -> Result<LoadgenResult> {
    let out = Command::new(loadgen)
        .args([
            host.to_string(),
            port.to_string(),
            conns.to_string(),
            secs.to_string(),
            client_threads.to_string(),
        ])
        .output()
        .with_context(|| "spawning loadgen")?;
    // loadgen prints its progress to stderr; the RESULT key=val line is
    // the only thing on stdout.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.trim_start().starts_with("RESULT "))
        .ok_or_else(|| {
            anyhow!(
                "loadgen produced no RESULT line (stderr: {})",
                String::from_utf8_lossy(&out.stderr).trim()
            )
        })?;
    let get = |key: &str| -> Option<&str> {
        line.split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
    };
    let num = |key: &str| -> u64 { get(key).and_then(|v| v.parse().ok()).unwrap_or(0) };
    Ok(LoadgenResult {
        requests: num("requests="),
        errors: num("errors="),
        rps: get("rps=").and_then(|v| v.parse().ok()).unwrap_or(0.0),
        p50_us: num("p50_us="),
        p99_us: num("p99_us="),
        p999_us: num("p999_us="),
    })
}

/// Boot NARF's `mt-echo` server under QEMU and return the child + serial
/// reader thread once the readiness marker is seen. Mirrors
/// `boot_narf_redis` but with the `mt-echo` feature, the
/// `mt_echo_threads=N` kernel cmdline, and the mt-echo readiness probe.
fn boot_narf_mt_echo(
    args: &BuildArgs,
    server_threads: usize,
    host_port: u16,
    guest_port: u16,
) -> Result<(std::process::Child, std::thread::JoinHandle<()>)> {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    ensure_feature(&mut build.features, "mt-echo");
    if std::env::var_os("XTASK_PERF_DUMP").is_some() {
        ensure_feature(&mut build.features, "perf-dump");
    }

    let root = workspace_root()?;
    let out_dir = cargo_build(&build, &root)?;
    let kernel = out_dir.join(&build.package);
    if !kernel.exists() {
        bail!("expected kernel at {}", kernel.display());
    }

    // Worker thread count → kernel cmdline (parsed by bare_main). Set
    // before qemu_args runs (it reads XTASK_QEMU_APPEND).
    std::env::set_var(
        "XTASK_QEMU_APPEND",
        format!("mt_echo_threads={server_threads}"),
    );
    // Default to enough vCPUs that the N workers can actually spread
    // (one extra for the BSP forwarder/main). The caller can override.
    if std::env::var_os("NARF_QEMU_SMP").is_none() {
        std::env::set_var("NARF_QEMU_SMP", format!("{}", server_threads + 1));
    }
    let tap_mode = std::env::var_os("XTASK_QEMU_TAP").is_some();
    if !tap_mode {
        std::env::set_var(
            "XTASK_QEMU_HOSTFWD",
            format!("tcp:127.0.0.1:{host_port}-:{guest_port}"),
        );
    }

    let qemu = build.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&build, &kernel)?);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().with_context(|| format!("spawn {qemu}"))?;

    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(64 * 1024)));
    let panic_flag: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let cap_r = captured.clone();
    let panic_r = panic_flag.clone();
    let reader = std::thread::spawn(move || {
        let markers: &[&[u8]] = &[b"KERNEL PANIC", b"panicked at", b"double fault"];
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut line: Vec<u8> = Vec::new();
        loop {
            let nr = match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if let Ok(mut g) = cap_r.lock() {
                g.extend_from_slice(&buf[..nr]);
            }
            if std::env::var_os("XTASK_REDIS_TEE_SERIAL").is_some() {
                let _ = std::io::stdout().write_all(&buf[..nr]);
                let _ = std::io::stdout().flush();
            }
            for &b in &buf[..nr] {
                if b == b'\n' {
                    for m in markers {
                        if line.windows(m.len()).any(|w| w == *m) {
                            if let Ok(mut p) = panic_r.lock() {
                                if p.is_none() {
                                    *p = Some(String::from_utf8_lossy(&line).into_owned());
                                }
                            }
                        }
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
    });

    let timeout_secs = std::env::var("XTASK_RI_PROMPT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(300);
    let marker = b"mt-echo: listening";
    let start = Instant::now();
    let mut ready = false;
    while start.elapsed() < Duration::from_secs(timeout_secs) {
        if panic_flag.lock().ok().and_then(|p| p.clone()).is_some() {
            break;
        }
        if let Ok(g) = captured.lock() {
            if g.windows(marker.len()).any(|w| w == marker) {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let panic = panic_flag.lock().ok().and_then(|g| g.clone());
        if let Ok(h) = std::env::var("XTASK_TAP_HOLD") {
            if let Ok(secs) = h.parse::<u64>() {
                let _ = writeln!(
                    std::io::stdout(),
                    "  [NARF] mt-echo not ready; holding guest {secs}s for debug (pid {})",
                    child.id()
                );
                std::thread::sleep(Duration::from_secs(secs));
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        if let Some(p) = panic {
            bail!("NARF mt-echo: kernel panic before ready — '{p}'");
        }
        bail!("NARF mt-echo: not ready within {timeout_secs}s");
    }
    let _ = writeln!(
        std::io::stdout(),
        "  [NARF] mt-echo ready ({server_threads} worker thread(s))."
    );
    Ok((child, reader))
}

fn mt_echo_bench_cmd(args: &BuildArgs) -> Result<()> {
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf bench mt-echo: only x86_64 is wired");
    }
    let guest_port = 7000u16;
    let host_port = 17000u16;
    let conns: usize = std::env::var("XTASK_MT_ECHO_CONNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(50);
    let secs: usize = std::env::var("XTASK_MT_ECHO_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    // One client thread per connection by default (capped): the loadgen
    // services a thread's connections sequentially, so too few client
    // threads caps offered concurrency below `conns` and under-measures
    // the server (16 threads × ~410µs RTT ≈ 39k was a loadgen cap, not a
    // NARF ceiling — one-thread-per-conn lifted it to ~60k).
    let client_threads: usize = std::env::var("XTASK_MT_ECHO_CLIENT_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(conns.min(64));
    // Server worker-thread sweep, e.g. "1,2,4,8". Each value boots a
    // fresh kernel with mt_echo_threads=N.
    let sweep: Vec<usize> = std::env::var("XTASK_MT_ECHO_THREADS")
        .unwrap_or_else(|_| "4".into())
        .split(',')
        .filter_map(|t| t.trim().parse().ok())
        .collect();
    let sweep = if sweep.is_empty() { vec![4] } else { sweep };

    let tap_mode = std::env::var_os("XTASK_QEMU_TAP").is_some();
    let queues = std::env::var("XTASK_QEMU_QUEUES").unwrap_or_else(|_| "1".into());
    let accel = bench_accel_label();
    let backend = if tap_mode {
        "tap (real NIC)"
    } else {
        "SLIRP+hostfwd"
    };

    println!(
        "cargo narf bench mt-echo: {conns} conns / {client_threads} client thread(s), \
         {secs}s measured, backend={backend}, queues={queues}, accel={accel}\n\
         server thread sweep: {sweep:?}\n\
         NOTE: real multi-queue/RSS scaling needs tap (XTASK_QEMU_TAP=<if>) + \
         XTASK_QEMU_QUEUES=N; SLIRP is single-queue.\n"
    );

    let root = workspace_root()?;
    let loadgen = build_loadgen(&root)?;

    // Linux baseline runs over the same tap (so MQ is real); it shares
    // 10.0.2.15, so it boots only AFTER NARF's QEMU is killed. Off over
    // SLIRP (MQ is moot) or when opted out via XTASK_MT_ECHO_NO_LINUX.
    let run_linux = tap_mode && std::env::var_os("XTASK_MT_ECHO_NO_LINUX").is_none();

    let mut rows: Vec<(usize, LoadgenResult, Option<LoadgenResult>)> = Vec::new();
    for &threads in &sweep {
        // ── NARF ──
        println!("── NARF mt-echo: {threads} worker thread(s) ──");
        let (mut child, reader) = boot_narf_mt_echo(args, threads, host_port, guest_port)?;
        let (lg_host, lg_port) = if tap_mode {
            ("10.0.2.15".to_string(), guest_port)
        } else {
            ("127.0.0.1".to_string(), host_port)
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        let narf_res = run_loadgen(&loadgen, &lg_host, lg_port, conns, secs, client_threads);
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        let narf_r = match narf_res {
            Ok(r) => {
                println!(
                    "  [NARF  t={threads}] rps={:.0}  p50={}µs  p99={}µs  p99.9={}µs  (reqs={} errs={})",
                    r.rps, r.p50_us, r.p99_us, r.p999_us, r.requests, r.errors
                );
                Some(r)
            }
            Err(e) => {
                println!("  [NARF  t={threads}] loadgen failed: {e:#}");
                None
            }
        };

        // ── Linux baseline (same binary, stock kernel) ──
        let linux_r = if run_linux {
            // Let the tap link settle after NARF's QEMU exits.
            std::thread::sleep(std::time::Duration::from_millis(500));
            match boot_linux_mt_echo(guest_port, threads) {
                Ok(mut lchild) => {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let r = run_loadgen(
                        &loadgen,
                        "10.0.2.15",
                        guest_port,
                        conns,
                        secs,
                        client_threads,
                    );
                    let _ = lchild.kill();
                    let _ = lchild.wait();
                    match r {
                        Ok(r) => {
                            println!(
                                "  [Linux t={threads}] rps={:.0}  p50={}µs  p99={}µs  p99.9={}µs  (reqs={} errs={})",
                                r.rps, r.p50_us, r.p99_us, r.p999_us, r.requests, r.errors
                            );
                            Some(r)
                        }
                        Err(e) => {
                            println!("  [Linux t={threads}] loadgen failed: {e:#}");
                            None
                        }
                    }
                }
                Err(e) => {
                    println!("  [Linux t={threads}] baseline unavailable: {e:#}");
                    None
                }
            }
        } else {
            None
        };

        if let Some(n) = narf_r {
            rows.push((threads, n, linux_r));
        }
    }

    println!("\n┌─ mt-echo: NARF vs Linux — same binary, backend={backend}, queues={queues} ─");
    println!(
        "│ {:>7}  {:>10} {:>10} {:>6}   {:>9} {:>9}",
        "threads", "NARF rps", "Linux rps", "N/L", "NARF p99", "Linux p99"
    );
    for (t, n, lx) in &rows {
        match lx {
            Some(l) => println!(
                "│ {t:>7}  {:>10.0} {:>10.0} {:>5.2}×   {:>7}µs {:>7}µs",
                n.rps,
                l.rps,
                if l.rps > 0.0 { n.rps / l.rps } else { 0.0 },
                n.p99_us,
                l.p99_us
            ),
            None => println!(
                "│ {t:>7}  {:>10.0} {:>10} {:>6}   {:>7}µs {:>9}",
                n.rps, "—", "—", n.p99_us, "—"
            ),
        }
    }
    println!("└─");
    Ok(())
}

fn redis_bench_cmd(args: &BuildArgs) -> Result<()> {
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf bench redis: only x86_64 is wired");
    }
    let ops: usize = std::env::var("XTASK_REDIS_BENCH_OPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5000);
    let pipeline: usize = std::env::var("XTASK_REDIS_BENCH_PIPELINE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(32);
    let lat_ops: usize = std::env::var("XTASK_REDIS_BENCH_LAT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);

    let accel = bench_accel_label();
    println!(
        "cargo narf bench redis: workload = {ops} pipelined ops (depth {pipeline}) SET + GET, \
         {lat_ops} sequential PINGs for latency\n\
         both guests: 1 vCPU, accel={accel}, -cpu max, same virtio-net + hostfwd\n"
    );

    // 1. NARF under QEMU.
    println!("── NARF (microkernel) under QEMU ──");
    let (mut narf_child, narf_reader, mut narf_stream) = boot_narf_redis(args, 16379, 6379)?;
    if std::env::var_os("XTASK_REDIS_BENCHMARK").is_some() {
        run_redis_benchmark(16379, "NARF");
    }
    let narf = redis_bench_workload(&mut narf_stream, ops, pipeline, lat_ops);
    let _ = narf_child.kill();
    let _ = narf_child.wait();
    let _ = narf_reader.join();
    let narf = narf?;

    // 2. Stock Linux kernel under the same QEMU + virtio-net.
    println!("\n── Linux (stock kernel) under QEMU ──");
    let linux = match boot_linux_redis(16380, 6379) {
        Ok((mut lchild, mut lstream)) => {
            if std::env::var_os("XTASK_REDIS_BENCHMARK").is_some() {
                run_redis_benchmark(16380, "Linux");
            }
            let m = redis_bench_workload(&mut lstream, ops, pipeline, lat_ops);
            let _ = lchild.kill();
            let _ = lchild.wait();
            Some(m?)
        }
        Err(e) => {
            println!("  Linux baseline unavailable: {e:#}");
            None
        }
    };

    // 3. Report.
    println!("\n┌─ redis off-box performance (same redis-server 7.2.5 binary) ─");
    let row = |label: &str, m: &BenchMetrics| {
        println!(
            "│ {label:<22} SET {:>9.0} ops/s  GET {:>9.0} ops/s  \
             PING lat min {:>6}µs avg {:>6}µs p50 {:>6}µs p99 {:>6}µs p99.9 {:>6}µs max {:>6}µs",
            m.set_ops_s,
            m.get_ops_s,
            m.lat_min_us,
            m.lat_avg_us,
            m.lat_p50_us,
            m.lat_p99_us,
            m.lat_p999_us,
            m.lat_max_us
        );
    };
    row("NARF (QEMU guest)", &narf);
    if let Some(l) = &linux {
        row("Linux (QEMU guest)", l);
        println!(
            "│ ratio (NARF/Linux)    SET {:>9.2}x  GET {:>9.2}x  PING lat {:>6.2}x",
            narf.set_ops_s / l.set_ops_s.max(1e-6),
            narf.get_ops_s / l.get_ops_s.max(1e-6),
            narf.lat_avg_us as f64 / (l.lat_avg_us.max(1) as f64),
        );
    }
    println!("└────────────────────────────────────────────────────────────");
    println!("\nxtask redis-bench: ok");
    Ok(())
}

/// One `stress-ng: metrc:` data row from a `--metrics-brief` table.
/// `rate_real` is the "bogo ops/s (real time)" column — the throughput
/// number the sweep compares.
struct StressMetric {
    name: String,
    bogo_ops: f64,
    real_secs: f64,
    rate_real: f64,
}

/// Extract the per-stressor metric rows from a serial transcript. The
/// stress-ng 0.18 table looks like
///
///   stress-ng: metrc: [pid] stressor  bogo ops  real time  usr time ...
///   stress-ng: metrc: [pid]                      (secs)     (secs)  ...
///   stress-ng: metrc: [pid] cpu          12345      10.00      20.00 ...
///
/// so a data row is recognized by its numeric columns (the two header
/// rows fail the parse). Later rows win on a repeated stressor name so a
/// re-run inside one boot reports the fresh numbers.
fn parse_stress_metrics(serial: &str) -> Vec<StressMetric> {
    let mut out: Vec<StressMetric> = Vec::new();
    for line in serial.lines() {
        let Some(pos) = line.find("metrc:") else {
            continue;
        };
        let mut rest = line[pos + "metrc:".len()..].trim_start();
        if rest.starts_with('[') {
            match rest.find(']') {
                Some(close) => rest = rest[close + 1..].trim_start(),
                None => continue,
            }
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // name, bogo ops, real, usr, sys, bogo-ops/s (real),
        // bogo-ops/s (usr+sys) [, CPU-per-instance %, RSS max ...]
        if fields.len() < 6 {
            continue;
        }
        let parsed = (
            fields[1].parse::<f64>(),
            fields[2].parse::<f64>(),
            fields[5].parse::<f64>(),
        );
        let (bogo_ops, real_secs, rate_real) = match parsed {
            (Ok(b), Ok(r), Ok(s)) => (b, r, s),
            _ => continue,
        };
        let name = fields[0].to_string();
        match out.iter_mut().find(|m| m.name == name) {
            Some(prev) => {
                *prev = StressMetric {
                    name,
                    bogo_ops,
                    real_secs,
                    rate_real,
                }
            }
            None => out.push(StressMetric {
                name,
                bogo_ops,
                real_secs,
                rate_real,
            }),
        }
    }
    out
}

/// The host Linux kernel image the baselines boot: `XTASK_LINUX_KERNEL`
/// verbatim, else the newest `/boot/vmlinuz-*` (skipping `*.old` backup
/// copies).
fn host_linux_kernel() -> Result<PathBuf> {
    if let Ok(k) = std::env::var("XTASK_LINUX_KERNEL") {
        return Ok(PathBuf::from(k));
    }
    let mut cands: Vec<PathBuf> = std::fs::read_dir("/boot")
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("vmlinuz-") && !n.ends_with(".old"))
                        .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    cands.sort();
    cands
        .pop()
        .or_else(|| {
            let v = PathBuf::from("/boot/vmlinuz");
            v.exists().then_some(v)
        })
        .ok_or_else(|| anyhow!("no /boot/vmlinuz* on the host (set XTASK_LINUX_KERNEL)"))
}

/// apples-to-apples Linux baseline for the stress sweep: boot a stock
/// Linux kernel under the SAME QEMU shape `Arch::qemu_args` gives NARF
/// (machine, -cpu, -smp + the 2-node HMAT/NUMA topology when
/// `NARF_QEMU_SMP` is unset, RAM, accelerator) against a `-snapshot`
/// view of the SAME rootfs image, and run the IDENTICAL `/sweep.sh` via
/// a busybox-initramfs chroot that mirrors what `chroot_run` sets up on
/// the NARF side (bind /dev, fresh tmpfs /tmp + /dev/shm). Returns the
/// captured serial transcript once `SWEEP-DONE` appears.
fn boot_linux_stress(
    rootfs: &Path,
    dur: &str,
    workers: &str,
    list: &str,
    timeout_secs: u64,
) -> Result<String> {
    let sweep_args = if list.is_empty() {
        format!("{dur} {workers}")
    } else {
        format!("{dur} {workers} {list}")
    };
    boot_linux_guest_script(
        rootfs,
        &format!("/bin/busybox sh /sweep.sh {sweep_args}"),
        "SWEEP-DONE",
        timeout_secs,
    )
}

/// Linux baseline for the `perf bench` sweep: same QEMU shape and rootfs
/// as [`boot_linux_stress`], running `/perfbench.sh <threads>`.
fn boot_linux_perf(rootfs: &Path, threads: &str, timeout_secs: u64) -> Result<String> {
    boot_linux_guest_script(
        rootfs,
        &format!("/bin/busybox sh /perfbench.sh {threads}"),
        "PERFBENCH-DONE",
        timeout_secs,
    )
}

/// Boot a stock Linux kernel under the SAME QEMU shape `Arch::qemu_args`
/// gives NARF (machine, -cpu, -smp + 2-node HMAT/NUMA when `NARF_QEMU_SMP`
/// is unset, RAM, accelerator) against a `-snapshot` view of the SAME
/// rootfs image, and run `chroot_cmd` inside a busybox-initramfs chroot
/// that mirrors `chroot_run` on the NARF side (bind /dev, fresh tmpfs
/// /tmp + /dev/shm). Returns the captured serial once `expect` appears.
fn boot_linux_guest_script(
    rootfs: &Path,
    chroot_cmd: &str,
    expect: &str,
    timeout_secs: u64,
) -> Result<String> {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let busybox = {
        let local = workspace_root()?.join("verification/data/musl-demo/busybox_static_x86_64");
        if local.exists() {
            local
        } else {
            PathBuf::from("/usr/bin/busybox")
        }
    };
    if !busybox.exists() {
        bail!("Linux baseline: need a static busybox (committed or /usr/bin/busybox)");
    }
    let kernel = host_linux_kernel().context("Linux baseline")?;

    // Stage the initramfs: busybox + an /init that reproduces the NARF
    // side's chroot environment around the guest script. `lo` comes up in
    // the initramfs netns (chroot shares it) so a loopback workload has a
    // loopback to talk over, matching NARF's always-up lo0.
    let stage = std::env::temp_dir().join("narf-linux-stress");
    let _ = std::fs::remove_dir_all(&stage);
    for d in ["bin", "proc", "sys", "dev", "mnt"] {
        std::fs::create_dir_all(stage.join(d))?;
    }
    std::fs::copy(&busybox, stage.join("bin/busybox"))?;
    let init = format!(
        "#!/bin/busybox sh\n\
         /bin/busybox mount -t proc proc /proc\n\
         /bin/busybox mount -t sysfs sysfs /sys\n\
         /bin/busybox mount -t devtmpfs dev /dev 2>/dev/null\n\
         /bin/busybox ifconfig lo 127.0.0.1 up 2>/dev/null\n\
         if ! /bin/busybox mount -t ext2 /dev/vda /mnt; then\n\
         echo SWEEP-MOUNT-FAIL\n\
         /bin/busybox poweroff -f\n\
         fi\n\
         /bin/busybox mount -o bind /dev /mnt/dev\n\
         /bin/busybox mkdir -p /mnt/dev/shm\n\
         /bin/busybox mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs /mnt/tmp\n\
         /bin/busybox mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs /mnt/dev/shm\n\
         /bin/busybox mount -t proc proc /mnt/proc 2>/dev/null\n\
         /bin/busybox mount -t sysfs sysfs /mnt/sys 2>/dev/null\n\
         echo LINUX-SWEEP-BOOT\n\
         PATH=/bin:/usr/bin:/sbin:/usr/sbin LD_LIBRARY_PATH=/usr/lib:/lib \
         /bin/busybox chroot /mnt {chroot_cmd}\n\
         /bin/busybox poweroff -f\n"
    );
    std::fs::write(stage.join("init"), init)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["init", "bin/busybox"] {
            let p = stage.join(f);
            let mut perm = std::fs::metadata(&p)?.permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&p, perm)?;
        }
    }
    let initramfs = std::env::temp_dir().join("narf-linux-stress.cpio.gz");
    let pack = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "cd {} && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > {}",
            stage.display(),
            initramfs.display()
        ))
        .status()
        .with_context(|| "Linux baseline: building initramfs (need cpio + gzip)")?;
    if !pack.success() {
        bail!("Linux baseline: initramfs pack failed");
    }

    // Mirror `Arch::X86_64::qemu_args` piece by piece so the only
    // variable is the kernel: same -cpu string (clamped), same -smp and
    // NUMA/HMAT layout, same RAM split, same accelerator policy.
    let cpu =
        Arch::clamp_cpu_phys_bits(std::env::var("NARF_QEMU_CPU").unwrap_or_else(|_| "max".into()));
    let smp = std::env::var("NARF_QEMU_SMP").ok();
    let mem_mb: u64 = std::env::var("NARF_QEMU_MEM_MB")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&m| m >= 2 && m % 2 == 0)
        .unwrap_or(1024);
    let node_mem_mb = mem_mb / 2;
    let mut args: Vec<String> = vec![
        "-machine".into(),
        if smp.is_some() {
            "q35".into()
        } else {
            "q35,hmat=on".into()
        },
        "-cpu".into(),
        cpu,
        "-smp".into(),
        smp.clone().unwrap_or_else(|| "16,sockets=2,cores=8".into()),
        "-m".into(),
        format!("{mem_mb}M"),
        "-kernel".into(),
        kernel.display().to_string(),
        "-initrd".into(),
        initramfs.display().to_string(),
        "-append".into(),
        "console=ttyS0 panic=-1 quiet".into(),
        "-nographic".into(),
        "-no-reboot".into(),
        "-snapshot".into(),
        "-drive".into(),
        format!("if=none,id=vblk0,format=raw,file={}", rootfs.display()),
        "-device".into(),
        "virtio-blk-pci,drive=vblk0,disable-legacy=on,disable-modern=off".into(),
    ];
    if smp.is_none() {
        args.extend_from_slice(&[
            "-numa".into(),   "node,nodeid=0,cpus=0-7,memdev=mem0,initiator=0".into(),
            "-numa".into(),   "node,nodeid=1,cpus=8-15,memdev=mem1,initiator=1".into(),
            "-object".into(), format!("memory-backend-ram,id=mem0,size={node_mem_mb}M"),
            "-object".into(), format!("memory-backend-ram,id=mem1,size={node_mem_mb}M"),
            "-numa".into(),   "hmat-lb,initiator=0,target=0,hierarchy=memory,data-type=access-latency,latency=10".into(),
            "-numa".into(),   "hmat-lb,initiator=0,target=1,hierarchy=memory,data-type=access-latency,latency=20".into(),
            "-numa".into(),   "hmat-lb,initiator=1,target=0,hierarchy=memory,data-type=access-latency,latency=20".into(),
            "-numa".into(),   "hmat-lb,initiator=1,target=1,hierarchy=memory,data-type=access-latency,latency=10".into(),
            "-numa".into(),   "hmat-lb,initiator=0,target=0,hierarchy=memory,data-type=access-bandwidth,bandwidth=10G".into(),
            "-numa".into(),   "hmat-lb,initiator=0,target=1,hierarchy=memory,data-type=access-bandwidth,bandwidth=5G".into(),
            "-numa".into(),   "hmat-lb,initiator=1,target=0,hierarchy=memory,data-type=access-bandwidth,bandwidth=5G".into(),
            "-numa".into(),   "hmat-lb,initiator=1,target=1,hierarchy=memory,data-type=access-bandwidth,bandwidth=10G".into(),
            "-numa".into(),   "dist,src=0,dst=0,val=10".into(),
            "-numa".into(),   "dist,src=0,dst=1,val=20".into(),
            "-numa".into(),   "dist,src=1,dst=0,val=20".into(),
            "-numa".into(),   "dist,src=1,dst=1,val=10".into(),
        ]);
    }
    if let Some(accel) = bench_accel() {
        args.push("-accel".into());
        args.push(accel);
    }

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args(&args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .context("Linux baseline: spawn qemu-system-x86_64")?;

    // Stream serial to our stdout (live tail, same as the NARF boot)
    // while persisting it for the metric parse.
    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(64 * 1024)));
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let cap_r = captured.clone();
    let reader = std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut out = std::io::stdout();
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = out.write_all(&buf[..n]);
                    let _ = out.flush();
                    if let Ok(mut g) = cap_r.lock() {
                        g.extend_from_slice(&buf[..n]);
                    }
                }
            }
        }
    });

    let start = Instant::now();
    let mut done = false;
    while start.elapsed() < Duration::from_secs(timeout_secs) {
        if let Ok(g) = captured.lock() {
            let needle = expect.as_bytes();
            if g.windows(needle.len()).any(|w| w == needle) {
                done = true;
            }
        }
        if done {
            break;
        }
        // The guest powers off after the sweep; a dead child without the
        // marker is a boot failure worth the transcript tail.
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    let transcript = captured
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();
    if !done {
        let tail: String = transcript
            .chars()
            .rev()
            .take(1200)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        bail!("Linux baseline: no {expect} within {timeout_secs}s. Serial tail:\n{tail}");
    }
    Ok(transcript)
}

/// One `perf bench` result: `PBMETRIC name=<n> value=<v> dir=<higher|lower>`.
struct PerfMetric {
    name: String,
    value: f64,
    higher_better: bool,
}

/// Pull the normalized `PBMETRIC` rows `/perfbench.sh` prints out of a
/// serial transcript. Later rows win on a repeated name (parity with
/// [`parse_stress_metrics`]).
fn parse_perf_metrics(serial: &str) -> Vec<PerfMetric> {
    let mut out: Vec<PerfMetric> = Vec::new();
    for line in serial.lines() {
        let Some(pos) = line.find("PBMETRIC") else {
            continue;
        };
        let (mut name, mut value, mut higher) = (None, None, None);
        for tok in line[pos..].split_whitespace() {
            if let Some(v) = tok.strip_prefix("name=") {
                name = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("value=") {
                value = v.parse::<f64>().ok();
            } else if let Some(v) = tok.strip_prefix("dir=") {
                higher = Some(v == "higher");
            }
        }
        let (Some(name), Some(value), Some(higher_better)) = (name, value, higher) else {
            continue;
        };
        match out.iter_mut().find(|m| m.name == name) {
            Some(prev) => {
                prev.value = value;
                prev.higher_better = higher_better;
            }
            None => out.push(PerfMetric {
                name,
                value,
                higher_better,
            }),
        }
    }
    out
}

/// See [`Cmd::PerfBench`]. Same NARF-vs-Linux boot shape as
/// [`stress_bench_cmd`], driving `/perfbench.sh` instead of `/sweep.sh`.
fn perf_bench_cmd(args: &BuildArgs) -> Result<()> {
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf bench perf: only x86_64 is wired");
    }
    let root = workspace_root()?;
    let disk = virtio_blk_image_path();
    if !disk.exists() {
        bail!(
            "cargo narf bench perf: no rootfs at {} — run \
             `sh verification/data/musl-demo/REGEN_stress_rootfs.sh` first",
            disk.display()
        );
    }

    // Thread/parallel scale for the futex/epoll benchmarks. Default to the
    // guest vCPU count (leading number of NARF_QEMU_SMP, else 16) so the
    // scheduler actually has to place and migrate work.
    let threads = std::env::var("XTASK_PERF_THREADS").unwrap_or_else(|_| {
        std::env::var("NARF_QEMU_SMP")
            .ok()
            .and_then(|s| s.split(',').next().and_then(|n| n.parse::<u32>().ok()))
            .map(|n| n.to_string())
            .unwrap_or_else(|| "16".into())
    });
    let timeout_secs: u64 = std::env::var("XTASK_STRESS_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(900);

    std::env::set_var("XTASK_QEMU_SNAPSHOT", "1");
    if std::env::var_os("XTASK_RI_ECHO_TIMEOUT_SECS").is_none() {
        std::env::set_var("XTASK_RI_ECHO_TIMEOUT_SECS", timeout_secs.to_string());
    }

    println!(
        "cargo narf bench perf: perf sweep, {threads}-thread scale\n\
         both guests: same rootfs (snapshot), same -cpu/-smp/RAM/topology, accel={}\n",
        bench_accel_label()
    );

    // 1. NARF under QEMU.
    println!("── NARF (microkernel) under QEMU ──");
    let typed = format!("chroot_run /bin/busybox sh /perfbench.sh {threads}");
    let narf_serial = boot_narf_guest_script(args, &root, &typed, "PERFBENCH-DONE")?;
    let narf = parse_perf_metrics(&narf_serial);
    if narf.is_empty() {
        bail!(
            "cargo narf bench perf: no `PBMETRIC` rows in the NARF transcript — \
             is /perfbench.sh in the rootfs? (re-run REGEN_stress_rootfs.sh)"
        );
    }

    // 2. Stock Linux kernel, same QEMU shape, same image, same script.
    println!("\n── Linux (stock kernel) under QEMU ──");
    let linux = match boot_linux_perf(&disk, &threads, timeout_secs) {
        Ok(serial) => {
            let m = parse_perf_metrics(&serial);
            if m.is_empty() {
                println!("  Linux baseline: transcript had no PBMETRIC rows");
                None
            } else {
                Some(m)
            }
        }
        Err(e) => {
            println!("  Linux baseline unavailable: {e:#}");
            None
        }
    };

    // 3. Report. Direction-aware ratio: >1x always means NARF is faster.
    println!("\n┌─ perf bench sweep (same Alpine perf binary, {threads}-thread scale) ─");
    println!(
        "│ {:<26} {:>16} {:>16} {:>12}",
        "benchmark", "NARF", "Linux", "NARF/Linux"
    );
    let mut log_ratio_sum = 0f64;
    let mut ratio_count = 0usize;
    for m in &narf {
        let lm = linux
            .as_ref()
            .and_then(|l| l.iter().find(|x| x.name == m.name));
        let unit_hint = if m.higher_better { "↑" } else { "↓" };
        match lm {
            Some(l) if l.value > 0.0 && m.value > 0.0 => {
                // Higher-is-better: NARF/Linux. Lower-is-better (latency):
                // Linux/NARF. Either way >1x == NARF faster.
                let ratio = if m.higher_better {
                    m.value / l.value
                } else {
                    l.value / m.value
                };
                log_ratio_sum += ratio.ln();
                ratio_count += 1;
                println!(
                    "│ {:<26} {:>16.1} {:>16.1} {:>11.2}x",
                    format!("{} {}", m.name, unit_hint),
                    m.value,
                    l.value,
                    ratio
                );
            }
            Some(l) => println!(
                "│ {:<26} {:>16.1} {:>16.1} {:>12}",
                format!("{} {}", m.name, unit_hint),
                m.value,
                l.value,
                "n/a"
            ),
            None => println!(
                "│ {:<26} {:>16.1} {:>16} {:>12}",
                format!("{} {}", m.name, unit_hint),
                m.value,
                "n/a",
                "n/a"
            ),
        }
    }
    if let Some(l) = &linux {
        for m in l {
            if !narf.iter().any(|n| n.name == m.name) {
                let unit_hint = if m.higher_better { "↑" } else { "↓" };
                println!(
                    "│ {:<26} {:>16} {:>16.1} {:>12}",
                    format!("{} {}", m.name, unit_hint),
                    "n/a",
                    m.value,
                    "n/a"
                );
            }
        }
    }
    if ratio_count > 0 {
        println!(
            "│ geometric mean NARF/Linux over {ratio_count} benchmarks: {:.2}x",
            (log_ratio_sum / ratio_count as f64).exp()
        );
    }
    println!("└────────────────────────────────────────────────────────────");
    // A value of 0 almost always means /perfbench.sh's awk extraction did
    // not match this perf build's output shape (empty capture → `${V:-0}`),
    // not a real zero. Call those out — otherwise a benchmark that silently
    // failed to parse folds into an n/a row and a wholly broken sweep still
    // prints "ok". Mirrors stress_bench_cmd's zero-bogo-ops note.
    for (side, metrics) in [("NARF", Some(&narf)), ("Linux", linux.as_ref())] {
        let Some(metrics) = metrics else { continue };
        for m in metrics {
            if m.value == 0.0 {
                println!(
                    "  note: {side} `{}` extracted 0 — /perfbench.sh awk likely did not match perf output",
                    m.name
                );
            }
        }
    }
    println!("\nxtask perf-bench: ok");
    Ok(())
}

/// Build NARF with the benchmark rootfs features (`boot-init` +
/// `firmware-allow-unsigned`), stage its firmware CPIO, and boot it under
/// QEMU typing `typed` at the shell prompt; return the serial transcript
/// once `expect` appears. The NARF-side counterpart of
/// [`boot_linux_guest_script`], shared by `stress-bench` and `perf-bench`
/// so both sweeps boot an identically-configured kernel (any change to how
/// the benchmark kernel is built/launched now lands in one place).
fn boot_narf_guest_script(
    args: &BuildArgs,
    root: &Path,
    typed: &str,
    expect: &str,
) -> Result<String> {
    let mut build = args.clone();
    ensure_feature(&mut build.features, "boot-init");
    ensure_feature(&mut build.features, "firmware-allow-unsigned");
    let out_dir = cargo_build(&build, root)?;
    let kernel = out_dir.join(&build.package);
    if !kernel.exists() {
        bail!(
            "expected kernel binary at {} — did `cargo build` succeed?",
            kernel.display()
        );
    }
    let fw_dir = root.join("target").join("firmware");
    let (fw_initramfs, _) = collect_firmware_blobs(&fw_dir, &build.initramfs_firmware)?;
    let mut cpio_path = None;
    if !fw_initramfs.is_empty() {
        let cpio_entries: Vec<(&str, &[u8])> = fw_initramfs
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
            .collect();
        let cpio = encode_cpio_newc(&cpio_entries);
        let p = out_dir.join("initramfs.cpio");
        std::fs::write(&p, &cpio)
            .with_context(|| format!("writing initramfs CPIO to {}", p.display()))?;
        cpio_path = Some(p);
    }
    run_interactive_boot(&kernel, cpio_path.as_ref(), &build, typed, expect)
}

/// See [`Cmd::StressBench`].
fn stress_bench_cmd(args: &BuildArgs) -> Result<()> {
    if !matches!(args.arch, Arch::X86_64) {
        bail!("cargo narf bench stress: only x86_64 is wired");
    }
    let root = workspace_root()?;
    let disk = virtio_blk_image_path();
    if !disk.exists() {
        bail!(
            "cargo narf bench stress: no stress rootfs at {} — run \
             `sh verification/data/musl-demo/REGEN_stress_rootfs.sh` first",
            disk.display()
        );
    }

    let dur = std::env::var("XTASK_STRESS_DUR").unwrap_or_else(|_| "10s".into());
    let workers = std::env::var("XTASK_STRESS_WORKERS").unwrap_or_else(|_| "2".into());
    let list = std::env::var("XTASK_STRESS_LIST").unwrap_or_default();
    let timeout_secs: u64 = std::env::var("XTASK_STRESS_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1800);

    // Both boots write scratch into the shared rootfs image; snapshot
    // mode keeps the base pristine so run N+1 sees the same bits.
    std::env::set_var("XTASK_QEMU_SNAPSHOT", "1");
    // The sweep runs every stressor sequentially — far past the default
    // 120s echo window. Respect an explicit override.
    if std::env::var_os("XTASK_RI_ECHO_TIMEOUT_SECS").is_none() {
        std::env::set_var("XTASK_RI_ECHO_TIMEOUT_SECS", timeout_secs.to_string());
    }

    println!(
        "cargo narf bench stress: sequential sweep, {workers} workers/stressor, {dur} each\n\
         both guests: same rootfs (snapshot), same -cpu/-smp/RAM/topology, accel={}\n",
        bench_accel_label()
    );

    // 1. NARF under QEMU.
    println!("── NARF (microkernel) under QEMU ──");
    let typed = if list.is_empty() {
        format!("chroot_run /bin/busybox sh /sweep.sh {dur} {workers}")
    } else {
        format!("chroot_run /bin/busybox sh /sweep.sh {dur} {workers} {list}")
    };
    let narf_serial = boot_narf_guest_script(args, &root, &typed, "SWEEP-DONE")?;
    let narf = parse_stress_metrics(&narf_serial);
    if narf.is_empty() {
        bail!(
            "cargo narf bench stress: no `stress-ng: metrc:` rows in the NARF transcript — \
             is /sweep.sh in the rootfs? (re-run REGEN_stress_rootfs.sh)"
        );
    }

    // 2. Stock Linux kernel, same QEMU shape, same image, same sweep.
    println!("\n── Linux (stock kernel) under QEMU ──");
    let linux = match boot_linux_stress(&disk, &dur, &workers, &list, timeout_secs) {
        Ok(serial) => {
            let m = parse_stress_metrics(&serial);
            if m.is_empty() {
                println!("  Linux baseline: transcript had no metric rows");
                None
            } else {
                Some(m)
            }
        }
        Err(e) => {
            println!("  Linux baseline unavailable: {e:#}");
            None
        }
    };

    // 3. Report. Rows in NARF order; a stressor only one side reports
    // shows n/a and stays out of the geometric mean.
    println!(
        "\n┌─ stress-ng sweep (same Alpine stress-ng binary, {workers} workers, {dur}/stressor; bogo-ops/s, real time) ─"
    );
    println!(
        "│ {:<12} {:>16} {:>17} {:>12}",
        "stressor", "NARF bogo-ops/s", "Linux bogo-ops/s", "NARF/Linux"
    );
    let mut log_ratio_sum = 0f64;
    let mut ratio_count = 0usize;
    for m in &narf {
        let lm = linux
            .as_ref()
            .and_then(|l| l.iter().find(|x| x.name == m.name));
        match lm {
            Some(l) if l.rate_real > 0.0 && m.rate_real > 0.0 => {
                // A stressor that exited almost immediately (musl's sbrk
                // stub makes stress-ng --brk do 33 ops and quit on EVERY
                // kernel) divides a tiny op count by a near-zero wall
                // time: the "rate" is noise. Flag it and keep it out of
                // the geometric mean instead of reporting it as a result.
                if m.real_secs < 1.0 || l.real_secs < 1.0 {
                    println!(
                        "│ {:<12} {:>16.1} {:>17.1} {:>12}  (short run: {:.2}s/{:.2}s — rate untrustworthy)",
                        m.name, m.rate_real, l.rate_real, "n/a", m.real_secs, l.real_secs
                    );
                    continue;
                }
                let ratio = m.rate_real / l.rate_real;
                log_ratio_sum += ratio.ln();
                ratio_count += 1;
                println!(
                    "│ {:<12} {:>16.1} {:>17.1} {:>11.2}x",
                    m.name, m.rate_real, l.rate_real, ratio
                );
            }
            Some(l) => println!(
                "│ {:<12} {:>16.1} {:>17.1} {:>12}",
                m.name, m.rate_real, l.rate_real, "n/a"
            ),
            None => println!(
                "│ {:<12} {:>16.1} {:>17} {:>12}",
                m.name, m.rate_real, "n/a", "n/a"
            ),
        }
    }
    if let Some(l) = &linux {
        for m in l {
            if !narf.iter().any(|n| n.name == m.name) {
                println!(
                    "│ {:<12} {:>16} {:>17.1} {:>12}",
                    m.name, "n/a", m.rate_real, "n/a"
                );
            }
        }
    }
    if ratio_count > 0 {
        println!(
            "│ geometric mean NARF/Linux over {ratio_count} stressors: {:.2}x",
            (log_ratio_sum / ratio_count as f64).exp()
        );
    }
    println!("└────────────────────────────────────────────────────────────");
    // A stressor that ran but produced zero bogo-ops is usually a
    // worker that died early — call those out instead of hiding them
    // in a 0.0 row.
    for m in &narf {
        if m.bogo_ops == 0.0 && m.real_secs > 0.0 {
            println!(
                "  note: NARF `{}` completed 0 bogo-ops — worker likely failed",
                m.name
            );
        }
    }
    println!("\nxtask stress-bench: ok");
    Ok(())
}

/// Boot QEMU **once** and run an entire list of `(command, expect)`
/// pairs in that single VM, rather than one boot per command. Each
/// command is typed at the `narf> ` prompt; it passes when its
/// `expect` token appears (CR/LF-terminated) before the echo timeout
/// and the shell returns to a prompt afterward. It fails early when the
/// prompt is back without the token ([`DEMO_QUIET`]). Returns
/// `(passed, failed)`.
///
/// This keeps the full multi-vCPU/NUMA machine (so concurrency bugs
/// still surface) — the only thing it changes is amortizing the slow
/// TCG boot across all commands instead of paying it N times. Prompt
/// and token detection are driven off the captured serial buffer; the
/// channel carries only panic/EOF so a crash aborts fast (remaining
/// commands are counted failed).
/// Returns `(passed, failed, failed_cases)`. `failed_cases` is the
/// `(cmdline, expect)` of every command that did not pass — including
/// commands never reached because an earlier one killed the VM — so the
/// caller can retry them individually (see the SMP-strand retry in
/// `musl_demo_cmd`).
#[allow(clippy::type_complexity)]
fn run_interactive_multi(
    build_in: &BuildArgs,
    cases: &[(&str, &str)],
    kernel_override: Option<&Path>,
) -> Result<(usize, usize, Vec<(String, String)>)> {
    use std::io::{Read, Write};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Mutex};

    if !matches!(build_in.arch, Arch::X86_64) {
        bail!("run-interactive(multi): only x86_64 is wired (aarch64 boot-init is a stub)");
    }

    let mut build = build_in.clone();
    // A prebuilt kernel (the sharded musl-demo CI jobs download one and
    // boot it) skips the cross-build entirely.
    let kernel = match kernel_override {
        Some(k) => {
            if !k.exists() {
                bail!("--prebuilt kernel not found at {}", k.display());
            }
            k.to_path_buf()
        }
        None => {
            ensure_feature(&mut build.features, "boot-init");
            ensure_feature(&mut build.features, "firmware-allow-unsigned");
            let root = workspace_root()?;
            let out_dir = cargo_build(&build, &root)?;
            let kernel = out_dir.join(&build.package);
            if !kernel.exists() {
                bail!(
                    "expected kernel binary at {} — did `cargo build` succeed?",
                    kernel.display()
                );
            }
            kernel
        }
    };

    let qemu = build.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_boot_args(&build, &kernel)?);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    println!(
        "cargo narf smoke musl-demo: launching {} {} (single boot for {} commands)",
        qemu,
        kernel.display(),
        cases.len()
    );
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;

    let prompt_secs = std::env::var("XTASK_RI_PROMPT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);
    let echo_secs = std::env::var("XTASK_RI_ECHO_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);

    enum Ev {
        Panic(String),
        Eof,
    }
    let (tx, rx) = mpsc::channel::<Ev>();
    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::with_capacity(256 * 1024)));
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdout"))?;
    let tx_reader = tx.clone();
    let captured_reader = captured.clone();
    let reader_handle = std::thread::spawn(move || {
        let panic_markers: &[&[u8]] = &[
            b"*** KERNEL PANIC ***",
            b"panicked at",
            b"double fault",
            b"general protection",
            b"kernel page fault",
            b"unsafe precondition",
        ];
        let mut line: Vec<u8> = Vec::with_capacity(256);
        let mut stdout = stdout;
        let mut buf = [0u8; 256];
        let mut out = std::io::stdout();
        loop {
            let n = match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let _ = out.write_all(&buf[..n]);
            let _ = out.flush();
            if let Ok(mut g) = captured_reader.lock() {
                g.extend_from_slice(&buf[..n]);
            }
            for &b in &buf[..n] {
                if b == b'\n' {
                    for m in panic_markers {
                        if line.windows(m.len()).any(|w| w == *m) {
                            let _ = tx_reader
                                .send(Ev::Panic(String::from_utf8_lossy(&line).into_owned()));
                        }
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
        let _ = tx_reader.send(Ev::Eof);
    });

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("qemu child has no stdin"))?;

    // Scan `captured[from..]` for `needle`; when `term`, require the
    // byte after the match to be CR/LF (mirrors the single-command
    // detector — distinguishes a real reply from a bare echo). Returns
    // the absolute index just past the terminator/needle.
    let scan = |from: usize, needle: &[u8], term: bool| -> Option<usize> {
        let g = captured.lock().ok()?;
        if g.len() <= from {
            return None;
        }
        let tail = &g[from..];
        let mut idx = 0usize;
        while idx + needle.len() <= tail.len() {
            if &tail[idx..idx + needle.len()] == needle {
                if !term {
                    return Some(from + idx + needle.len());
                }
                if idx + needle.len() < tail.len() {
                    let next = tail[idx + needle.len()];
                    if next == b'\r' || next == b'\n' {
                        return Some(from + idx + needle.len());
                    }
                }
            }
            idx += 1;
        }
        None
    };

    enum Wait {
        Found(usize),
        TimedOut,
        Died(String),
    }
    // Poll the buffer for `needle` from `from`, draining panic/EOF.
    let wait_for = |from: usize, needle: &[u8], term: bool, timeout: Duration| -> Wait {
        let start = std::time::Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(Ev::Panic(p)) => {
                    if let Some(end) = scan(from, needle, term) {
                        return Wait::Found(end);
                    }
                    return Wait::Died(format!("kernel panic — '{p}'"));
                }
                Ok(Ev::Eof) => {
                    if let Some(end) = scan(from, needle, term) {
                        return Wait::Found(end);
                    }
                    return Wait::Died("QEMU stdout EOF".into());
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {}
            }
            if let Some(end) = scan(from, needle, term) {
                return Wait::Found(end);
            }
            if start.elapsed() >= timeout {
                return Wait::TimedOut;
            }
        }
    };

    let prompt_to = Duration::from_secs(prompt_secs);
    let echo_to = Duration::from_secs(echo_secs);
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut failed_cases: Vec<(String, String)> = Vec::new();
    let mut cursor = 0usize; // buffer position consumed so far

    // Log in first: getty shows "NARF login:" then "Password:" before the
    // shell starts. Credentials are seeded in /etc/passwd (root / narf).
    for (needle, reply) in [
        (&b"login: "[..], &b"root\n"[..]),
        (&b"Password: "[..], &b"narf\n"[..]),
    ] {
        match wait_for(cursor, needle, false, prompt_to) {
            Wait::Found(end) => cursor = end,
            Wait::TimedOut => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!("cargo narf smoke musl-demo: did not see login prompt within {prompt_secs}s");
            }
            Wait::Died(why) => {
                let _ = child.kill();
                let status = child.wait().ok();
                let _ = reader_handle.join();
                bail!(
                    "cargo narf smoke musl-demo: {why} before login prompt ({})",
                    status
                        .map(|status| status.to_string())
                        .unwrap_or_else(|| "QEMU status unavailable".into())
                );
            }
        }
        // QEMU's emulated USB keyboard enumerates just after getty prints the
        // login prompt. Do not type credentials while that late init path is
        // still producing console traffic: password input is intentionally
        // not echoed, so it cannot use the per-byte acknowledgement protocol
        // below. The musl-demo machine always has this keyboard; keep the
        // bounded fallback for alternate local QEMU configurations.
        if needle == b"login: " {
            if let Wait::Found(end) = wait_for(
                cursor,
                b"usb-hid: kbd attached",
                false,
                Duration::from_secs(10),
            ) {
                cursor = end;
            }
        }
        for &b in reply {
            if stdin.write_all(&[b]).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                bail!("cargo narf smoke musl-demo: stdin write failed during login");
            }
            let _ = stdin.flush();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // Initial prompt.
    match wait_for(cursor, b"narf> ", false, prompt_to) {
        Wait::Found(end) => cursor = end,
        Wait::TimedOut => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader_handle.join();
            bail!("cargo narf smoke musl-demo: did not see `narf> ` prompt within {prompt_secs}s");
        }
        Wait::Died(why) => {
            let _ = child.kill();
            let status = child.wait().ok();
            let _ = reader_handle.join();
            bail!(
                "cargo narf smoke musl-demo: {why} before first prompt ({})",
                status
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "QEMU status unavailable".into())
            );
        }
    }
    // Late-boot log noise (USB-HID enumeration) can interleave with
    // the first keystrokes; let it settle once.
    std::thread::sleep(Duration::from_millis(750));

    let mut aborted: Option<String> = None;
    for (i, (cmdline, expect)) in cases.iter().enumerate() {
        eprintln!(
            "\n=== musl-demo [{}/{}]: cmd=`{}` expect=`{}` ===",
            i + 1,
            cases.len(),
            cmdline,
            expect
        );
        let pre = captured.lock().map(|g| g.len()).unwrap_or(cursor);
        // Flow-control command entry through the shell's echoed line editor.
        // Keep at most one unacknowledged byte in the serial/input-ring path:
        // loaded TCG runners previously transposed adjacent bytes here
        // (`sendfile_smoke` arrived as `sendfile_smkoe`). Waiting for each
        // byte's echo adapts to guest load and proves ordered consumption.
        let mut wrote = true;
        let mut type_error = "stdin write failed";
        let mut echo_cursor = pre;
        for &b in cmdline.as_bytes() {
            if stdin.write_all(&[b]).is_err() {
                wrote = false;
                break;
            }
            let _ = stdin.flush();
            match wait_for(echo_cursor, core::slice::from_ref(&b), false, prompt_to) {
                Wait::Found(end) => echo_cursor = end,
                Wait::TimedOut | Wait::Died(_) => {
                    wrote = false;
                    type_error = "serial echo acknowledgement failed";
                    break;
                }
            }
        }
        if wrote {
            wrote = stdin.write_all(b"\n").is_ok();
            let _ = stdin.flush();
        }
        if !wrote {
            aborted = Some(type_error.into());
            failed += 1;
            failed_cases.push((cmdline.to_string(), expect.to_string()));
            break;
        }

        // A program that fails says so and exits. Waiting the whole
        // `echo_to` for it, in CI half of the job's time limit, kept the
        // cases after the second failure from running at all. One that hangs
        // gets all of it.
        let started = std::time::Instant::now();
        let mut progress = DemoProgress::new(pre);
        let mut ended = false;
        let reply = loop {
            match wait_for(pre, expect.as_bytes(), true, Duration::from_millis(500)) {
                Wait::TimedOut => {}
                done => break done,
            }
            let len = captured.lock().map(|g| g.len()).unwrap_or(pre);
            let prompt_is_back = scan(pre, b"narf> ", false).is_some();
            ended = progress.ended(len, prompt_is_back, started.elapsed());
            if ended || started.elapsed() >= echo_to {
                break Wait::TimedOut;
            }
        };
        let hangs = matches!(reply, Wait::TimedOut) && !ended;
        match reply {
            Wait::Found(_) => {
                passed += 1;
                println!("cargo narf smoke musl-demo: ok — `{cmdline}` saw `{expect}`");
            }
            Wait::TimedOut => {
                failed += 1;
                failed_cases.push((cmdline.to_string(), expect.to_string()));
                if ended {
                    eprintln!("musl-demo: `{cmdline}` failed: it ended without `{expect}`");
                } else {
                    eprintln!(
                        "musl-demo: `{cmdline}` failed: did not see `{expect}` within {echo_secs}s"
                    );
                }
            }
            Wait::Died(why) => {
                failed += 1;
                failed_cases.push((cmdline.to_string(), expect.to_string()));
                eprintln!("musl-demo: `{cmdline}` failed: {why}");
                aborted = Some(why);
                break;
            }
        }

        // Wait for the shell to return to a prompt before typing the
        // next command. Anchor the search at the PRE-type position,
        // not the token match: a forking builtin like `busybox sh -c`
        // re-prompts asynchronously and prints `narf> ` BEFORE its
        // child's output, so the next prompt can land on either side
        // of the token. From `pre` (just after the previous prompt)
        // the first `narf> ` is unambiguously this command's prompt.
        // A program that used up its time without giving it back hangs: a
        // second long wait would not change that.
        let prompt_wait = if hangs {
            prompt_to.min(DEMO_QUIET)
        } else {
            prompt_to
        };
        match wait_for(pre, b"narf> ", false, prompt_wait) {
            Wait::Found(end) => cursor = end,
            Wait::TimedOut => {
                aborted = Some(format!(
                    "shell did not return to a prompt within {}s after `{cmdline}`",
                    prompt_wait.as_secs()
                ));
                break;
            }
            Wait::Died(why) => {
                aborted = Some(why);
                break;
            }
        }
        let _ = cursor;
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();

    if let Some(why) = aborted {
        // Count the commands that never got a chance to run as failed, and
        // record them so the caller can retry them in a fresh boot.
        let ran = passed + failed;
        let remaining = cases.len().saturating_sub(ran);
        failed += remaining;
        for (cmdline, expect) in &cases[ran..] {
            failed_cases.push((cmdline.to_string(), expect.to_string()));
        }
        eprintln!(
            "musl-demo: aborted after {ran}/{} commands — {why} ({remaining} not run, counted failed)",
            cases.len()
        );
    }

    Ok((passed, failed, failed_cases))
}

/// Produce a Limine-bootable UEFI ISO at
/// `target/narf-<arch>.iso`. The ISO chainloads the kernel via the
/// multiboot2 protocol, so the same ELF that QEMU `-kernel` boots
/// (PVH) also boots from this ISO under OVMF / real UEFI firmware.
///
/// External dependencies discovered at runtime:
///   - `xorriso` on `$PATH` — produces the El-Torito ISO.
///   - Limine support files (`BOOTX64.EFI` for UEFI, `limine-bios.sys`
///     + `limine-bios-cd.bin` for the legacy BIOS path) found at
/// Append `feature` to a comma-separated feature list if it isn't
/// already present. Avoids the duplicate-feature warnings from
/// downstream cargo calls when the user supplies an overlapping
/// `--features` arg.
fn ensure_feature(features: &mut String, feature: &str) {
    if features.is_empty() {
        features.push_str(feature);
        return;
    }
    if features.split(',').any(|f| f.trim() == feature) {
        return;
    }
    features.push(',');
    features.push_str(feature);
}

fn validate_test_subsystems(subsystems: &str) -> Result<()> {
    let parts: Vec<&str> = subsystems
        .split(',')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty()
        || parts.iter().any(|part| {
            !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.".contains(&byte))
        })
    {
        bail!("--subsystem parts must contain only letters, digits, '/', '_', '-', or '.'");
    }
    Ok(())
}

/// Remove features whose contract is to select the in-kernel test runner.
/// `cargo narf test test` reuses the caller's feature list for its second, production
/// boot-smoke phase, where retaining any of these would transitively re-enable
/// `kernel-test` and make the kernel run tests instead of real init.
fn without_kernel_test_features(features: &str) -> String {
    features
        .split(',')
        .map(str::trim)
        .filter(|feature| {
            !feature.is_empty()
                && !matches!(
                    *feature,
                    "kernel-test"
                        | "user-mode-e2e"
                        | "user-mode-testbin"
                        | "narf-libc-validate"
                        | "narf-modules/firmware-test"
                )
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod kernel_test_feature_tests {
    use super::{
        legacy_qemu_netdev_from, validate_test_subsystems, without_kernel_test_features, Cli,
        TestCmd, TopCommand, VIRTIO_MODETEST_CASE,
    };
    use clap::Parser;

    #[test]
    fn boot_smoke_drops_direct_and_transitive_kernel_test_features() {
        assert_eq!(
            without_kernel_test_features(
                "mte,user-mode-e2e,kernel-test,user-mode-testbin,narf-libc-validate,narf-modules/firmware-test,boot-init"
            ),
            "mte,boot-init"
        );
        assert_eq!(
            without_kernel_test_features("mte, boot-init"),
            "mte,boot-init"
        );
    }

    #[test]
    fn kernel_test_only_is_opt_in() {
        let cli = Cli::try_parse_from(["cargo-narf", "test", "test"])
            .expect("default test CLI must parse");
        let TopCommand::Test(TestCmd::Test(args)) = cli.command else {
            panic!("test subcommand parsed as another variant");
        };
        assert!(!args.kernel_tests_only);

        let cli = Cli::try_parse_from(["cargo-narf", "test", "test", "--kernel-tests-only"])
            .expect("kernel-tests-only CLI must parse");
        let TopCommand::Test(TestCmd::Test(args)) = cli.command else {
            panic!("test subcommand parsed as another variant");
        };
        assert!(args.kernel_tests_only);
        assert!(args.prebuilt.is_none());

        let cli = Cli::try_parse_from([
            "cargo-narf",
            "test",
            "test",
            "--kernel-tests-only",
            "--split",
            "--prebuilt",
            "prebuilt/narf-frame",
        ])
        .expect("prebuilt test CLI must parse");
        let TopCommand::Test(TestCmd::Test(args)) = cli.command else {
            panic!("test subcommand parsed as another variant");
        };
        assert_eq!(
            args.prebuilt.as_deref(),
            Some(std::path::Path::new("prebuilt/narf-frame"))
        );
    }

    #[test]
    fn legacy_netdev_prefers_tap_and_preserves_slirp_fallbacks() {
        assert_eq!(
            legacy_qemu_netdev_from(Some("narf-e1k-tap"), Some("tcp::17777-:7777")),
            "tap,id=n1,ifname=narf-e1k-tap,script=no,downscript=no"
        );
        assert_eq!(
            legacy_qemu_netdev_from(None, Some("tcp::17777-:7777")),
            "user,id=n1,hostfwd=tcp::17777-:7777"
        );
        assert_eq!(legacy_qemu_netdev_from(None, None), "user,id=n1");
    }

    #[test]
    fn audio_controllers_have_independent_qemu_backends() {
        use super::{Arch, GpuBackend, HwProfile};
        use std::collections::BTreeSet;
        // aarch64 `qemu_args` reads the kernel ELF's PT_LOAD/BSS extents
        // to place the DTB above it, so the fake "kernel" path no longer
        // suffices: hand it a real minimal ELF fixture instead (the
        // x86_64 arm never opens the file, so the same path works there).
        let (_kernel_temp, kernel) =
            crate::dev::aarch64_initrd::tests::write_minimal_kernel_elf(&[(0x4008_0000, 0x1000)]);
        for arch in [Arch::X86_64, Arch::Aarch64] {
            for profile in [
                HwProfile::Full,
                HwProfile::VirtioOnly,
                HwProfile::LegacyOnly,
                HwProfile::Minimal,
            ] {
                let args = arch
                    .qemu_args(&kernel, "none", profile, GpuBackend::Virtio2d, "")
                    .unwrap();
                let backends: Vec<_> = args
                    .windows(2)
                    .filter(|w| w[0] == "-audiodev")
                    .filter_map(|w| w[1].split(',').find_map(|p| p.strip_prefix("id=")))
                    .collect();
                assert_eq!(
                    backends.len(),
                    backends.iter().collect::<BTreeSet<_>>().len(),
                    "duplicate audio backend IDs"
                );
                let voices: Vec<_> = args
                    .windows(2)
                    .filter(|w| w[0] == "-device")
                    .filter_map(|w| w[1].split(',').find_map(|p| p.strip_prefix("audiodev=")))
                    .collect();
                assert!(
                    voices.iter().all(|v| backends.contains(v)),
                    "audio device references a missing backend"
                );
                assert_eq!(
                    voices.len(),
                    voices.iter().collect::<BTreeSet<_>>().len(),
                    "independent controllers must not share a mixer"
                );
                if matches!(arch, Arch::X86_64) && matches!(profile, HwProfile::Full) {
                    assert_eq!(
                        voices.len(),
                        2,
                        "full x86 fixture must test HDA and VirtIO together"
                    );
                }
            }
        }
    }

    #[test]
    fn graphical_virtio_gpu_disables_default_vga_when_it_owns_the_display() {
        use super::{Arch, GpuBackend, HwProfile};

        for profile in [HwProfile::Full, HwProfile::VirtioOnly] {
            let args = Arch::X86_64
                .qemu_args(
                    std::path::Path::new("kernel"),
                    "gtk,gl=on",
                    profile,
                    GpuBackend::Virgl,
                    "",
                )
                .unwrap();
            assert!(
                args.windows(2).any(|pair| pair == ["-vga", "none"]),
                "{profile:?} VirGL fixture must not expose QEMU's default Bochs VGA"
            );
        }

        for profile in [HwProfile::LegacyOnly, HwProfile::Minimal] {
            let args = Arch::X86_64
                .qemu_args(
                    std::path::Path::new("kernel"),
                    "gtk,gl=on",
                    profile,
                    GpuBackend::Virgl,
                    "",
                )
                .unwrap();
            assert!(
                !args.windows(2).any(|pair| pair == ["-vga", "none"]),
                "{profile:?} has no virtio GPU to own the display"
            );
        }

        let graphical_2d = Arch::X86_64
            .qemu_args(
                std::path::Path::new("kernel"),
                "gtk",
                HwProfile::VirtioOnly,
                GpuBackend::Virtio2d,
                "",
            )
            .unwrap();
        assert!(
            graphical_2d.windows(2).any(|pair| pair == ["-vga", "none"]),
            "graphical virtio-only 2D fixtures must scan out virtio-gpu, not default VGA"
        );

        let headless_2d = Arch::X86_64
            .qemu_args(
                std::path::Path::new("kernel"),
                "none",
                HwProfile::VirtioOnly,
                GpuBackend::Virtio2d,
                "",
            )
            .unwrap();
        assert!(
            !headless_2d.windows(2).any(|pair| pair == ["-vga", "none"]),
            "headless 2D fixtures do not need to alter legacy display coverage"
        );

        let full_2d = Arch::X86_64
            .qemu_args(
                std::path::Path::new("kernel"),
                "gtk",
                HwProfile::Full,
                GpuBackend::Virtio2d,
                "",
            )
            .unwrap();
        assert!(
            !full_2d.windows(2).any(|pair| pair == ["-vga", "none"]),
            "full 2D fixtures retain their explicit legacy display coverage"
        );
    }

    #[test]
    fn modetest_regression_targets_virtio_scanout() {
        assert_eq!(
            VIRTIO_MODETEST_CASE,
            ("modetest -M virtio_gpu", "(1280x800)"),
            "the dual-GPU fixture must not select Bochs while asserting the VirtIO mode"
        );
    }

    #[test]
    fn subsystem_filter_validation_covers_lists_and_metacharacters() {
        assert!(validate_test_subsystems("userspace,net/ipv6,memory/kaslr.foo-bar").is_ok());
        assert!(validate_test_subsystems("").is_err());
        assert!(validate_test_subsystems(",,").is_err());
        assert!(validate_test_subsystems("userspace net").is_err());
        assert!(validate_test_subsystems("userspace=all").is_err());
    }
}

/// Recursively walk `fw_dir` collecting every regular file. Returns a
/// pair of entry lists:
///
/// - `initramfs`: `(cpio_name, bytes)` pairs where `cpio_name =
///   "firmware/<rel>"` for blobs whose `<rel>` path matches at least
///   one glob in `initramfs_globs`. These go into the CPIO archive
///   so the kernel's `firmware-scan-initramfs` initcall registers
///   them before root mounts.
///
/// - `rootfs`: `(rel, bytes)` pairs for everything else. The caller
///   copies these to `<root-staging>/lib/firmware/<rel>` so
///   `firmware-scan-rootfs` registers them after `root-mount-auto`.
///
/// Linux convention (linux/init/initramfs.c + linux/drivers/base/
/// firmware_loader/main.c::fw_get_filesystem_firmware): only blobs
/// needed BEFORE root mounts (CPU microcode, early-FB GPU firmware,
/// storage-controller quirk blobs) go in the initramfs. Everything
/// else lives on the root partition at /lib/firmware/.
///
/// Default (empty `initramfs_globs`): zero firmware in initramfs;
/// all firmware goes to rootfs. Keeps the initramfs small enough for
/// Limine's multiboot2 module allocator (< 20 MiB without firmware
/// vs. 1.7 GiB with a full linux-firmware import).
///
/// Empty result is fine — a build with no firmware just skips the
/// scan + ships the same init+shell-only CPIO as before.
fn collect_firmware_blobs(
    fw_dir: &Path,
    initramfs_globs: &[String],
) -> Result<(Vec<(String, Vec<u8>)>, Vec<(String, Vec<u8>)>)> {
    if !fw_dir.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut initramfs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut rootfs: Vec<(String, Vec<u8>)> = Vec::new();

    let mut stack: Vec<PathBuf> = vec![fw_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).with_context(|| format!("read_dir {}", dir.display()))?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let rel = path.strip_prefix(fw_dir).with_context(|| {
                format!("strip_prefix {} vs {}", path.display(), fw_dir.display())
            })?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| anyhow!("firmware path {} not valid UTF-8", path.display()))?
                .replace('\\', "/");
            let bytes = std::fs::read(&path)
                .with_context(|| format!("reading firmware blob {}", path.display()))?;
            // Match against initramfs globs. A glob is matched against
            // the rel-path (e.g. "amd-ucode/microcode_amd.bin") using
            // simple wildcard expansion: `*` matches any sequence of
            // characters that doesn't cross a `/` boundary, `**` is
            // not supported (use `amdgpu/*` for a whole subdirectory).
            let in_initramfs = initramfs_globs
                .iter()
                .any(|glob| glob_match(glob, &rel_str));
            if in_initramfs {
                let cpio_name = format!("firmware/{}", rel_str);
                initramfs.push((cpio_name, bytes));
            } else {
                rootfs.push((rel_str, bytes));
            }
        }
    }
    // Stable order for reproducibility.
    initramfs.sort_by(|a, b| a.0.cmp(&b.0));
    rootfs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((initramfs, rootfs))
}

/// Simple single-level glob matcher. Supports `*` (matches any
/// characters except `/`) within a path component. Does NOT support
/// `?` or `[...]` — firmware path globs don't need them.
///
/// Examples:
///   glob_match("amd-ucode/*",        "amd-ucode/microcode_amd.bin") → true
///   glob_match("intel-ucode/*",      "amd-ucode/microcode_amd.bin") → false
///   glob_match("amdgpu/raven_*.bin", "amdgpu/raven_dmcu.bin")       → true
///   glob_match("amdgpu/*",           "amdgpu/sub/blob.bin")         → false
fn glob_match(glob: &str, path: &str) -> bool {
    // Split both into `/`-separated segments and match segment by segment.
    let g_segs: Vec<&str> = glob.split('/').collect();
    let p_segs: Vec<&str> = path.split('/').collect();
    if g_segs.len() != p_segs.len() {
        return false;
    }
    g_segs.iter().zip(p_segs.iter()).all(|(g, p)| {
        // Each segment is matched with `*` as a wildcard.
        segment_match(g, p)
    })
}

fn segment_match(glob: &str, text: &str) -> bool {
    // Recursive: consume one glob char at a time.
    if glob.is_empty() {
        return text.is_empty();
    }
    if glob == "*" {
        // Remaining glob is just `*` — matches anything (including empty).
        return true;
    }
    let mut gi = glob.chars();
    let first = gi.next().unwrap();
    if first != '*' {
        // Literal char: must match.
        let mut pi = text.chars();
        match pi.next() {
            Some(c) if c == first => segment_match(gi.as_str(), pi.as_str()),
            _ => false,
        }
    } else {
        // `*` at start of glob segment: try matching 0..=N text chars.
        let rest_glob = gi.as_str();
        let mut t = text;
        loop {
            if segment_match(rest_glob, t) {
                return true;
            }
            if t.is_empty() {
                return false;
            }
            // Advance one character in text.
            let mut ci = t.chars();
            ci.next();
            t = ci.as_str();
        }
    }
}

/// Wrap raw payload bytes with the NARF unsigned trailer. Pure
/// function — same trailer logic as `pack_firmware_cmd` but
/// callable from the bulk-import path without going through file
/// I/O for each blob.
fn wrap_firmware_trailer(payload: &[u8], version: Option<&str>) -> Vec<u8> {
    let mut metadata: Vec<u8> = Vec::new();
    if let Some(ver) = version {
        let bytes = ver.as_bytes();
        // Per signature::decode the metadata len byte is u8 (max
        // 255). Anything longer gets silently truncated for the
        // bulk-import path. Explicit pack-firmware versions are validated
        // before reaching this helper; bulk imports supply no version.
        let n = bytes.len().min(255);
        metadata.push(0x01); // TLV tag: ASCII version
        metadata.push(n as u8);
        metadata.extend_from_slice(&bytes[..n]);
    }
    let mut blob = Vec::with_capacity(payload.len() + 104 + metadata.len());
    blob.extend_from_slice(payload);
    blob.extend_from_slice(&[0u8; 64]); // unsigned sig sentinel
    blob.extend_from_slice(&[0u8; 32]); // unsigned signer fingerprint
    blob.extend_from_slice(&metadata);
    blob.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
    blob.extend_from_slice(b"NRFW");
    blob
}

fn attach_firmware_signature(
    blob: &mut [u8],
    payload_len: usize,
    signature: &[u8; 64],
    public_key: &[u8; 32],
) -> Result<()> {
    use sha2::Digest;
    if blob.len() < 104 || payload_len > blob.len() - 104 {
        bail!("firmware trailer is truncated");
    }
    let digest = blake3::hash(&blob[..payload_len]);
    let key = ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .map_err(|_| anyhow!("invalid Ed25519 public key"))?;
    key.verify_strict(
        digest.as_bytes(),
        &ed25519_dalek::Signature::from_bytes(signature),
    )
    .map_err(|_| anyhow!("detached firmware signature does not match payload and public key"))?;
    blob[payload_len..payload_len + 64].copy_from_slice(signature);
    blob[payload_len + 64..payload_len + 96].copy_from_slice(&sha2::Sha256::digest(public_key));
    Ok(())
}

#[cfg(test)]
mod serial_progress_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn capture_stamps_output_and_flags_split_panic_markers() {
        // A marker split across two reads must still be seen.
        struct Chunks(Vec<&'static [u8]>);
        impl Read for Chunks {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let chunk = self.0.remove(0);
                out[..chunk.len()].copy_from_slice(chunk);
                Ok(chunk.len())
            }
        }
        let progress = std::sync::Arc::new(SerialProgress::default());
        let started = std::time::Instant::now();
        let quiet = capture_serial_stream(
            Chunks(vec![b"  [ OK ] a / one\n", b"  [ OK ] a / two\n"]),
            None,
            false,
            Some((progress.clone(), started)),
        );
        assert!(!progress.panicked.load(Ordering::Acquire));
        assert_eq!(last_serial_line(&quiet), "[ OK ] a / two");
        let loud = capture_serial_stream(
            Chunks(vec![
                b"  [ OK ] a / one\n*** KERNEL PA",
                b"NIC *** at x\n\n",
            ]),
            None,
            false,
            Some((progress.clone(), started)),
        );
        assert!(progress.panicked.load(Ordering::Acquire));
        assert_eq!(last_serial_line(&loud), "*** KERNEL PANIC *** at x");
        assert_eq!(last_serial_line(b""), "<no serial output>");
        // An overflow that a test wants is no end, and one after it is.
        let wanted: [&'static [u8]; 3] = [
            b"*** kernel stack overflow (double fault) ***\n",
            b"  (expected by a ker",
            b"nel test: retiring the task)\n  [ OK ] a / three\n",
        ];
        let capture = |chunks: &[&'static [u8]]| {
            let progress = std::sync::Arc::new(SerialProgress::default());
            let shared = Some((progress.clone(), started));
            capture_serial_stream(Chunks(chunks.to_vec()), None, false, shared);
            progress.panicked.load(Ordering::Acquire)
        };
        assert!(capture(&wanted[..1]));
        assert!(!capture(&wanted));
        assert!(capture(&[
            wanted[0],
            wanted[1],
            wanted[2],
            b"panicked at x\n"
        ]));
        let whole: &'static [u8] = wanted.concat().leak();
        assert!(!capture(&[whole]));
    }
}

#[cfg(test)]
mod firmware_pack_tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn detached_signature_authenticates_exact_payload() {
        // Test-only deterministic key, never a deployment trust root.
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let public = key.verifying_key().to_bytes();
        let payload = b"firmware packing test";
        let signature = key.sign(blake3::hash(payload).as_bytes()).to_bytes();
        let mut blob = wrap_firmware_trailer(payload, Some("test"));
        attach_firmware_signature(&mut blob, payload.len(), &signature, &public).unwrap();
        assert_eq!(&blob[payload.len()..payload.len() + 64], &signature);
        assert_eq!(&blob[blob.len() - 4..], b"NRFW");
        blob[0] ^= 1;
        assert!(attach_firmware_signature(&mut blob, payload.len(), &signature, &public).is_err());
        assert!(
            attach_firmware_signature(&mut blob, payload.len(), &signature, &[0x13; 32]).is_err()
        );
    }
}

/// Resolve transport compression and the registry's Intel directory prefix.
/// Linux commonly installs Intel firmware flat; NARF requests iwlwifi/<name>.
fn firmware_import_key(relative: &Path) -> PathBuf {
    let key = if relative.extension().is_some_and(|ext| ext == "zst") {
        relative.with_extension("")
    } else {
        relative.to_path_buf()
    };
    let flat = key
        .parent()
        .is_some_and(|parent| parent.as_os_str().is_empty());
    let intel = key
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.starts_with("iwlwifi-") && (name.ends_with(".ucode") || name.ends_with(".pnvm"))
        });
    if flat && intel {
        Path::new("iwlwifi").join(key)
    } else {
        key
    }
}

/// Shared audit/import precedence. A canonical path wins over Intel's flat
/// Linux aliases, and a raw source wins over its compressed sibling.
fn firmware_source_candidates(key: &Path) -> Vec<PathBuf> {
    fn compressed(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(".zst");
        PathBuf::from(name)
    }
    let mut candidates = vec![key.to_path_buf(), compressed(key)];
    if key.parent() == Some(Path::new("iwlwifi")) {
        if let Some(name) = key.file_name().and_then(|name| name.to_str()) {
            if name.starts_with("iwlwifi-") && (name.ends_with(".ucode") || name.ends_with(".pnvm"))
            {
                let flat = PathBuf::from(name);
                let flat_compressed = compressed(&flat);
                candidates.extend([flat, flat_compressed]);
            }
        }
    }
    candidates
}

/// Existence is lexical: a dangling or otherwise invalid primary source
/// must be diagnosed, rather than silently replaced by lower-priority bytes.
fn firmware_preferred_source(root: &Path, key: &Path) -> Result<Option<PathBuf>> {
    for candidate in firmware_source_candidates(key) {
        let path = root.join(candidate);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return Ok(Some(path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("checking {}", path.display()))
            }
        }
    }
    Ok(None)
}

/// Board NVRAM is often text. Identify documentation by its basename rather
/// than rejecting every .txt blob, including when the source is compressed.
fn firmware_import_is_blob(key: &Path) -> bool {
    if key.components().any(|part| {
        part.as_os_str()
            .to_str()
            .is_some_and(|name| name.starts_with('.'))
    }) {
        return false;
    }
    let Some(name) = key.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let documentation = [
        "whence",
        "readme",
        "license",
        "licence",
        "copyright",
        "copying",
    ]
    .iter()
    .any(|prefix| {
        name == *prefix
            || name
                .strip_prefix(*prefix)
                .is_some_and(|suffix| suffix.starts_with(['.', '-', '_']))
    });
    !documentation && !name.ends_with(".md") && !name.ends_with(".rst") && !name.ends_with(".cfg")
}

fn firmware_import_vendor_matches(relative: &Path, key: &Path, prefix: &Path) -> bool {
    relative.starts_with(prefix) || key.starts_with(prefix)
}

/// Keep aliases under their requested name, but read only regular files
/// contained by the already-canonicalized source root. Directory aliases are
/// never traversed by the importer.
fn firmware_import_source(root: &Path, path: &Path) -> Result<PathBuf> {
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolving {}", path.display()))?;
    if !resolved.starts_with(root) {
        bail!(
            "firmware alias {} escapes source root {}",
            path.display(),
            root.display()
        );
    }
    if !resolved.is_file() {
        bail!("firmware source {} is not a regular file", path.display());
    }
    Ok(resolved)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirmwarePayloadError {
    Empty,
    TooLarge,
}
impl std::fmt::Display for FirmwarePayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("firmware payload is empty"),
            Self::TooLarge => f.write_str("firmware payload exceeds configured size limit"),
        }
    }
}
impl std::error::Error for FirmwarePayloadError {}

fn read_firmware_payload_bounded(reader: impl Read, max_payload_bytes: u64) -> Result<Vec<u8>> {
    let read_limit = max_payload_bytes
        .checked_add(1)
        .context("firmware payload limit is too large")?;
    let mut payload = Vec::new();
    reader.take(read_limit).read_to_end(&mut payload)?;
    if payload.len() as u64 > max_payload_bytes {
        return Err(FirmwarePayloadError::TooLarge.into());
    }
    if payload.is_empty() {
        return Err(FirmwarePayloadError::Empty.into());
    }
    Ok(payload)
}

/// Bound memory by limiting the decoded stream before reading into a Vec.
/// The extra byte distinguishes an exact fit from a payload that is too big.
fn read_firmware_payload(path: &Path, max_payload_bytes: u64) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let payload = if path.extension().is_some_and(|ext| ext == "zst") {
        let mut decoder = zstd::stream::read::Decoder::new(file)
            .with_context(|| format!("decoding {}", path.display()))?;
        // Bound decoder state as well as decoded output. Registry images use
        // a 16MiB profile; hostile frame headers must not request a huge window.
        decoder
            .window_log_max(24)
            .with_context(|| format!("limiting zstd window for {}", path.display()))?;
        read_firmware_payload_bounded(decoder, max_payload_bytes)
    } else {
        read_firmware_payload_bounded(file, max_payload_bytes)
    };
    payload.with_context(|| format!("reading firmware payload {}", path.display()))
}

#[cfg(test)]
mod firmware_import_tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "narf-firmware-import-{}-{stamp}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn board_text_survives_and_compressed_documentation_is_filtered() {
        for name in [
            "brcm/brcmfmac43430-sdio.raspberrypi,3-model-b.txt",
            "brcm/brcmfmac43430-sdio.raspberrypi,3-model-b.txt.zst",
            "brcm/board-LICENSE-tag.bin",
            "board-README-tag/firmware.bin",
        ] {
            assert!(
                firmware_import_is_blob(&firmware_import_key(Path::new(name))),
                "{name}"
            );
        }
        for name in [
            "brcm/README",
            "brcm/README.txt.zst",
            "LICENCE.broadcom_bcm43xx.zst",
            "rtw89/LICENSE.txt",
            "WHENCE.zst",
            "copyright",
            ".git/config",
            "brcm/.cache/blob.bin",
            "brcm/notes.md.zst",
        ] {
            assert!(
                !firmware_import_is_blob(&firmware_import_key(Path::new(name))),
                "{name}"
            );
        }
    }

    #[test]
    fn intel_flat_aliases_have_canonical_keys_and_vendor_matching() {
        for (name, expected) in [
            (
                "iwlwifi-so-a0-gf-a0-89.ucode",
                "iwlwifi/iwlwifi-so-a0-gf-a0-89.ucode",
            ),
            (
                "iwlwifi-so-a0-gf-a0.pnvm.zst",
                "iwlwifi/iwlwifi-so-a0-gf-a0.pnvm",
            ),
            (
                "iwlwifi/iwlwifi-so-a0-gf-a0.pnvm",
                "iwlwifi/iwlwifi-so-a0-gf-a0.pnvm",
            ),
        ] {
            let relative = Path::new(name);
            let key = firmware_import_key(relative);
            assert_eq!(key, Path::new(expected));
            assert!(firmware_import_vendor_matches(
                relative,
                &key,
                Path::new("iwlwifi")
            ));
            assert!(!firmware_import_vendor_matches(
                relative,
                &key,
                Path::new("iwl")
            ));
            assert!(!firmware_import_vendor_matches(
                relative,
                &key,
                Path::new("amdgpu")
            ));
        }
        assert_eq!(
            firmware_import_key(Path::new("iwlwifi-notes.bin")),
            Path::new("iwlwifi-notes.bin")
        );
        assert_eq!(
            firmware_import_key(Path::new("amdgpu/phoenix.bin.zst")),
            Path::new("amdgpu/phoenix.bin")
        );
    }

    #[test]
    fn source_candidates_prioritize_canonical_raw_and_limit_intel_aliases() {
        for name in ["iwlwifi-so-a0-gf-a0-89.ucode", "iwlwifi-so-a0-gf-a0.pnvm"] {
            assert_eq!(
                firmware_source_candidates(&Path::new("iwlwifi").join(name)),
                [
                    format!("iwlwifi/{name}"),
                    format!("iwlwifi/{name}.zst"),
                    name.to_owned(),
                    format!("{name}.zst")
                ]
                .map(PathBuf::from)
            );
        }
        for key in [
            "brcm/firmware.bin",
            "iwlwifi/notes.bin",
            "other/iwlwifi-test.ucode",
            "iwlwifi/sub/iwlwifi-test.ucode",
        ] {
            assert_eq!(
                firmware_source_candidates(Path::new(key)),
                [PathBuf::from(key), PathBuf::from(format!("{key}.zst"))]
            );
        }
    }

    #[test]
    fn intel_collision_import_uses_canonical_bytes_even_with_skip_existing() {
        let dir = TestDir::new();
        let source = dir.0.join("source");
        std::fs::create_dir(&source).unwrap();
        // Flat sources are visited before the queued canonical subdirectory,
        // reproducing the previous walk-order-dependent --skip-existing bug.
        let name = "iwlwifi-test-89.ucode";
        std::fs::write(source.join(name), b"flat raw").unwrap();
        std::fs::write(
            source.join(format!("{name}.zst")),
            zstd::stream::encode_all(&b"flat zstd"[..], 1).unwrap(),
        )
        .unwrap();
        std::fs::create_dir(source.join("iwlwifi")).unwrap();
        let canonical = source.join("iwlwifi").join(name);
        std::fs::write(&canonical, b"canonical raw").unwrap();
        std::fs::write(
            canonical.with_extension("ucode.zst"),
            zstd::stream::encode_all(&b"canonical zstd"[..], 1).unwrap(),
        )
        .unwrap();
        for skip_existing in [false, true] {
            let out = dir.0.join(format!("out-raw-{skip_existing}"));
            import_firmware_cmd(&ImportFirmwareArgs {
                source: source.to_string_lossy().into_owned(),
                out: out.to_string_lossy().into_owned(),
                vendor: Some("iwlwifi".into()),
                skip_existing,
                clean: false,
                max_payload_bytes: 128,
            })
            .unwrap();
            assert_eq!(
                std::fs::read(out.join("iwlwifi").join(name)).unwrap(),
                wrap_firmware_trailer(b"canonical raw", None)
            );
        }
        // Missing canonical raw admits canonical compressed, still ahead of
        // both differing flat aliases. Every output starts fresh.
        std::fs::remove_file(&canonical).unwrap();
        for skip_existing in [false, true] {
            let out = dir.0.join(format!("out-zstd-{skip_existing}"));
            import_firmware_cmd(&ImportFirmwareArgs {
                source: source.to_string_lossy().into_owned(),
                out: out.to_string_lossy().into_owned(),
                vendor: Some("iwlwifi".into()),
                skip_existing,
                clean: false,
                max_payload_bytes: 128,
            })
            .unwrap();
            assert_eq!(
                std::fs::read(out.join("iwlwifi").join(name)).unwrap(),
                wrap_firmware_trailer(b"canonical zstd", None)
            );
        }
    }

    #[test]
    fn non_intel_raw_source_wins_over_compressed_collision() {
        let dir = TestDir::new();
        let source = dir.0.join("source");
        std::fs::create_dir_all(source.join("brcm")).unwrap();
        let key = Path::new("brcm/board.txt");
        let compressed = source.join("brcm/board.txt.zst");
        std::fs::write(
            &compressed,
            zstd::stream::encode_all(&b"compressed"[..], 1).unwrap(),
        )
        .unwrap();
        let raw = source.join(key);
        std::fs::write(&raw, b"raw").unwrap();
        assert_eq!(
            firmware_preferred_source(&source, key).unwrap(),
            Some(raw.clone())
        );
        std::fs::remove_file(raw).unwrap();
        assert_eq!(
            firmware_preferred_source(&source, key).unwrap(),
            Some(compressed)
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_primary_stops_import_instead_of_falling_back_to_flat_bytes() {
        let dir = TestDir::new();
        let source = dir.0.join("source");
        std::fs::create_dir_all(source.join("iwlwifi")).unwrap();
        let name = "iwlwifi-test-89.ucode";
        std::fs::write(source.join(name), b"valid lower-priority flat firmware").unwrap();
        let primary = source.join("iwlwifi").join(name);
        std::os::unix::fs::symlink("missing.ucode", &primary).unwrap();
        let key = Path::new("iwlwifi").join(name);
        assert_eq!(
            firmware_preferred_source(&source, &key).unwrap(),
            Some(primary.clone())
        );
        let out = dir.0.join("out-dangling");
        import_firmware_cmd(&ImportFirmwareArgs {
            source: source.to_string_lossy().into_owned(),
            out: out.to_string_lossy().into_owned(),
            vendor: Some("iwlwifi".into()),
            skip_existing: true,
            clean: false,
            max_payload_bytes: 128,
        })
        .unwrap();
        assert!(!out.join(&key).exists());

        std::fs::remove_file(&primary).unwrap();
        std::fs::write(
            primary.with_extension("ucode.zst"),
            b"corrupt preferred compressed firmware",
        )
        .unwrap();
        let out = dir.0.join("out-corrupt");
        import_firmware_cmd(&ImportFirmwareArgs {
            source: source.to_string_lossy().into_owned(),
            out: out.to_string_lossy().into_owned(),
            vendor: Some("iwlwifi".into()),
            skip_existing: true,
            clean: false,
            max_payload_bytes: 128,
        })
        .unwrap();
        assert!(!out.join(&key).exists());
    }

    #[test]
    fn bounded_reader_stops_at_limit_plus_one() {
        struct Endless<'a>(&'a std::cell::Cell<usize>);
        impl Read for Endless<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                out.fill(0x5a);
                self.0.set(self.0.get() + out.len());
                Ok(out.len())
            }
        }
        let count = std::cell::Cell::new(0);
        let error = read_firmware_payload_bounded(Endless(&count), 1024).unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&FirmwarePayloadError::TooLarge));
        assert_eq!(count.get(), 1025);
        assert!(read_firmware_payload_bounded(Endless(&count), u64::MAX).is_err());
        assert_eq!(count.get(), 1025);
    }

    #[test]
    fn raw_and_zstd_payloads_enforce_decoded_size_and_reject_empty() {
        let dir = TestDir::new();
        for compressed in [false, true] {
            let path = dir.0.join(if compressed {
                "firmware.bin.zst"
            } else {
                "firmware.bin"
            });
            for (payload, limit) in [(vec![7; 128], 128), (vec![0; 100_000], 1024), (vec![], 128)] {
                let disk = if compressed {
                    zstd::stream::encode_all(payload.as_slice(), 1).unwrap()
                } else {
                    payload.clone()
                };
                std::fs::write(&path, disk).unwrap();
                let result = read_firmware_payload(&path, limit);
                if payload.is_empty() {
                    assert_eq!(
                        result.unwrap_err().downcast_ref(),
                        Some(&FirmwarePayloadError::Empty)
                    );
                } else if payload.len() as u64 > limit {
                    assert_eq!(
                        result.unwrap_err().downcast_ref(),
                        Some(&FirmwarePayloadError::TooLarge)
                    );
                } else {
                    assert_eq!(result.unwrap(), payload);
                }
            }
        }
        let path = dir.0.join("corrupt.bin.zst");
        std::fs::write(&path, b"not zstd firmware").unwrap();
        assert!(read_firmware_payload(&path, 128).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_aliases_are_retained_only_within_the_canonical_source_root() {
        let dir = TestDir::new();
        let source = dir.0.join("source");
        std::fs::create_dir(&source).unwrap();
        let root = source.canonicalize().unwrap();
        let target = root.join("firmware.bin");
        std::fs::write(&target, b"firmware").unwrap();
        let alias = root.join("alias.bin");
        std::os::unix::fs::symlink("firmware.bin", &alias).unwrap();
        assert_eq!(firmware_import_source(&root, &alias).unwrap(), target);
        assert_eq!(
            firmware_import_key(alias.strip_prefix(&root).unwrap()),
            Path::new("alias.bin")
        );
        assert_eq!(
            read_firmware_payload(&firmware_import_source(&root, &alias).unwrap(), 128).unwrap(),
            b"firmware"
        );

        let outside = dir.0.join("outside.bin");
        std::fs::write(&outside, b"outside").unwrap();
        let escaped = root.join("escape.bin");
        std::os::unix::fs::symlink("../outside.bin", &escaped).unwrap();
        assert!(firmware_import_source(&root, &escaped).is_err());
        let sibling = dir.0.join("source-other");
        std::fs::create_dir(&sibling).unwrap();
        std::fs::write(sibling.join("firmware.bin"), b"sibling").unwrap();
        let prefix_escape = root.join("prefix-escape.bin");
        std::os::unix::fs::symlink("../source-other/firmware.bin", &prefix_escape).unwrap();
        assert!(firmware_import_source(&root, &prefix_escape).is_err());
        assert!(firmware_import_source(&root, &root).is_err());
    }
}

/// Bulk-import firmware blobs. Walks the source tree, decompresses
/// any `.zst` entries, wraps each with the NARF trailer, and writes
/// the result under the output directory for `cargo narf build image` staging.
fn import_firmware_cmd(args: &ImportFirmwareArgs) -> Result<()> {
    let source = PathBuf::from(&args.source);
    if !source.is_dir() {
        bail!(
            "source dir {} doesn't exist or isn't a directory",
            source.display()
        );
    }
    let source = source
        .canonicalize()
        .with_context(|| format!("resolving source root {}", source.display()))?;
    let root = workspace_root()?;
    let out_root = root.join(&args.out);

    if args.clean && out_root.exists() {
        std::fs::remove_dir_all(&out_root)
            .with_context(|| format!("removing {}", out_root.display()))?;
        println!("import-firmware: cleaned {}", out_root.display());
    }
    std::fs::create_dir_all(&out_root)
        .with_context(|| format!("creating {}", out_root.display()))?;

    let vendor_prefix: Option<PathBuf> = args.vendor.as_ref().map(PathBuf::from);

    let mut imported: usize = 0;
    let mut skipped_existing: usize = 0;
    let mut skipped_too_big: usize = 0;
    let mut skipped_non_blob: usize = 0;
    let mut skipped_unsafe_alias: usize = 0;
    let mut skipped_source_alias: usize = 0;
    let mut decomp_failed: usize = 0;
    let mut total_payload_bytes: u64 = 0;
    let mut considered = std::collections::BTreeSet::new();

    let mut stack: Vec<PathBuf> = vec![source.clone()];
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).with_context(|| format!("read_dir {}", dir.display()))?;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue, // permission/IO blip on one file shouldn't kill the bulk
            };
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            // Linux firmware links are aliases requested by their own name.
            // Resolve after selecting the preferred source: dangling aliases
            // stop fallback, while directory links fail firmware_import_source
            // and are never traversed.
            if !ft.is_file() && !ft.is_symlink() {
                continue;
            }

            let rel = path.strip_prefix(&source).with_context(|| {
                format!("strip_prefix {} vs {}", path.display(), source.display())
            })?;

            // Vendor filter: only import paths that match the
            // requested prefix (path-component-wise, so `--vendor
            // amdgpu` matches `amdgpu/phoenix_*` but not
            // `amd-ucode/microcode_amd.bin` or stray `amdfoo` blobs).
            // Resolve compression before filtering: board NVRAM .txt is data,
            // while README.txt.zst remains documentation. Intel's flat Linux
            // aliases map to the directory-prefixed keys NARF requests.
            let dest_rel = firmware_import_key(rel);
            if let Some(prefix) = &vendor_prefix {
                if !firmware_import_vendor_matches(rel, &dest_rel, prefix) {
                    continue;
                }
            }

            if !firmware_import_is_blob(&dest_rel) {
                skipped_non_blob += 1;
                continue;
            }

            // Attempt each registry key once, using shared source precedence
            // even when an inferior flat/compressed alias is walked first.
            if !considered.insert(dest_rel.clone()) {
                skipped_source_alias += 1;
                continue;
            }
            let preferred = match firmware_preferred_source(&source, &dest_rel) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(error) => {
                    eprintln!(
                        "import-firmware: skipping {}: {error:#}",
                        dest_rel.display()
                    );
                    skipped_unsafe_alias += 1;
                    continue;
                }
            };
            let dest_path = out_root.join(&dest_rel);

            if args.skip_existing && dest_path.exists() {
                skipped_existing += 1;
                continue;
            }

            let resolved = match firmware_import_source(&source, &preferred) {
                Ok(path) => path,
                Err(error) => {
                    eprintln!(
                        "import-firmware: skipping {}: {error:#}",
                        preferred.display()
                    );
                    skipped_unsafe_alias += 1;
                    continue;
                }
            };
            let payload = match read_firmware_payload(&resolved, args.max_payload_bytes) {
                Ok(payload) => payload,
                Err(error) => {
                    match error.downcast_ref::<FirmwarePayloadError>() {
                        Some(FirmwarePayloadError::TooLarge) => skipped_too_big += 1,
                        Some(FirmwarePayloadError::Empty) => skipped_non_blob += 1,
                        None if resolved.extension().is_some_and(|ext| ext == "zst") => {
                            decomp_failed += 1;
                        }
                        None => {}
                    }
                    continue;
                }
            };

            // The host kernel release is not this firmware's version.
            let wrapped = wrap_firmware_trailer(&payload, None);

            if let Some(parent) = dest_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            std::fs::write(&dest_path, &wrapped)
                .with_context(|| format!("writing {}", dest_path.display()))?;
            imported += 1;
            total_payload_bytes += payload.len() as u64;
        }
    }

    println!(
        "import-firmware: imported {} blob(s), {} payload byte(s) total",
        imported, total_payload_bytes
    );
    if skipped_existing > 0 {
        println!(
            "  skipped {} (already present; --skip-existing)",
            skipped_existing
        );
    }
    if skipped_too_big > 0 {
        println!(
            "  skipped {} (over --max-payload-bytes = {})",
            skipped_too_big, args.max_payload_bytes
        );
    }
    if skipped_non_blob > 0 {
        println!(
            "  skipped {} (license/readme/empty/non-blob files)",
            skipped_non_blob
        );
    }
    if decomp_failed > 0 {
        println!("  zstd-decompression failed on {} file(s)", decomp_failed);
    }
    if skipped_unsafe_alias > 0 {
        println!(
            "  skipped {} (unresolvable or out-of-root firmware aliases)",
            skipped_unsafe_alias
        );
    }
    if skipped_source_alias > 0 {
        println!(
            "  skipped {} (duplicate or lower-priority source aliases)",
            skipped_source_alias
        );
    }
    println!("  output dir: {}", out_root.display());
    Ok(())
}

/// Wrap a raw firmware payload with the NARF trailer + write it to
/// disk. Reference: `firmware/src/signature.rs` — payload bytes,
/// then a 64-byte signature, 32-byte signer fingerprint (both zero for
/// developer-only unsigned blobs), metadata TLV bytes
/// (tag 0x01 = ASCII version), 4-byte LE metadata length, then
/// the 4-byte trailing magic `b"NRFW"`.
///
/// Signed payloads require a corresponding build-time trusted public key.
fn pack_firmware_cmd(args: &PackFirmwareArgs) -> Result<()> {
    if args.name.is_empty()
        || Path::new(&args.name).is_absolute()
        || Path::new(&args.name)
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        bail!("firmware name must be relative and contain no parent components");
    }
    let payload = std::fs::read(&args.payload)
        .with_context(|| format!("reading payload from {}", &args.payload))?;
    if payload.is_empty() {
        bail!(
            "payload {} is empty — NARF amdgpu rejects size==0",
            &args.payload
        );
    }
    if let Some(ver) = &args.version {
        if ver.len() > 255 {
            bail!("version string too long ({} > 255)", ver.len());
        }
    }
    let mut blob = wrap_firmware_trailer(&payload, args.version.as_deref());
    match (&args.signature, &args.public_key) {
        (Some(signature), Some(public_key)) => {
            let signature: [u8; 64] = std::fs::read(signature)?
                .try_into()
                .map_err(|_| anyhow!("signature must contain exactly 64 raw bytes"))?;
            let public_key: [u8; 32] = std::fs::read(public_key)?
                .try_into()
                .map_err(|_| anyhow!("public key must contain exactly 32 raw bytes"))?;
            attach_firmware_signature(&mut blob, payload.len(), &signature, &public_key)?;
        }
        (None, None) => {}
        _ => bail!("--signature and --public-key must be supplied together"),
    }

    let out_path: PathBuf = match &args.out {
        Some(p) => PathBuf::from(p),
        None => workspace_root()?.join("target/firmware").join(&args.name),
    };
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating output dir {}", parent.display()))?;
    }
    std::fs::write(&out_path, &blob)
        .with_context(|| format!("writing wrapped blob to {}", out_path.display()))?;
    println!(
        "cargo narf firmware pack-firmware: wrote {} ({} payload bytes + {} trailer bytes = {} total)",
        out_path.display(),
        payload.len(),
        blob.len() - payload.len(),
        blob.len(),
    );
    println!(
        "  registry key: {}  (kernel opens via `narf_firmware::open(\"{}\", auth)`)",
        &args.name, &args.name,
    );
    if args.version.is_none() {
        println!("  no --version supplied; blob's BoundFirmware.version will be None");
    }
    Ok(())
}

///     `$LIMINE_PATH`, `/usr/share/limine/`, or `vendor/limine/`.
///   - `limine` binary (optional, only needed for BIOS install).
fn image_cmd(args: &BuildArgs) -> Result<()> {
    if matches!(args.arch, Arch::Aarch64) {
        build_aarch64_uefi_image(args)?;
        return Ok(());
    }
    let root = workspace_root()?;
    let out_dir = cargo_build(args, &root)?;
    let composition = composition_plan(args, &root)?;
    let kernel = out_dir.join(&args.package);
    if !kernel.exists() {
        bail!("expected kernel binary at {}", kernel.display());
    }

    let xorriso = which("xorriso").ok_or_else(|| {
        anyhow!(
            "`xorriso` not on $PATH — install with `pacman -S libisoburn` \
             (Arch) or `apt install xorriso` (Debian/Ubuntu)"
        )
    })?;

    let limine_dir = locate_limine().ok_or_else(|| {
        anyhow!(
            "Limine support files not found. Install via `pacman -S limine` \
             (Arch), fetch an upstream Limine binary release, or set \
             $LIMINE_PATH to its directory containing BOOTX64.EFI + \
             limine-bios.sys + limine-bios-cd.bin."
        )
    })?;
    let bootx64 = limine_dir.join("BOOTX64.EFI");
    if !bootx64.exists() {
        bail!(
            "{} missing (Limine UEFI app); is `limine-uefi-x86-64` installed?",
            bootx64.display()
        );
    }

    let stage = root.join("target").join("iso-x86_64");
    let _ = std::fs::remove_dir_all(&stage);
    let boot_dir = stage.join("boot");
    let limine_stage = boot_dir.join("limine");
    let efi_dir = stage.join("EFI").join("BOOT");
    std::fs::create_dir_all(&limine_stage).context("creating boot/limine/")?;
    std::fs::create_dir_all(&efi_dir).context("creating EFI/BOOT/")?;

    std::fs::copy(&kernel, boot_dir.join("narf-frame"))
        .with_context(|| format!("copying kernel from {}", kernel.display()))?;
    std::fs::copy(&bootx64, efi_dir.join("BOOTX64.EFI"))
        .with_context(|| format!("copying {}", bootx64.display()))?;

    // Build init + shell ELFs into a CPIO newc archive that Limine
    // will pass through as a multiboot2 module tagged "initramfs".
    // The kernel's `narf_initramfs::stage_from_phys` parses it and
    // `root-mount-auto` mounts it at "/" so boot-init's
    // `try_load_from_root("init"/"shell")` resolves CPIO entries
    // instead of falling back to the baked-in ELFs. Lets the user
    // binaries iterate without rebuilding the kernel.
    let init_elf = build_user_binary(&root, "userspace/init", "init", "init.ld")?;
    let shell_elf = build_user_binary(&root, "userspace/shell", "shell", "shell.ld")?;
    let init_bytes = std::fs::read(&init_elf)
        .with_context(|| format!("reading init ELF at {}", init_elf.display()))?;
    let shell_bytes = std::fs::read(&shell_elf)
        .with_context(|| format!("reading shell ELF at {}", shell_elf.display()))?;
    let mut composition_modules = Vec::new();
    for component in composition.modules() {
        let path =
            composition::module_output_path(&root, &composition, args.arch.triple(), component);
        let bytes = std::fs::read(&path)
            .with_context(|| format!("reading composed module {}", path.display()))?;
        composition_modules.push((composition::module_guest_path(component), bytes));
    }

    // Build the 5 coreutils and read their ELFs.
    // Each crate lives at userspace/coreutils/<name>/ and uses
    // <name>.ld as its linker script. They land in the CPIO at
    // "bin/<name>" so the shell's "/bin/<name>" PATH resolution
    // finds them after root-mount-auto mounts the initramfs at "/".
    //
    // Linux reference: BusyBox multi-call layout — each applet
    // invoked at its own /bin/<name> path. We split them into
    // separate ELFs rather than a multi-call binary to keep the
    // no_std build simple.
    let coreutil_names = ["echo", "pwd", "cat", "ls", "ps"];
    let mut coreutil_bytes: Vec<(String, Vec<u8>)> = Vec::new();
    for name in coreutil_names {
        let crate_dir = format!("userspace/coreutils/{}", name);
        let ld_name = format!("{}.ld", name);
        let elf = build_user_binary(&root, &crate_dir, name, &ld_name)?;
        let bytes = std::fs::read(&elf)
            .with_context(|| format!("reading {} ELF at {}", name, elf.display()))?;
        println!(
            "cargo narf build image: coreutil {} = {} bytes",
            name,
            bytes.len()
        );
        coreutil_bytes.push((format!("bin/{}", name), bytes));
    }

    // Firmware bundling — Linux hybrid model:
    //   initramfs: only blobs matching --initramfs-firmware globs.
    //              Needed BEFORE root mounts (CPU microcode, early-FB
    //              GPU firmware, storage-controller quirk blobs).
    //              Default: ZERO blobs → initramfs stays tiny so
    //              Limine can allocate it as a multiboot2 module.
    //   rootfs:    everything else → target/rootfs-firmware-staging/
    //              lib/firmware/<rel>. disk-write-partitioned copies
    //              this tree onto the NARF_ROOT ext4 partition;
    //              firmware-scan-rootfs registers it after root-mount.
    //
    // Linux references:
    //   linux/init/initramfs.c — boot-time initramfs include.
    //   linux/drivers/base/firmware_loader/main.c::fw_get_filesystem_firmware
    //     — /lib/firmware/ search-path pattern.
    let fw_dir = root.join("target").join("firmware");
    let (fw_initramfs, fw_rootfs) = collect_firmware_blobs(&fw_dir, &args.initramfs_firmware)?;

    // Optional ld-musl staging for Linux-compat PT_INTERP. When
    // $LDMUSL_PATH is set (or /lib/ld-musl-x86_64.so.1 is present on
    // the host), copy the host interpreter into the initramfs CPIO at
    // the canonical Linux path. The kernel's FS-backed PT_INTERP
    // lookup (Wave-75, userspace/process.rs::read_path_from_vfs)
    // resolves `/lib/ld-musl-x86_64.so.1` against the initramfs mount
    // and runs the interpreter for dynamically-linked Linux ELFs.
    //
    // Absent on a non-musl host: skip with a warning. The image still
    // builds; programs needing the interpreter just don't get one.
    let ld_musl_bytes: Option<Vec<u8>> = {
        let host_path = std::env::var("LDMUSL_PATH")
            .ok()
            .unwrap_or_else(|| "/lib/ld-musl-x86_64.so.1".into());
        match std::fs::read(&host_path) {
            Ok(b) => {
                println!(
                    "cargo narf build image: ld-musl staged from {} ({} bytes) → lib/ld-musl-x86_64.so.1",
                    host_path,
                    b.len()
                );
                Some(b)
            }
            Err(e) => {
                println!(
                    "cargo narf build image: no ld-musl at {} ({}); skipping dynamic-linker stage",
                    host_path, e
                );
                None
            }
        }
    };

    // The reference kernel module, staged at the Linux-conventional
    // `/lib/modules/` path so an in-kernel test can load a REAL,
    // rustc-built `.ko` — with genuine relocations against a kernel export
    // (`R_X86_64_PLT32` on x86_64, `R_AARCH64_CALL26` needing a veneer on
    // aarch64) — instead of an ELF synthesized in memory. Synthesized images
    // exercise the loader's parsing and layout but never the compiler's
    // actual relocation output, which is where the two can disagree.
    //
    // Built here rather than as a separate step so `cargo narf test test` needs
    // no extra invocation. A failure to build it is NOT fatal: the module is
    // a test fixture, not part of the kernel, and the smoke that loads it
    // skips cleanly when the file is absent.
    let test_module_bytes: Option<Vec<u8>> = {
        let ko_args = BuildModuleArgs {
            arch: args.arch,
            board: args.board,
            package: "narf-test-module".into(),
            manifest_path: None,
            out: None,
            features: Vec::new(),
            no_default_features: false,
            kernel_abi: None,
            symvers: Vec::new(),
            compress: false,
            signature: None,
            public_key: None,
            mldsa_signature: None,
            mldsa_public_key: None,
        };
        match build_module(&ko_args, &root) {
            Ok(path) => match std::fs::read(&path) {
                Ok(b) => {
                    println!(
                        "cargo narf build image: test module staged ({} bytes) → lib/modules/narf_test_module.ko",
                        b.len()
                    );
                    Some(b)
                }
                Err(e) => {
                    println!("cargo narf build image: test module unreadable ({e}); skipping");
                    None
                }
            },
            Err(e) => {
                println!("cargo narf build image: test module build failed ({e}); skipping");
                None
            }
        }
    };

    let mut cpio_entries: Vec<(&str, &[u8])> = Vec::new();
    cpio_entries.push(("init", &init_bytes));
    cpio_entries.push(("shell", &shell_bytes));
    if let Some(ref b) = test_module_bytes {
        cpio_entries.push(("lib/modules/narf_test_module.ko", b.as_slice()));
    }
    for (path, bytes) in &composition_modules {
        cpio_entries.push((path.as_str(), bytes.as_slice()));
    }
    // Stage coreutils at bin/<name> so the shell's /bin/<name>
    // PATH resolution resolves them after the initramfs is mounted.
    for (path, bytes) in &coreutil_bytes {
        cpio_entries.push((path.as_str(), bytes.as_slice()));
    }
    if let Some(ref b) = ld_musl_bytes {
        cpio_entries.push(("lib/ld-musl-x86_64.so.1", b.as_slice()));
    }
    for (path, bytes) in &fw_initramfs {
        cpio_entries.push((path.as_str(), bytes.as_slice()));
    }
    let cpio = encode_boot_initramfs(&cpio_entries);
    let cpio_path = boot_dir.join("initramfs.cpio");
    std::fs::write(&cpio_path, &cpio)
        .with_context(|| format!("writing initramfs CPIO to {}", cpio_path.display()))?;

    // Stage rootfs firmware at target/rootfs-firmware-staging/lib/firmware/<rel>
    // so disk-write-partitioned can copy the whole tree onto NARF_ROOT.
    let rootfs_fw_stage = root
        .join("target")
        .join("rootfs-firmware-staging")
        .join("lib")
        .join("firmware");
    if !fw_rootfs.is_empty() {
        std::fs::create_dir_all(&rootfs_fw_stage)
            .context("creating rootfs firmware staging dir")?;
        for (rel, bytes) in &fw_rootfs {
            let dst = rootfs_fw_stage.join(rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating staging subdir {}", parent.display()))?;
            }
            std::fs::write(&dst, bytes)
                .with_context(|| format!("staging rootfs firmware blob {}", rel))?;
        }
    }

    let initramfs_fw_bytes: usize = fw_initramfs.iter().map(|(_, b)| b.len()).sum();
    let rootfs_fw_bytes: usize = fw_rootfs.iter().map(|(_, b)| b.len()).sum();
    fn fmt_mib(bytes: usize) -> String {
        if bytes >= 1024 * 1024 {
            format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
        } else if bytes >= 1024 {
            format!("{:.1} KiB", bytes as f64 / 1024.0)
        } else {
            format!("{} B", bytes)
        }
    }
    println!(
        "cargo narf build image: initramfs firmware: {} entries ({})",
        fw_initramfs.len(),
        fmt_mib(initramfs_fw_bytes),
    );
    println!(
        "cargo narf build image: rootfs firmware:    {} entries ({})",
        fw_rootfs.len(),
        fmt_mib(rootfs_fw_bytes),
    );
    let coreutil_total: usize = coreutil_bytes.iter().map(|(_, b)| b.len()).sum();
    println!(
        "cargo narf build image: bundled initramfs ({} bytes; init={} bytes, shell={} bytes, coreutils={} bytes [{}])",
        cpio.len(),
        init_bytes.len(),
        shell_bytes.len(),
        coreutil_total,
        coreutil_bytes.iter().map(|(n, b)| format!("{}={}", n, b.len())).collect::<Vec<_>>().join(", "),
    );

    // BIOS support files are nice-to-have. xorriso flags below
    // reference them; if missing, drop the BIOS-side El-Torito
    // entry so the ISO still builds (UEFI-only).
    let bios_sys = limine_dir.join("limine-bios.sys");
    let bios_cd = limine_dir.join("limine-bios-cd.bin");
    let efi_cd = limine_dir.join("limine-uefi-cd.bin");
    let have_bios = bios_sys.exists() && bios_cd.exists();
    let have_efi_eltorito = efi_cd.exists();
    if have_bios {
        std::fs::copy(&bios_sys, limine_stage.join("limine-bios.sys"))?;
        std::fs::copy(&bios_cd, limine_stage.join("limine-bios-cd.bin"))?;
    }
    if have_efi_eltorito {
        std::fs::copy(&efi_cd, limine_stage.join("limine-uefi-cd.bin"))?;
    }

    // Limine v8+ config (`limine.conf`). The kernel is loaded as a
    // multiboot2 binary because boot.S now exposes the §3.1 header.
    // `serial: yes` mirrors Limine's own bring-up logging to COM1
    // (16550A 0x3F8) so a `-serial stdio` QEMU run captures both
    // Limine's stages and the kernel's UART writes.
    // `module_path` ships the CPIO archive to the kernel as a
    // multiboot2 module; `module_string` sets the module's command-
    // line so `narf_boot::x86_64::multiboot2::initramfs_module`
    // matches it (case-insensitive equality with "initramfs").
    let composition_bootargs = composition::boot_arguments(&composition).join(" ");
    let kernel_cmdline = if composition_bootargs.is_empty() {
        String::new()
    } else {
        format!("    kernel_cmdline: {composition_bootargs}\n")
    };
    let cfg = format!(
        "\
timeout: 5
serial: yes
verbose: yes
quiet: no
default_entry: 1
interface_resolution: 1024x768

/NARF
    protocol: multiboot2
    path: boot():/boot/narf-frame
{kernel_cmdline}    module_path: boot():/boot/initramfs.cpio
    module_string: initramfs
"
    );
    std::fs::write(limine_stage.join("limine.conf"), cfg).context("writing limine.conf")?;

    let iso = root.join("target").join("narf-x86_64.iso");
    let _ = std::fs::remove_file(&iso);

    let mut cmd = Command::new(&xorriso);
    cmd.arg("-as").arg("mkisofs").arg("-quiet");
    if have_bios {
        cmd.arg("-b")
            .arg("boot/limine/limine-bios-cd.bin")
            .arg("-no-emul-boot")
            .arg("-boot-load-size")
            .arg("4")
            .arg("-boot-info-table");
    }
    if have_efi_eltorito {
        cmd.arg("--efi-boot")
            .arg("boot/limine/limine-uefi-cd.bin")
            .arg("-efi-boot-part")
            .arg("--efi-boot-image")
            .arg("--protective-msdos-label");
    }
    cmd.arg(stage.as_os_str()).arg("-o").arg(iso.as_os_str());

    let status = cmd.status().context("running xorriso")?;
    if !status.success() {
        bail!("xorriso exited with {status}");
    }

    if have_bios {
        if let Some(limine_bin) = which("limine") {
            let st = Command::new(limine_bin)
                .arg("bios-install")
                .arg(&iso)
                .status()
                .context("running `limine bios-install`")?;
            if !st.success() {
                bail!("`limine bios-install` exited with {st}");
            }
        } else {
            eprintln!(
                "cargo narf build image: skipping `limine bios-install` (binary not on $PATH); \
                 ISO will still UEFI-boot, but legacy BIOS boot will be disabled."
            );
        }
    }

    println!("cargo narf build image: wrote {}", iso.display());
    let ovmf = ovmf_code_path();
    println!(
        "  test under QEMU UEFI:  qemu-system-x86_64 -drive if=pflash,format=raw,readonly=on,file={} -machine q35 -cpu max -m 1024M \\\n\
         \x20                          -cdrom {} -serial stdio -display none -no-reboot",
        ovmf.display(),
        iso.display()
    );
    println!(
        "  -machine q35 is required: the default `pc` (i440fx) machine has no PCIe\n\
         \x20 ECAM, only legacy CF8/CFC config space. Without an ACPI MCFG table the\n\
         \x20 kernel skips PCI enumeration entirely and no virtio / xhci / gpu device\n\
         \x20 probes.\n\
         \x20 -cpu max is required: the kernel uses RDTSCP / RDSEED / etc. that the\n\
         \x20 default qemu64 model doesn't expose.\n\
         \x20 -m 1024M leaves room for the complete kernel image at LOAD_BASE 256 MiB\n\
         \x20 + UEFI's reservations + the bundled initramfs (raise RAM for large firmware sets)."
    );
    Ok(())
}

/// Produce a BIOS-direct / UEFI-chainload GRUB bundle at `target/grub-x86_64/`.
///
/// GRUB accepts NARF's Multiboot2 header but rejects the normal kernel ELF
/// because `--emit-relocs` leaves non-loadable `.rela.*` linker sections in
/// the file. `image_cmd` has already used those sections to materialize
/// NARF's loadable, compact `.kaslr_relocs` table. This command then removes
/// only the original ELF relocation sections, preserving every PT_LOAD
/// segment and NARF's own runtime KASLR support.
fn grub_image_cmd(grub: &GrubImageArgs) -> Result<()> {
    let build = grub_image_build_args(grub);
    let args = &build;
    if matches!(args.arch, Arch::Aarch64) {
        bail!("direct GRUB Multiboot2 artifacts are currently x86_64-only");
    }

    // Reuse the canonical image staging path. In particular, it builds and
    // patches `.kaslr_relocs` before this compatibility copy discards the
    // source linker relocation records.
    image_cmd(args)?;

    let root = workspace_root()?;
    let stage = root.join("target").join("iso-x86_64");
    let kernel = stage.join("boot/narf-frame");
    let initramfs = stage.join("boot/initramfs.cpio");
    let objcopy = which("objcopy").ok_or_else(|| {
        anyhow!("`objcopy` not on $PATH — install binutils to build a direct-GRUB artifact")
    })?;

    let bundle = root.join("target").join("grub-x86_64");
    let _ = std::fs::remove_dir_all(&bundle);
    let boot_dir = bundle.join("boot");
    std::fs::create_dir_all(&boot_dir)
        .with_context(|| format!("creating direct-GRUB bundle at {}", bundle.display()))?;

    let grub_kernel = boot_dir.join("narf-frame-grub");
    let mut strip_relocs = Command::new(&objcopy);
    for section in [
        ".rela.text",
        ".rela.rodata",
        ".rela.note.Xen",
        ".rela.boot",
        ".rela.data",
    ] {
        strip_relocs.arg("--remove-section").arg(section);
    }
    strip_relocs.arg(&kernel).arg(&grub_kernel);
    run_checked(
        &mut strip_relocs,
        "removing non-loadable linker relocations for direct GRUB boot",
    )?;
    relocs::assert_no_linker_relocation_sections(&grub_kernel)?;

    std::fs::copy(&initramfs, boot_dir.join("initramfs.cpio"))
        .with_context(|| format!("copying initramfs from {}", initramfs.display()))?;

    // x86_64-EFI GRUB has to leave UEFI and enter the legacy 32-bit
    // Multiboot2 handoff state for this kernel. That transition faults on
    // current OVMF/GRUB builds before the payload receives control (even for a
    // minimal independent Multiboot2 probe). Keep the BIOS path above direct,
    // but make the UEFI stanza chainload the already-built Limine EFI app.
    // Limine loads the canonical ELF with the normal UEFI Multiboot2 path.
    let limine_efi = stage.join("EFI/BOOT/BOOTX64.EFI");
    let limine_conf = stage.join("boot/limine/limine.conf");
    for (label, path) in [
        ("Limine EFI app", &limine_efi),
        ("Limine configuration", &limine_conf),
    ] {
        if !path.exists() {
            bail!(
                "{} missing at {}; `cargo narf build image` did not stage the UEFI handoff assets",
                label,
                path.display()
            );
        }
    }
    let esp_dir = bundle.join("esp");
    let esp_boot = esp_dir.join("boot");
    let esp_limine = esp_boot.join("limine");
    let esp_efi = esp_dir.join("EFI/NARF");
    std::fs::create_dir_all(&esp_limine).with_context(|| {
        format!(
            "creating Limine configuration directory at {}",
            esp_limine.display()
        )
    })?;
    std::fs::create_dir_all(&esp_efi)
        .with_context(|| format!("creating Limine EFI directory at {}", esp_efi.display()))?;
    std::fs::copy(&kernel, esp_boot.join("narf-frame"))
        .with_context(|| format!("copying UEFI kernel from {}", kernel.display()))?;
    std::fs::copy(&initramfs, esp_boot.join("initramfs.cpio"))
        .with_context(|| format!("copying UEFI initramfs from {}", initramfs.display()))?;
    // The staged config is the QEMU image's (kernel default `narf.disks=all`);
    // a host install gets writable disks unless it selects another policy.
    let staged_conf = std::fs::read_to_string(&limine_conf).with_context(|| {
        format!(
            "reading Limine configuration from {}",
            limine_conf.display()
        )
    })?;
    std::fs::write(
        esp_limine.join("limine.conf"),
        limine_conf_with_cmdline(&staged_conf, |cl| grub_image_cmdline(cl, grub))?,
    )
    .context("writing the bundle's limine.conf")?;
    std::fs::copy(&limine_efi, esp_efi.join("BOOTX64.EFI"))
        .with_context(|| format!("copying Limine EFI app from {}", limine_efi.display()))?;

    let composition = composition_plan(args, &root)?;
    let composition_bootargs =
        grub_image_cmdline(&composition::boot_arguments(&composition).join(" "), grub)?;
    let composition_bootargs = if composition_bootargs.is_empty() {
        String::new()
    } else {
        format!(" {composition_bootargs}")
    };
    let grub_cfg = r#"# Merge this stanza into the host's GRUB configuration.
#
# BIOS boots NARF directly through Multiboot2. For UEFI, first copy every file
# under this bundle's `esp/` directory to the root of the EFI System Partition.
# The UEFI branch then chainloads the bundled Limine app, avoiding GRUB's
# legacy 32-bit Multiboot2 transition while retaining GRUB as the first menu.
# The app must be trusted by the active Secure Boot policy (or Secure Boot must
# be disabled); this bundle does not sign it.
#
# For a full Linux userspace root, append `root=PARTLABEL=NARF_ROOT init=/usr/lib/systemd/systemd`
# to the BIOS `multiboot2` line and to esp/boot/limine/limine.conf's kernel_cmdline.
menuentry "NARF" {
    if [ "${grub_platform}" = "efi" ]; then
        search --no-floppy --file --set=narf_esp /EFI/NARF/BOOTX64.EFI
        chainloader ($narf_esp)/EFI/NARF/BOOTX64.EFI
    else
        multiboot2 /boot/narf-frame-grub@NARF_COMPOSITION_BOOTARGS@
        module2 /boot/initramfs.cpio initramfs
    fi
    boot
}
"#
    .replace("@NARF_COMPOSITION_BOOTARGS@", &composition_bootargs);
    std::fs::write(bundle.join("grub.cfg"), grub_cfg)
        .with_context(|| format!("writing GRUB stanza in {}", bundle.display()))?;

    if let Some(grub_file) = which("grub-file") {
        let status = Command::new(grub_file)
            .arg("--is-x86-multiboot2")
            .arg(&grub_kernel)
            .status()
            .context("checking direct-GRUB Multiboot2 header")?;
        if !status.success() {
            bail!(
                "{} no longer has a GRUB-recognised Multiboot2 header",
                grub_kernel.display()
            );
        }
    } else {
        eprintln!("warning: `grub-file` not on $PATH; skipped the host GRUB header check");
    }

    println!("cargo narf build grub-image: wrote {}", bundle.display());
    println!("  kernel:    {}", grub_kernel.display());
    println!("  initramfs: {}", boot_dir.join("initramfs.cpio").display());
    println!("  ESP:       {}", esp_dir.display());
    println!("  stanza:    {}", bundle.join("grub.cfg").display());
    println!("  BIOS: direct GRUB Multiboot2; UEFI: GRUB chainloads bundled Limine");
    if let Some(policy) = grub.installed_root_policy() {
        let uuid = canonical_fs_uuid(grub.root_uuid.as_deref().unwrap_or_default())?;
        match policy {
            RootPolicy::RootRo => println!(
                "  disks: narf.disks=root-ro: NOTHING writable; root=UUID={uuid} mounted read-only"
            ),
            RootPolicy::RootRw => println!(
                "  disks: narf.disks=root-rw: root UUID {uuid} and its verified ESP are writable; \
                 other devices stay read-only"
            ),
        }
        println!("  cmdline:   {}", grub_image_cmdline("", grub)?);
    } else {
        println!("  disks: ALL writable (default; explicit read-only policies remain available)");
    }
    Ok(())
}

/// Build a Limine ISO and boot it under QEMU with OVMF firmware.
/// Mirrors `image_cmd` for the build half, then assembles the
/// `qemu-system-x86_64 -bios <ovmf> -cdrom <iso> ...` invocation
/// that lets the kernel exercise the UEFI handoff path end-to-end
/// (the same path real consumer hardware takes).
fn iso_boot_cmd(args: &BuildArgs) -> Result<()> {
    let vfio_args = passthrough_qemu_args(args)?;
    let have_vfio = !vfio_args.is_empty();
    if matches!(args.arch, Arch::Aarch64) {
        return aarch64_uefi_boot_cmd(args);
    }
    let mut args = args.clone();
    ensure_feature(&mut args.features, "boot-smoke");
    image_cmd(&args)?;

    let root = workspace_root()?;
    let iso = root.join("target").join("narf-x86_64.iso");
    let ovmf = ovmf_code_path();
    // Regenerate the NVMe image — the kernel's NVMe smokes
    // (`smoke_nvme_io_round_trip`, async round-trip, MSI-X round-trip)
    // write sentinel patterns at LBA 0 / 1 to verify read-back, which
    // clobbers the FAT BPB if the image survives between runs. Forcing
    // a rewrite before iso-boot guarantees the boot-time
    // `root-mount-from-nvme` initcall sees a valid FAT volume.
    //
    // Try to populate the FAT root with /init + /shell so the
    // boot-init disk-load path of frame::boot_userspace_init takes
    // over from the baked narf_verification::*_ELF fallback. Needs
    // mtools (mformat/mcopy) on the host; falls back to the
    // hand-crafted single-file FAT12 image when mtools is missing.
    let _ = std::fs::remove_file(nvme_image_path());
    match build_userspace_disk_image(&root, &nvme_image_path()) {
        Ok(()) => {
            println!(
                "cargo narf build iso-boot: FAT16 disk image populated with /init + /shell at {}",
                nvme_image_path().display()
            );
        }
        Err(e) => {
            println!(
                "cargo narf build iso-boot: skipping disk-userspace populate ({e}); falling back to single-file FAT12 fixture"
            );
            // Force the legacy hand-crafted image to be regenerated.
            let _ = nvme_image_path();
        }
    }
    if !ovmf.is_file() {
        bail!(
            "OVMF firmware not found at {}; install `edk2-ovmf` (Arch) \
             or `ovmf` (Debian/Ubuntu), or symlink the firmware here.",
            ovmf.display()
        );
    }

    // Same NVMe + virtio devices as the `-kernel` smoke harness so
    // the boot-time `root-mount-from-nvme` initcall has a real
    // FAT-formatted disk to try, and so virtio drivers see their
    // expected backends.
    let virtio = matches!(args.hw_profile, HwProfile::Full | HwProfile::VirtioOnly);
    let legacy = matches!(args.hw_profile, HwProfile::Full | HwProfile::LegacyOnly);

    let display = if args.display.is_empty() {
        "none"
    } else {
        args.display.as_str()
    };

    let mut cmd = Command::new("qemu-system-x86_64");
    // Use OVMF as a read-only pflash device. Current Debian/Ubuntu packages
    // ship a split 4 MiB CODE image which some QEMU builds reject through the
    // legacy `-bios` loader even though it is a valid pflash image.
    cmd.arg("-drive").arg(format!(
        "if=pflash,format=raw,readonly=on,file={}",
        ovmf.display()
    ));
    // q35 — same chipset the smoke harness uses. The default `pc`
    // (i440FX) machine has no PCIe ECAM, only legacy CF8/CFC PCI
    // config IO, which the kernel's bus walker doesn't drive yet.
    cmd.arg("-machine").arg("q35");
    // CPU model. Default `max` = union of every feature QEMU can
    // emulate. Override via XTASK_CPU to reproduce a specific real
    // silicon: `XTASK_CPU=EPYC-Rome` matches Zen2 (Renoir / Lucienne
    // laptop CPUID), `XTASK_CPU=EPYC-Genoa` matches Zen4 (Phoenix
    // HawkPoint1 laptop). Lets us catch "boots in -cpu max, faults
    // on real silicon" bugs (missing NXE / Invariant TSC / SMEP
    // enable etc.) without the burn-and-pray loop.
    let cpu = std::env::var("XTASK_CPU").unwrap_or_else(|_| "max".into());
    let cpu = if have_vfio {
        Arch::clamp_cpu_phys_bits(cpu)
    } else {
        cpu
    };
    cmd.arg("-cpu").arg(&cpu);
    if have_vfio {
        // Unlike the normal `-kernel` path, this hand-built OVMF command
        // historically relied on QEMU's TCG default. VFIO cannot run under
        // TCG, so an assigned device makes KVM explicit.
        cmd.arg("-accel")
            .arg(std::env::var("XTASK_QEMU_ACCEL").unwrap_or_else(|_| "kvm".into()));
    }
    // Default -smp 8 so iso-boot exercises the multi-core AP
    // bring-up path; bumping past 2 catches AP-side bugs that
    // single-socket-dual-core misses (APIC-id gaps, init-order
    // races, percpu storage init). Override via XTASK_SMP for
    // ad-hoc spelunking (XTASK_SMP=16, etc.).
    let smp = std::env::var("XTASK_SMP").unwrap_or_else(|_| "8".into());
    cmd.arg("-smp").arg(&smp);
    // 4 GiB. Limine's high-memory allocator reads the entire
    // initramfs in during boot; the linux-firmware-scale bundle
    // (~90 MB amdgpu alone, ~750 MB full) overflows the 1 GiB
    // ceiling. Override via XTASK_MEM if you need more / less.
    let mem = std::env::var("XTASK_MEM").unwrap_or_else(|_| "4096M".into());
    cmd.arg("-m").arg(&mem);
    cmd.arg("-cdrom").arg(&iso);
    cmd.arg("-serial").arg("stdio");
    cmd.arg("-display").arg(display);
    cmd.arg("-no-reboot");
    cmd.arg("-device")
        .arg("isa-debug-exit,iobase=0xf4,iosize=0x04");
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());
    // USB input — xHCI + boot-protocol keyboard + absolute-pointing
    // tablet. Q35's PS/2 IRQ delivery is flaky under non-default
    // CPU models (e.g. XTASK_CPU=EPYC-Rome doesn't reliably fire
    // IRQ 1/12), so attach USB input that goes through the xHCI
    // pipeline instead. Works on every CPU model QEMU supports;
    // exercises the same xHCI HID path real silicon will use.
    cmd.arg("-device").arg("qemu-xhci,id=xhci0");
    cmd.arg("-device").arg("usb-kbd,bus=xhci0.0");
    cmd.arg("-device").arg("usb-tablet,bus=xhci0.0");

    if legacy {
        cmd.arg("-drive")
            .arg(format!(
                "if=none,id=nvm0,format=raw,file={}",
                nvme_image_path().display()
            ))
            .arg("-device")
            .arg("nvme,drive=nvm0,serial=narf");
    }
    if virtio {
        cmd.arg("-drive")
            .arg(format!(
                "if=none,id=vblk0,format=raw,file={}",
                virtio_blk_image_path().display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=vblk0,disable-legacy=on,disable-modern=off");
    }
    cmd.args(vfio_args);

    println!(
        "cargo narf build iso-boot: launching qemu-system-x86_64 with ISO {}",
        iso.display()
    );

    let child = cmd.spawn().context("failed to spawn qemu-system-x86_64")?;
    let secs = std::env::var("XTASK_BOOT_SMOKE_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120);
    wait_for_boot_smoke(child, "uefi-smoke", secs, Arch::X86_64)
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn locate_limine() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("LIMINE_PATH") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    for cand in ["/usr/share/limine", "/usr/local/share/limine"] {
        let pb = PathBuf::from(cand);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    if let Ok(root) = workspace_root() {
        let pb = root.join("vendor").join("limine");
        if pb.is_dir() {
            return Some(pb);
        }
    }
    None
}

fn ovmf_code_path() -> PathBuf {
    if let Some(path) = std::env::var_os("OVMF_CODE") {
        return PathBuf::from(path);
    }
    for cand in [
        // Arch (edk2-ovmf >= 202311). The 4m variant ships with the
        // newer x64 image; the legacy `OVMF_CODE.fd` was renamed.
        "/usr/share/edk2/x64/OVMF.4m.fd",
        "/usr/share/edk2-ovmf/x64/OVMF.4m.fd",
        "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd",
        "/usr/share/edk2/x64/OVMF_CODE.fd",
        "/usr/share/ovmf/x64/OVMF.fd",
        // Debian/Ubuntu's `ovmf` package installs the split 4 MiB image
        // under this name on current runners.
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/OvmfX64/OVMF_CODE.fd",
    ] {
        let pb = PathBuf::from(cand);
        if pb.is_file() {
            return pb;
        }
    }
    PathBuf::from("OVMF_CODE.fd")
}

fn aavmf_code_path() -> PathBuf {
    if let Some(path) = std::env::var_os("AAVMF_CODE") {
        return PathBuf::from(path);
    }
    for cand in [
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/AAVMF/AAVMF_CODE.ms.fd",
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
        "/usr/share/qemu/edk2-aarch64-code.fd",
        "/usr/share/edk2/aarch64/QEMU_EFI.fd",
        "/usr/share/edk2-armvirt/aarch64/QEMU_EFI.fd",
    ] {
        let path = PathBuf::from(cand);
        if path.is_file() {
            return path;
        }
    }
    PathBuf::from("AAVMF_CODE.fd")
}

/// Build a removable FAT image with the standard AA64 fallback loader.
fn build_aarch64_uefi_image(args: &BuildArgs) -> Result<PathBuf> {
    let root = workspace_root()?;
    let composition = composition_plan(args, &root)?;
    if composition.modules().next().is_some() {
        bail!(
            "aarch64 UEFI images do not yet carry an initramfs; use built-in components or `cargo narf run run --arch aarch64 --composition ...`"
        );
    }
    let out_dir = cargo_build(args, &root)?;
    let kernel = out_dir.join(&args.package);
    if !kernel.is_file() {
        bail!("expected kernel binary at {}", kernel.display());
    }

    let loader_manifest = root.join("build/uefi-loader/Cargo.toml");
    let loader_target = root.join("target/uefi-loader");
    let mut cargo = Command::new("cargo");
    cargo
        .args([
            "build",
            "--manifest-path",
            loader_manifest
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 UEFI loader path"))?,
            "--target",
            "aarch64-unknown-uefi",
            "--release",
            "-Zbuild-std=core,compiler_builtins,alloc",
            "-Zbuild-std-features=compiler-builtins-mem",
        ])
        .env("CARGO_TARGET_DIR", &loader_target)
        .current_dir(&root);
    let status = cargo.status().context("building aarch64 UEFI loader")?;
    if !status.success() {
        bail!("aarch64 UEFI loader build failed with {status}");
    }
    let unbound_loader = loader_target.join("aarch64-unknown-uefi/release/narf-uefi-loader.efi");
    if !unbound_loader.is_file() {
        bail!("expected UEFI loader at {}", unbound_loader.display());
    }

    // The linked kernel keeps DWARF for crash symbolization, but firmware only
    // needs its ELF program headers and loadable segments. Stage a stripped
    // copy so a debug build does not turn a ~21 MiB payload into a ~230 MiB ESP.
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot_output = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .context("locating Rust sysroot for llvm-objcopy")?;
    if !sysroot_output.status.success() {
        bail!("rustc --print sysroot failed");
    }
    let sysroot = PathBuf::from(String::from_utf8(sysroot_output.stdout)?.trim());
    let rustlib = sysroot.join("lib/rustlib");
    let objcopy = std::fs::read_dir(&rustlib)
        .with_context(|| format!("reading {}", rustlib.display()))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path().join("bin/llvm-objcopy"))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            anyhow!(
                "llvm-objcopy not found under {}; install llvm-tools-preview",
                rustlib.display()
            )
        })?;
    let staged_kernel = root.join("target/narf-frame-aarch64.efi-elf");
    run_checked(
        Command::new(objcopy)
            .arg("--strip-debug")
            .arg(&kernel)
            .arg(&staged_kernel),
        "stripping aarch64 kernel debug sections for the ESP",
    )?;

    let payload_dir = root.join("target/narf-uefi-aarch64");
    std::fs::create_dir_all(&payload_dir)?;
    let loader = payload_dir.join("narf.efi");
    run_checked(
        Command::new("python3")
            .arg(root.join("packaging/bind-aarch64-uefi.py"))
            .arg(&unbound_loader)
            .arg(&staged_kernel)
            .arg(&loader),
        "binding the aarch64 kernel digest into the UEFI loader",
    )?;

    for tool in ["mformat", "mmd", "mcopy"] {
        if which(tool).is_none() {
            bail!("`{tool}` is required for the aarch64 UEFI image; install mtools");
        }
    }
    let image = root.join("target/narf-aarch64-uefi.img");
    let _ = std::fs::remove_file(&image);
    let file =
        std::fs::File::create(&image).with_context(|| format!("creating {}", image.display()))?;
    const MIB: u64 = 1024 * 1024;
    const ESP_MIN_BYTES: u64 = 64 * MIB;
    const ESP_HEADROOM_BYTES: u64 = 32 * MIB;
    const ESP_ALIGNMENT_BYTES: u64 = 16 * MIB;
    let payload_bytes = std::fs::metadata(&loader)?
        .len()
        .checked_add(std::fs::metadata(&staged_kernel)?.len())
        .ok_or_else(|| anyhow!("aarch64 EFI payload size overflow"))?;
    let required_bytes = payload_bytes
        .checked_add(ESP_HEADROOM_BYTES)
        .ok_or_else(|| anyhow!("aarch64 EFI payload size overflow"))?;
    let image_bytes = required_bytes
        .checked_add(ESP_ALIGNMENT_BYTES - 1)
        .ok_or_else(|| anyhow!("aarch64 EFI image size overflow"))?
        / ESP_ALIGNMENT_BYTES
        * ESP_ALIGNMENT_BYTES;
    let image_bytes = image_bytes.max(ESP_MIN_BYTES);
    file.set_len(image_bytes)
        .with_context(|| format!("sizing {}", image.display()))?;

    run_checked(
        Command::new("mformat").args(["-i", image.to_str().unwrap(), "-F", "::"]),
        "formatting aarch64 EFI system partition",
    )?;
    run_checked(
        Command::new("mmd").args([
            "-i",
            image.to_str().unwrap(),
            "::/EFI",
            "::/EFI/BOOT",
            "::/boot",
        ]),
        "creating EFI system partition directories",
    )?;
    run_checked(
        Command::new("mcopy").args([
            "-i",
            image.to_str().unwrap(),
            loader.to_str().unwrap(),
            "::/EFI/BOOT/BOOTAA64.EFI",
        ]),
        "copying BOOTAA64.EFI",
    )?;
    run_checked(
        Command::new("mcopy").args([
            "-i",
            image.to_str().unwrap(),
            staged_kernel.to_str().unwrap(),
            "::/boot/narf-frame",
        ]),
        "copying aarch64 kernel",
    )?;
    println!(
        "cargo narf build image: wrote {} ({} MiB ESP)",
        image.display(),
        image_bytes / MIB
    );
    Ok(image)
}

fn run_checked(command: &mut Command, operation: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("failed while {operation}"))?;
    if !status.success() {
        bail!("{operation} failed with {status}");
    }
    Ok(())
}

fn aarch64_uefi_boot_cmd(args: &BuildArgs) -> Result<()> {
    let mut args = args.clone();
    ensure_feature(&mut args.features, "boot-smoke");
    let image = build_aarch64_uefi_image(&args)?;
    let firmware = aavmf_code_path();
    if !firmware.is_file() {
        bail!(
            "AAVMF firmware not found at {}; install `qemu-efi-aarch64` \
             (Debian/Ubuntu) or set AAVMF_CODE",
            firmware.display()
        );
    }
    let dtb = qemu_virt_dtb_path();
    if std::fs::metadata(&dtb)
        .map(|metadata| metadata.len() < 40)
        .unwrap_or(true)
    {
        bail!(
            "QEMU aarch64 virt DTB was not generated at {}; \
             ensure qemu-system-aarch64 supports -machine virt,dumpdtb=...",
            dtb.display()
        );
    }

    let mut command = Command::new("qemu-system-aarch64");
    command.arg("-machine").arg(format!(
        "virt,gic-version={},mte=on,highmem-ecam=off,acpi=off,dtb={}",
        aarch64_gic_version(),
        dtb.display()
    ));
    // Use a named CPU model, not `-cpu max`, for the UEFI leg: AAVMF builds
    // from edk2 stable202508 through stable202602 (Ubuntu 26.04 ships
    // 2025.11-3ubuntu7.3) fault on their first instruction after the banner
    // when the guest CPU exposes LPA2 under TCG, spinning forever in a
    // Prefetch Abort loop before the loader runs — the uefi-smoke hang
    // (tianocore/edk2#11962, fixed upstream in edk2-stable202605).
    // Neoverse-N2 keeps the features the kernel uses (MTE, PAuth, BTI) but
    // predates LPA2 (Armv8.7), so the bug cannot trigger.
    // `-cpu max,lpa2=off` is NOT a substitute: the same firmware then faults
    // while loading its own DXE core. The direct `-kernel` leg and the DTB
    // dump keep `-cpu max`: neither boots firmware.
    command
        .args(["-cpu", "neoverse-n2", "-smp", "2", "-m", "512M", "-bios"])
        .arg(&firmware)
        .args(["-drive"])
        .arg(format!(
            "if=none,id=esp,format=raw,readonly=on,file={}",
            image.display()
        ))
        .args([
            "-device",
            "virtio-blk-pci,drive=esp,disable-legacy=on,disable-modern=off",
            "-serial",
            "stdio",
            "-display",
            "none",
            "-no-reboot",
            "-semihosting",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    println!(
        "cargo narf build iso-boot: launching qemu-system-aarch64 with ESP {}",
        image.display()
    );
    let child = command
        .spawn()
        .context("failed to spawn qemu-system-aarch64")?;
    let timeout = std::env::var("XTASK_BOOT_SMOKE_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(120);
    wait_for_boot_smoke(child, "aarch64-uefi-smoke", timeout, Arch::Aarch64)
}

/// Burn the NARF ISO to a USB stick reliably:
///   1. Auto-detect or use --device. Refuse anything that isn't USB-
///      attached (sanity check against accidentally trashing your
///      NVMe / SATA root disk).
///   2. Unmount any partitions that udev mounted automatically.
///   3. Optionally wipe the entire device with zeros (default on) to
///      kill leftover bootable signatures from previous installer
///      images. Without this, the laptop's UEFI may pick up an old
///      OS's boot record past the new ISO's last byte.
///   4. dd the ISO with conv=fsync + oflag=direct so writes bypass
///      the OS page cache and complete to flash.
///   5. `sync` to flush filesystem-level caches, blockdev --flushbufs
///      to drain the kernel's buffer cache for the device.
///   6. `echo 1 > /sys/block/<dev>/device/delete` — kernel-level
///      detach. The kernel waits for in-flight I/O and signals the
///      USB controller to flush its internal cache before going away.
///      This is the *only* way to be sure consumer USB sticks have
///      actually committed to NAND (their write caches lie).
///   7. Prompt the user to physically unplug + replug.
///   8. Re-detect the device (it may come back as a different name
///      after replug) and SHA-verify the first $ISO_SIZE bytes match
///      the source ISO byte-for-byte.
fn disk_write_cmd(args: &DiskWriteArgs) -> Result<()> {
    use std::io::{BufRead, Write};

    let iso_path = args.iso.clone().unwrap_or_else(|| {
        workspace_root()
            .ok()
            .map(|r| r.join("target").join("narf-x86_64.iso"))
            .unwrap_or_else(|| PathBuf::from("target/narf-x86_64.iso"))
            .display()
            .to_string()
    });
    let iso = PathBuf::from(&iso_path);
    if !iso.exists() {
        bail!(
            "ISO not found at {}; run `cargo narf build image` first",
            iso.display()
        );
    }
    let iso_size = std::fs::metadata(&iso)?.len();
    println!("ISO: {} ({} MiB)", iso.display(), iso_size / 1024 / 1024);

    let dev = match &args.device {
        Some(d) => d.clone(),
        None => detect_usb_device()?,
    };
    println!("Target device: {}", dev);

    // Sanity: reject if not USB. Prevents accidental NVMe wipe.
    if !is_usb_device(&dev)? {
        bail!(
            "{} is NOT a USB-attached disk. Refusing to wipe it. \
             Pass --device explicitly if you really mean this.",
            dev
        );
    }

    // Show the user what they're about to nuke.
    let _ = Command::new("lsblk")
        .args(["-o", "NAME,SIZE,MODEL,TRAN,MOUNTPOINTS"])
        .arg(&dev)
        .status();
    print!("This wipes EVERYTHING on {}. Proceed? [y/N] ", dev);
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        bail!("aborted");
    }

    // Unmount any partitions udev mounted automatically.
    for n in 1..=4 {
        let _ = Command::new("sudo")
            .args(["umount", &format!("{}{}", dev, n)])
            .status();
    }

    // Wipe strategy:
    //   --no-wipe:   skip entirely (only safe if device is already clean)
    //   --fast-wipe: zero first 100 MiB + last 4 MiB only
    //   default:     zero entire device (slowest, most thorough)
    if args.no_wipe {
        // nothing
    } else if args.fast_wipe {
        println!("Fast-wiping (first 100 MiB + last 4 MiB)...");
        // First 100 MiB
        let st = Command::new("sudo")
            .args([
                "dd",
                "if=/dev/zero",
                &format!("of={}", dev),
                "bs=1M",
                "count=100",
                "status=progress",
                "conv=fsync",
            ])
            .status()
            .context("running dd /dev/zero (head)")?;
        if !st.success() {
            bail!("fast-wipe head failed with {st}");
        }
        // Last 4 MiB. Compute device byte size to seek correctly.
        let size_out = Command::new("sudo")
            .args(["blockdev", "--getsize64", &dev])
            .output()
            .context("blockdev --getsize64")?;
        let size: u64 = String::from_utf8_lossy(&size_out.stdout)
            .trim()
            .parse()
            .context("parsing device size")?;
        let seek_blocks = (size / (1024 * 1024)).saturating_sub(4);
        let st = Command::new("sudo")
            .args([
                "dd",
                "if=/dev/zero",
                &format!("of={}", dev),
                "bs=1M",
                "count=4",
                &format!("seek={}", seek_blocks),
                "conv=fsync",
            ])
            .status()
            .context("running dd /dev/zero (tail)")?;
        if !st.success() {
            bail!("fast-wipe tail failed with {st}");
        }
    } else {
        println!("Wiping {} (zeroing — this is the slow part)...", dev);
        let st = Command::new("sudo")
            .args([
                "dd",
                "if=/dev/zero",
                &format!("of={}", dev),
                "bs=4M",
                "status=progress",
                "conv=fsync",
            ])
            .status()
            .context("running dd /dev/zero")?;
        // dd returns non-zero when it hits end-of-device, which is
        // the expected outcome here (we wanted to fill the whole
        // stick). Treat any other error as fatal.
        if !st.success() && st.code() != Some(1) {
            bail!("wipe dd failed with {st}");
        }
    }

    // Burn.
    println!("Burning {} → {}...", iso.display(), dev);
    let st = Command::new("sudo")
        .args([
            "dd",
            &format!("if={}", iso.display()),
            &format!("of={}", dev),
            "bs=4M",
            "status=progress",
            "oflag=direct",
            "conv=fsync",
        ])
        .status()
        .context("running dd ISO")?;
    if !st.success() {
        bail!("burn dd failed with {st}");
    }

    // OS-level + block-layer flush.
    let _ = Command::new("sync").status();
    let _ = Command::new("sudo")
        .args(["blockdev", "--flushbufs", &dev])
        .status();

    // Kernel-level detach: this drains in-flight I/O AND tells the
    // USB stick to commit its internal write cache. Without it,
    // even after sync, the stick's controller may have pending
    // writes in DRAM that haven't reached NAND.
    let dev_short = dev.trim_start_matches("/dev/");
    let delete_path = format!("/sys/block/{}/device/delete", dev_short);
    let st = Command::new("sudo")
        .args(["sh", "-c", &format!("echo 1 > {}", delete_path)])
        .status()
        .context("triggering sysfs delete")?;
    if !st.success() {
        eprintln!(
            "warning: kernel-level detach failed (sysfs delete returned {}); \
             you may need to manually safely-eject before unplugging",
            st
        );
    }

    println!();
    println!("Logical detach done. PHYSICALLY UNPLUG the USB stick now.");
    println!("Wait 5 seconds, then plug it back in.");
    print!("Press ENTER once it's plugged back in... ");
    std::io::stdout().flush()?;
    let mut _ignore = String::new();
    std::io::stdin().lock().read_line(&mut _ignore)?;

    // Give udev a moment to enumerate the replugged device.
    std::thread::sleep(std::time::Duration::from_secs(3));

    // Re-detect — the device may come back as a different name.
    let dev2 = if args.device.is_some() && std::path::Path::new(&dev).exists() {
        dev.clone()
    } else {
        detect_usb_device().context("USB stick not detected after replug — is it inserted?")?
    };
    if dev2 != dev {
        println!("USB came back as {} (was {})", dev2, dev);
    }

    // Drop kernel page caches for the device so the SHA we compute
    // is genuinely from re-reading flash, not a cached copy of the
    // bytes we just wrote. echo 3 > drop_caches drops pagecache,
    // dentries, and inodes.
    let _ = Command::new("sync").status();
    let _ = Command::new("sudo")
        .args(["sh", "-c", "echo 3 > /proc/sys/vm/drop_caches"])
        .status();

    // SHA verify.
    println!("Verifying SHA from fresh-read flash...");
    let iso_sha = sha256_file(&iso)?;
    let usb_sha = sha256_first_n(&dev2, iso_size)?;
    println!("ISO: {}", iso_sha);
    println!("USB: {}", usb_sha);
    if iso_sha == usb_sha {
        println!("✓ MATCH — USB has the exact ISO content. Safe to boot.");
        Ok(())
    } else {
        bail!("✗ DIFFER — burn did not commit to flash");
    }
}

/// The installed root's `limine.conf`: `root=PARTLABEL=<label>` so the
/// kernel's root_selector picks the root partition, plus the host-install
/// disk policy (`narf.disks=all` unless explicitly overridden).
fn installed_root_limine_conf(args: &DiskWritePartitionedArgs) -> String {
    let cmdline = cmdline_with_disk_policy(
        &format!("quiet root=PARTLABEL={}", args.root_label),
        args.allow_all_disks,
    );
    format!(
        r#"timeout: 1

/NARF
    protocol: multiboot2
    kernel_path: boot():/boot/narf-frame
    kernel_cmdline: {cmdline}
    module_path: boot():/boot/initramfs.cpio
    module_string: initramfs
"#
    )
}

fn disk_write_partitioned_cmd(args: &DiskWritePartitionedArgs) -> Result<()> {
    use std::io::{BufRead, Write};

    // ── 1. Resolve device + safety checks ─────────────────────────
    let dev = match &args.device {
        Some(d) => d.clone(),
        None => detect_usb_device()?,
    };
    println!("Target device: {}", dev);
    if !is_usb_device(&dev)? {
        bail!(
            "{} is NOT a USB-attached disk. Refusing to partition. \
             Pass --device explicitly if you really mean this.",
            dev
        );
    }

    // Build a NARF image first — the partition layout is useless
    // without the kernel + init binaries to populate it with.
    let root = workspace_root().context("locating workspace root")?;
    let target_dir = root.join("target");
    // Pull every artifact from the `cargo narf build image` staging dir —
    // that's where the kernel + initramfs + Limine binaries exist in
    // a known layout, regardless of debug-vs-release and
    // bootloader-path quirks. `cargo narf build image` builds without launching
    // QEMU; `cargo narf build iso-boot` would also produce these (it calls
    // image internally) but it boots the ISO afterwards which we
    // don't want for a disk-burn workflow.
    let stage = target_dir.join("iso-x86_64");
    let kernel = stage.join("boot/narf-frame");
    let initramfs = stage.join("boot/initramfs.cpio");
    let limine_dir = stage.join("boot/limine");
    let bootx64 = stage.join("EFI/BOOT/BOOTX64.EFI");
    for (label, p) in [
        ("kernel", &kernel),
        ("initramfs", &initramfs),
        ("Limine support dir", &limine_dir),
        ("Limine UEFI loader", &bootx64),
    ] {
        if !p.exists() {
            bail!(
                "{} not found at {}; run `cargo narf build image` first to \
                 build the kernel + initramfs + Limine staging",
                label,
                p.display()
            );
        }
    }

    // ESP capacity preflight. Sum the staged artifact sizes and
    // compare to the user's `--esp-size-mib`. FAT32 overhead +
    // cluster-rounding-up adds ~3% in the worst case for a few
    // hundred files, so we check against 92% of capacity to leave
    // headroom. Catches "default 1 GiB but you also imported
    // 500 MB of WiFi blobs" before we trash the user's USB.
    let mut esp_payload_bytes: u64 = 0;
    for p in [&kernel, &initramfs, &bootx64] {
        esp_payload_bytes += std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    }
    // Limine support dir — walk + sum.
    fn dir_size(p: &Path) -> u64 {
        let mut total: u64 = 0;
        if let Ok(entries) = std::fs::read_dir(p) {
            for e in entries.flatten() {
                if let Ok(md) = e.metadata() {
                    if md.is_dir() {
                        total += dir_size(&e.path());
                    } else {
                        total += md.len();
                    }
                }
            }
        }
        total
    }
    esp_payload_bytes += dir_size(&limine_dir);

    let esp_capacity_bytes = args.esp_size_mib * 1024 * 1024;
    let usable_capacity = esp_capacity_bytes * 92 / 100;
    if esp_payload_bytes > usable_capacity {
        bail!(
            "ESP staging ({} MiB) won't fit in --esp-size-mib={} \
             (after ~8% FAT32 overhead = {} MiB usable). Bump \
             --esp-size-mib or trim the initramfs (the firmware \
             bundle is the usual culprit — drop `target/firmware/` \
             contents to test a minimal ISO).",
            esp_payload_bytes / (1024 * 1024),
            args.esp_size_mib,
            usable_capacity / (1024 * 1024),
        );
    }

    // Host-tool preflight. Names every missing binary up front so
    // we don't ask for sudo, unmount the user's partitions, and
    // then bail halfway through with a confusing "sgdisk not found"
    // io error. `mkfs.ext2`/`mkfs.ext4` depends on which root FS
    // they asked for — only check the one we'll actually invoke.
    let needed: &[(&str, &str)] = &[
        ("sgdisk", "gptfdisk (Arch) / gdisk (Debian, Fedora)"),
        ("partprobe", "parted"),
        ("mkfs.vfat", "dosfstools"),
        (args.root_fs.mkfs_program(), "e2fsprogs"),
        ("lsblk", "util-linux"),
        ("mount", "util-linux"),
        ("umount", "util-linux"),
    ];
    let mut missing: Vec<(&str, &str)> = Vec::new();
    for (bin, pkg) in needed {
        // `command -v` exits 0 iff the binary resolves on PATH; runs
        // in /bin/sh so we don't depend on the user's interactive
        // shell config. Stdout is suppressed since we only care
        // about exit status.
        let found = Command::new("sh")
            .args(["-c", &format!("command -v {} >/dev/null 2>&1", bin)])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !found {
            missing.push((*bin, *pkg));
        }
    }
    if !missing.is_empty() {
        let mut msg = String::from("missing host tools required by disk-write-partitioned:\n");
        for (bin, pkg) in &missing {
            msg.push_str(&format!("  - {bin}  (package: {pkg})\n"));
        }
        msg.push_str("install these and re-run.");
        bail!(msg);
    }

    // ── 2. Confirm ────────────────────────────────────────────────
    let _ = Command::new("lsblk")
        .args(["-o", "NAME,SIZE,MODEL,TRAN,MOUNTPOINTS"])
        .arg(&dev)
        .status();
    println!("Plan: GPT layout on {}", dev);
    println!(
        "  - ESP (FAT32, {} MiB) — kernel + initramfs + Limine",
        args.esp_size_mib
    );
    println!(
        "  - narf-root ({}, rest of disk, PARTLABEL={})",
        args.root_fs.mkfs_program().trim_start_matches("mkfs."),
        args.root_label
    );
    if !args.yes {
        print!("This wipes EVERYTHING on {}. Proceed? [y/N] ", dev);
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            bail!("aborted");
        }
    }

    // ── 3. Unmount + partition ───────────────────────────────────
    // Any partition may have been auto-mounted by udisks; sweep N=1..8.
    for n in 1..=8 {
        let _ = Command::new("sudo")
            .args(["umount", &format!("{}{}", dev, n)])
            .status();
    }

    // sgdisk --zap-all blows away both protective MBR + GPT + backup
    // GPT in one go. sgdisk -n creates partitions; -t sets type GUID
    // (EF00 = ESP, 8300 = Linux filesystem); -c sets PARTLABEL.
    let esp_end = format!("+{}M", args.esp_size_mib);
    let st = Command::new("sudo")
        .args(["sgdisk", "--zap-all", &dev])
        .status()
        .context("sgdisk --zap-all")?;
    if !st.success() {
        bail!("sgdisk --zap-all failed with {st}");
    }
    let st = Command::new("sudo")
        .args([
            "sgdisk",
            "-n",
            &format!("1:0:{}", esp_end),
            "-t",
            "1:EF00",
            "-c",
            "1:ESP",
            "-n",
            "2:0:0",
            "-t",
            "2:8300",
            "-c",
            &format!("2:{}", args.root_label),
            &dev,
        ])
        .status()
        .context("sgdisk partition")?;
    if !st.success() {
        bail!("sgdisk partition failed with {st}");
    }
    // Tell the kernel to re-read the partition table.
    let _ = Command::new("sudo").args(["partprobe", &dev]).status();
    let _ = Command::new("sync").status();

    // Resolve partition device paths. /dev/sda → /dev/sda1 / /dev/sda2;
    // /dev/nvme0n1 → /dev/nvme0n1p1 / /dev/nvme0n1p2.
    let (esp_dev, root_dev) = partition_paths(&dev);
    println!("  ESP:   {}", esp_dev);
    println!("  ROOT:  {}", root_dev);

    // ── 4. mkfs ──────────────────────────────────────────────────
    let st = Command::new("sudo")
        .args(["mkfs.vfat", "-F32", "-n", "ESP", &esp_dev])
        .status()
        .context("mkfs.vfat ESP")?;
    if !st.success() {
        bail!("mkfs.vfat failed with {st}");
    }
    let st = Command::new("sudo")
        .args([
            args.root_fs.mkfs_program(),
            "-F", // force on a partition that just got created
            "-L",
            &args.root_label,
            &root_dev,
        ])
        .status()
        .context(format!("{} on root", args.root_fs.mkfs_program()))?;
    if !st.success() {
        bail!("root mkfs failed with {st}");
    }

    // ── 5. Mount, populate, unmount ──────────────────────────────
    let mnt_root = target_dir.join("disk-write-partitioned-mnt");
    let mnt_esp = mnt_root.join("esp");
    let mnt_fs = mnt_root.join("root");
    let _ = std::fs::remove_dir_all(&mnt_root);
    std::fs::create_dir_all(&mnt_esp)?;
    std::fs::create_dir_all(&mnt_fs)?;

    let st = Command::new("sudo")
        .args(["mount", &esp_dev, mnt_esp.to_str().unwrap()])
        .status()?;
    if !st.success() {
        bail!("mount ESP failed");
    }
    let st = Command::new("sudo")
        .args(["mount", &root_dev, mnt_fs.to_str().unwrap()])
        .status()?;
    if !st.success() {
        let _ = Command::new("sudo")
            .args(["umount", mnt_esp.to_str().unwrap()])
            .status();
        bail!("mount root failed");
    }

    // ── 5a. Populate the ESP ─────────────────────────────────────
    // Layout:
    //   /EFI/BOOT/BOOTX64.EFI         (Limine UEFI loader)
    //   /boot/narf-frame              (kernel)
    //   /boot/initramfs.cpio          (init/shell CPIO; staged by kernel
    //                                  even with a real root for early
    //                                  fallback if root mount fails)
    //   /boot/limine/                 (Limine support files)
    //   /boot/limine.conf             (cmdline wires root=PARTLABEL=)
    let mk = |sub: &str| -> Result<()> {
        let p = mnt_esp.join(sub);
        let st = Command::new("sudo")
            .args(["mkdir", "-p", p.to_str().unwrap()])
            .status()?;
        if !st.success() {
            bail!("mkdir {} failed", p.display());
        }
        Ok(())
    };
    mk("EFI/BOOT")?;
    mk("boot/limine")?;
    let cp = |src: &Path, dst_rel: &str| -> Result<()> {
        let dst = mnt_esp.join(dst_rel);
        let st = Command::new("sudo")
            .args(["cp", src.to_str().unwrap(), dst.to_str().unwrap()])
            .status()?;
        if !st.success() {
            bail!("cp {} -> {} failed", src.display(), dst.display());
        }
        Ok(())
    };
    cp(&bootx64, "EFI/BOOT/BOOTX64.EFI")?;
    cp(&kernel, "boot/narf-frame")?;
    cp(&initramfs, "boot/initramfs.cpio")?;
    // Copy Limine support files (BIOS stages, etc).
    let st = Command::new("sudo")
        .args([
            "sh",
            "-c",
            &format!(
                "cp {}/* {}/",
                limine_dir.display(),
                mnt_esp.join("boot/limine").display(),
            ),
        ])
        .status()?;
    if !st.success() {
        eprintln!(
            "warning: Limine support-file copy reported failure (some boot modes may not work)"
        );
    }
    // Limine config — same shape as the ISO's, but with `root=
    // PARTLABEL=<label>` so the kernel's root_selector picks the
    // ext4 partition.
    let limine_conf = installed_root_limine_conf(args);
    write_as_root(&mnt_esp.join("boot/limine.conf"), &limine_conf)?;

    // ── 5b. Populate the root filesystem ─────────────────────────
    // Build init + shell binaries (same as iso-boot does).
    let init_elf = build_user_binary(&root, "userspace/init", "init", "init.ld")?;
    let shell_elf = build_user_binary(&root, "userspace/shell", "shell", "shell.ld")?;
    mk_root_dir(&mnt_fs, "sbin")?;
    mk_root_dir(&mnt_fs, "bin")?;
    cp_root(&init_elf, &mnt_fs.join("sbin/init"))?;
    cp_root(&shell_elf, &mnt_fs.join("bin/sh"))?;

    // ── 5c. Copy staged rootfs firmware onto the root partition ──
    // `cargo narf build image` populated target/rootfs-firmware-staging/lib/firmware/
    // with every blob NOT matched by --initramfs-firmware globs.
    // Copy that whole tree onto the root partition so the kernel's
    // `firmware-scan-rootfs` initcall finds it at /lib/firmware/ after
    // `root-mount-auto` mounts the ext4 partition.
    //
    // Linux convention: /lib/firmware/ is the canonical search path
    // (linux/drivers/base/firmware_loader/main.c::fw_get_filesystem_firmware).
    let rootfs_fw_stage = target_dir
        .join("rootfs-firmware-staging")
        .join("lib")
        .join("firmware");
    if rootfs_fw_stage.exists() {
        mk_root_dir(&mnt_fs, "lib")?;
        mk_root_dir(&mnt_fs, "lib/firmware")?;
        // Walk the staging tree and copy each blob.
        let mut fw_copied = 0usize;
        let mut fw_bytes = 0u64;
        let mut fw_stack: Vec<PathBuf> = vec![rootfs_fw_stage.clone()];
        while let Some(dir) = fw_stack.pop() {
            let rel_dir = dir
                .strip_prefix(&rootfs_fw_stage)
                .unwrap_or(std::path::Path::new(""));
            let entries = std::fs::read_dir(&dir)
                .with_context(|| format!("read_dir fw-staging {}", dir.display()))?;
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let ft = entry.file_type()?;
                if ft.is_dir() {
                    fw_stack.push(path);
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                let fname = entry.file_name();
                let rel_path = rel_dir.join(&fname);
                let rel_str = rel_path
                    .to_str()
                    .ok_or_else(|| anyhow!("firmware path not valid UTF-8"))?;
                let dst_rel = format!("lib/firmware/{}", rel_str.replace('\\', "/"));
                // Ensure parent dir exists on the mounted partition.
                if let Some(parent) = std::path::Path::new(&dst_rel).parent() {
                    if !parent.as_os_str().is_empty() {
                        mk_root_dir(&mnt_fs, parent.to_str().unwrap_or(""))?;
                    }
                }
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                cp_root(&path, &mnt_fs.join(&dst_rel))?;
                fw_copied += 1;
                fw_bytes += size;
            }
        }
        println!(
            "  root partition: copied {} firmware blob(s) ({:.1} MiB) to /lib/firmware/",
            fw_copied,
            fw_bytes as f64 / (1024.0 * 1024.0),
        );
    } else {
        println!("  root partition: no staged rootfs firmware (run `cargo narf build image` first, or no firmware imported)");
    }

    // ── 6. Unmount + sync ────────────────────────────────────────
    let _ = Command::new("sync").status();
    let st = Command::new("sudo")
        .args(["umount", mnt_esp.to_str().unwrap()])
        .status()?;
    if !st.success() {
        eprintln!("warning: umount ESP returned {st}");
    }
    let st = Command::new("sudo")
        .args(["umount", mnt_fs.to_str().unwrap()])
        .status()?;
    if !st.success() {
        eprintln!("warning: umount root returned {st}");
    }
    let _ = Command::new("sync").status();

    // ── 7. Install Limine BIOS stage for legacy boot ─────────────
    // UEFI works via /EFI/BOOT/BOOTX64.EFI (already copied). Legacy
    // BIOS needs a separate `limine bios-install` to write the
    // bootloader's stage 1 + stage 2 onto the MBR + a reserved
    // sector range. Skipped silently if `limine` isn't on PATH —
    // UEFI-only USBs still boot.
    let st = Command::new("sudo")
        .args(["limine", "bios-install", &dev])
        .status();
    match st {
        Ok(s) if s.success() => println!("Limine BIOS stage installed."),
        Ok(s) => eprintln!("limine bios-install returned {s} — UEFI-only boot will still work"),
        Err(_) => eprintln!("limine binary not on PATH — UEFI-only boot will still work"),
    }

    println!();
    println!("✓ {} is ready. Plug into the target laptop and boot.", dev);
    println!(
        "  Kernel cmdline: {}",
        cmdline_with_disk_policy(
            &format!("quiet root=PARTLABEL={}", args.root_label),
            args.allow_all_disks
        )
    );
    Ok(())
}

fn partition_paths(dev: &str) -> (String, String) {
    // /dev/sda  → /dev/sda1 + /dev/sda2
    // /dev/nvme0n1 → /dev/nvme0n1p1 + /dev/nvme0n1p2
    // /dev/mmcblk0 → /dev/mmcblk0p1 + /dev/mmcblk0p2
    let needs_p = dev
        .chars()
        .last()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false);
    let sep = if needs_p { "p" } else { "" };
    (format!("{}{}1", dev, sep), format!("{}{}2", dev, sep))
}

fn write_as_root(dst: &Path, contents: &str) -> Result<()> {
    // Write to a temp file the build user owns, then `sudo cp` it
    // into place.
    let tmp = std::env::temp_dir().join(format!("narf-disk-write-{}", std::process::id()));
    std::fs::write(&tmp, contents)?;
    let st = Command::new("sudo")
        .args(["cp", tmp.to_str().unwrap(), dst.to_str().unwrap()])
        .status()?;
    let _ = std::fs::remove_file(&tmp);
    if !st.success() {
        bail!("write_as_root({}) failed with {st}", dst.display());
    }
    Ok(())
}

fn mk_root_dir(mnt: &Path, sub: &str) -> Result<()> {
    let p = mnt.join(sub);
    let st = Command::new("sudo")
        .args(["mkdir", "-p", p.to_str().unwrap()])
        .status()?;
    if !st.success() {
        bail!("mkdir {} failed", p.display());
    }
    Ok(())
}

fn cp_root(src: &Path, dst: &Path) -> Result<()> {
    let st = Command::new("sudo")
        .args(["cp", src.to_str().unwrap(), dst.to_str().unwrap()])
        .status()?;
    if !st.success() {
        bail!("cp {} -> {} failed", src.display(), dst.display());
    }
    Ok(())
}

/// Find the first USB-attached block device by reading lsblk.
fn detect_usb_device() -> Result<String> {
    let out = Command::new("lsblk")
        .args(["-ndo", "NAME,TRAN"])
        .output()
        .context("running lsblk")?;
    let s = String::from_utf8_lossy(&out.stdout);
    for line in s.lines() {
        let mut it = line.split_whitespace();
        let name = it.next().unwrap_or("");
        let tran = it.next().unwrap_or("");
        if tran == "usb" {
            return Ok(format!("/dev/{}", name));
        }
    }
    bail!("no USB-attached disk found via lsblk")
}

/// Returns true iff `dev` is a USB-attached block device.
fn is_usb_device(dev: &str) -> Result<bool> {
    let name = dev.trim_start_matches("/dev/");
    let out = Command::new("lsblk")
        .args(["-ndo", "TRAN", &format!("/dev/{}", name)])
        .output()
        .context("running lsblk for device check")?;
    let tran = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(tran == "usb")
}

fn sha256_file(p: &Path) -> Result<String> {
    let out = Command::new("sha256sum")
        .arg(p)
        .output()
        .context("sha256sum")?;
    let s = String::from_utf8_lossy(&out.stdout);
    Ok(s.split_whitespace().next().unwrap_or("").to_string())
}

fn sha256_first_n(dev: &str, n: u64) -> Result<String> {
    // dd to stdout, head -c N, sha256sum.
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "sudo dd if={} bs=1M count={} status=none | head -c {} | sha256sum",
            dev,
            n.div_ceil(1024 * 1024),
            n
        ))
        .output()
        .context("dd | sha256sum")?;
    let s = String::from_utf8_lossy(&out.stdout);
    Ok(s.split_whitespace().next().unwrap_or("").to_string())
}

/// Cargo may pass the external subcommand name as argv[1]. Accept
/// `cargo narf <group> <command>` and direct `cargo-narf <group>
/// <command>` invocation shapes. The deprecated `cargo xtask` alias
/// passes `__xtask_shim` as argv[1]; that prints the deprecation notice
/// once and forwards to the new frontend.
fn normalized_args() -> Vec<OsString> {
    let mut args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|arg| arg == "narf") {
        args.remove(1);
    }
    if args.get(1).is_some_and(|arg| arg == "__xtask_shim") {
        eprintln!(
            "cargo xtask is deprecated; use `cargo narf` instead \
             (e.g. `cargo narf build build` for the old `cargo xtask build`)"
        );
        args.remove(1);
    }
    args
}

/// Binary entry point (called from `crate::main`): parse the nested
/// `cargo narf` CLI, dispatch `pkg` to the packaging frontend, and
/// everything else through the flat internal `Cmd` dispatch in `run_flat`.
pub(crate) fn main() -> Result<()> {
    let cli = Cli::parse_from(normalized_args());
    match cli.command {
        TopCommand::Pkg(cmd) => crate::pkg::run(cli.repo.as_deref(), cmd),
        other => run_flat(to_flat(other)),
    }
}

fn run_flat(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::HostTest(args) => host_test_cmd(&args),
        Cmd::Report(args) => crate::report::run_report(args),
        Cmd::Passthrough(args) => passthrough_cmd(&args),
        Cmd::Relocs(args) => {
            let table = if args.patch {
                let t = relocs::patch(&args.elf)?;
                println!(
                    "cargo narf build relocs: patched {} sites into {}",
                    t.total(),
                    args.elf.display()
                );
                t
            } else {
                relocs::extract(&args.elf)?
            };
            if let Some(out) = args.out.as_ref() {
                std::fs::write(out, table.encode())?;
                println!(
                    "cargo narf build relocs: wrote {} bytes to {}",
                    table.encoded_len(),
                    out.display()
                );
            }
            Ok(())
        }
        Cmd::Kallsyms(args) => {
            if args.patch {
                kallsyms::patch(&args.elf)?;
            } else if args.print_slide.is_none() {
                let bytes = std::fs::read(&args.elf)?;
                let (_, stats, ex) = kallsyms::generate(&bytes)?;
                println!(
                    "cargo narf build kallsyms: {} symbols, {} names ({} truncated), table {} bytes",
                    stats.symbols, stats.names, ex.truncated, stats.total
                );
            }
            if let Some(raw) = args.print_slide.as_deref() {
                let raw = raw.trim();
                let slide = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => raw.parse(),
                }
                .with_context(|| format!("--print-slide {raw:?} is not a number"))?;
                let bytes = std::fs::read(&args.elf)?;
                print!("{}", kallsyms::render(&bytes, slide)?);
            }
            Ok(())
        }
        Cmd::ClippyChanged(args) => ci_clippy::run(&args, &workspace_root()?),
        Cmd::EmbeddedBudget(args) => embedded_budget::run(&args),
        Cmd::CrateRelease(args) => crate_release::run(&args, &workspace_root()?),
        Cmd::Affected(args) => {
            let root = workspace_root()?;
            affected::affected_cmd(&args, &root)
        }
        Cmd::KernelTestGroups(args) => ci_kernel_test_groups_cmd(&args),
        Cmd::BuildTestFixtures(args) => build_test_fixtures_cmd(&args),
        Cmd::BtrfsPostflight(args) => {
            // Unlike the in-job postflight, a missing image here is
            // an error, not a skip: the aggregate only invokes this
            // when a group uploaded an image, so its absence means
            // the artifact flow broke and must not read as a pass.
            if !args.image.is_file() {
                bail!(
                    "btrfs postflight image not found at {}",
                    args.image.display()
                );
            }
            verify_btrfs_image(&args.image)
        }
        Cmd::Build(args) => {
            cargo_build(&args, &workspace_root()?)?;
            Ok(())
        }
        Cmd::EfiImage(args) => efi_image::run(&args),
        Cmd::BzImage(args) => bzimage_image::run(&args),
        Cmd::AndroidBootImage(args) => android_boot_image(&args),
        Cmd::BuildModule(args) => {
            if !ci_build_module_selected(
                &args.package,
                std::env::var("CI_BUILD_MODULE_CRATES").ok().as_deref(),
            )? {
                println!(
                    "cargo narf build build-module: skipping {} (its .ko compiles nothing this diff changed)",
                    args.package
                );
                return Ok(());
            }
            build_module(&args, &workspace_root()?)?;
            Ok(())
        }
        Cmd::AttachModuleSignature(args) => {
            let signatures = ModuleSignatureFiles::new(
                args.signature.as_ref(),
                args.public_key.as_ref(),
                args.mldsa_signature.as_ref(),
                args.mldsa_public_key.as_ref(),
            )?;
            sign_module(&args.module, &signatures)?;
            println!(
                "cargo narf build attach-module-signature: attached verified {} trailer to {}",
                signatures.describe(),
                args.module.display()
            );
            Ok(())
        }
        Cmd::Run(args) => run_cmd(&args),
        Cmd::Test(test) => {
            let TestArgs {
                build: mut args,
                subsystem,
                exclude_subsystem,
                kernel_tests_only,
                split,
                prebuilt,
            } = test;
            if prebuilt.is_some() && !kernel_tests_only {
                bail!(
                    "--prebuilt requires --kernel-tests-only: phase 2 boots a \
                     production image, which a prebuilt kernel-test ELF is not"
                );
            }
            if let Some(kernel) = &prebuilt {
                if !kernel.is_file() {
                    bail!("--prebuilt kernel not found at {}", kernel.display());
                }
            }
            // Comma-separated subsystem filters (prefix-matched in-kernel)
            // are threaded onto the cmdline: `test_subsystem=a,b,c`
            // selects, `test_subsystem_exclude=a,b,c` removes matches from
            // the selection (or from the whole suite). Each list is
            // validated before it is trusted on a kernel cmdline.
            let mut filter_parts: Vec<String> = Vec::new();
            if let Some(subsystem) = &subsystem {
                validate_test_subsystems(subsystem)?;
                filter_parts.push(format!("test_subsystem={subsystem}"));
            }
            if let Some(exclude_subsystem) = &exclude_subsystem {
                validate_test_subsystems(exclude_subsystem)?;
                filter_parts.push(format!("test_subsystem_exclude={exclude_subsystem}"));
            }
            let prior_append = std::env::var_os("XTASK_QEMU_APPEND");
            // Split mode applies the filters itself, per group boot, on
            // top of the untouched prior append (see
            // `run_kernel_test_phase_split`); pre-applying them here
            // would hand every group the caller's whole selection.
            if !filter_parts.is_empty() && !split {
                let mut append = prior_append
                    .as_ref()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !append.is_empty() {
                    append.push(' ');
                }
                append.push_str(&filter_parts.join(" "));
                std::env::set_var("XTASK_QEMU_APPEND", append);
            }
            let result = (|| {
                // Phase 1: kernel-test feature on, run selected in-kernel smokes.
                let mut smoke_args = args.clone();
                if smoke_args.features.is_empty() {
                    smoke_args.features = "kernel-test".into();
                } else if !smoke_args.features.contains("kernel-test") {
                    smoke_args.features.push_str(",kernel-test");
                }
                ensure_feature(&mut smoke_args.features, "module-allow-unsigned");
                ensure_feature(&mut smoke_args.features, "narf-modules/firmware-test");
                // Gate on the kernel-test runner's exit status: a failing
                // smoke makes the runner exit_kernel(1), which this fails on.
                // Split mode boots once per subsystem group instead, so a
                // hang or crash costs one group's boot, not the phase.
                if split {
                    run_kernel_test_phase_split(
                        &smoke_args,
                        subsystem.as_deref(),
                        exclude_subsystem.as_deref(),
                        prebuilt.as_deref(),
                    )?;
                } else {
                    run_cmd_inner(&smoke_args, true, prebuilt.as_deref())?;
                }
                // Phase 2 rebuilds the NVMe fixture from pristine, so keep the
                // image the kernel tests themselves wrote (the shared-instance
                // subvolume writers) for the postflight to check too.
                let root = workspace_root().unwrap_or_else(|_| PathBuf::from("."));
                let _ = std::fs::copy(
                    root.join("target").join("narf-nvme-btrfs.img"),
                    root.join("target").join("narf-nvme-btrfs-kernel-test.img"),
                );
                if kernel_tests_only {
                    return Ok(());
                }
                // Phase 2: boot-smoke without kernel-test. Catches
                // regressions that smokes miss because they exercise modules
                // in isolation, not the full init flow. Strip the
                // kernel-test feature explicitly so the real init runs.
                args.features = without_kernel_test_features(&args.features);
                boot_smoke_cmd(&BootSmokeArgs {
                    build: args.clone(),
                    prebuilt: None,
                })?;
                // Verify NARF's on-disk btrfs writes are still Linux-consistent.
                verify_btrfs_write_interop()
            })();
            match prior_append {
                Some(value) => std::env::set_var("XTASK_QEMU_APPEND", value),
                None => std::env::remove_var("XTASK_QEMU_APPEND"),
            }
            result
        }
        Cmd::BootSmoke(args) => boot_smoke_cmd(&args),
        Cmd::SystemdPid1(args) => systemd_pid1_cmd(&args),
        Cmd::CachyosRootSmoke(args) => cachyos_root::run(&args),
        Cmd::BtrfsRootrwInterop(args) => btrfs_interop::run_cmd(&args),
        Cmd::BtrfsCrashSmoke(args) => btrfs_crash::run(&args),
        Cmd::BtrfsCycles(args) => btrfs_cycles::run(&args),
        Cmd::HibernateE2e(args) => hibernate_e2e::run(&args),
        Cmd::CtapE2e(args) => ctap_e2e::run(&args),
        Cmd::BtrfsHostRw(args) => btrfs_host::run(&args),
        Cmd::Ext4HostRw(args) => ext4_host::run(&args),
        Cmd::Ext4RootrwInterop(args) => ext4_interop::run_cmd(&args),
        Cmd::CachyosGate(args) => cachyos_gate::run(&args),
        Cmd::Http3Smoke(args) => http3_smoke::run(&args),
        Cmd::RunInteractive(args) => run_interactive_cmd(&args),
        Cmd::NvmePoweroffCheck(args) => nvme_poweroff_check_cmd(&args),
        Cmd::NetSmoke(args) => net_smoke_cmd(&args),
        Cmd::E1000ModuleNetSmoke(args) => e1000_module_net_smoke_cmd(&args),
        Cmd::FtdiModuleSerialSmoke(args) => ftdi_module_serial_smoke_cmd(&args),
        Cmd::NvmeModuleBlockSmoke(args) => nvme_module_block_smoke_cmd(&args),
        Cmd::UsbStorageModuleBlockSmoke(args) => usb_storage_module_block_smoke_cmd(&args),
        Cmd::IgbNetSmoke(args) => igb_net_smoke_cmd(&args),
        Cmd::NetPeer(args) => net_robust::net_peer_main(&args.sock, args.mask, args.long),
        Cmd::RedisSmoke(args) => redis_smoke_cmd(&args),
        Cmd::RedisBench(args) => redis_bench_cmd(&args),
        Cmd::StressBench(args) => stress_bench_cmd(&args),
        Cmd::PerfBench(args) => perf_bench_cmd(&args),
        Cmd::MtEchoBench(args) => mt_echo_bench_cmd(&args),
        Cmd::MuslDemo(args) => musl_demo_cmd(&args),
        Cmd::BpfBench(args) => bpf_bench::bpf_bench_cmd(&args),
        Cmd::Image(mut args) => {
            // Default-on boot-init for parity with `iso-boot`. An
            // image without it boots to the async-demo loop and
            // never spawns /init or /shell, which is almost never
            // what someone running `cargo narf build image` wants — they're
            // building an ISO to actually run.
            //
            // Default-on firmware-allow-unsigned so bring-up blobs
            // packed via `cargo narf firmware pack-firmware` load. Production
            // signed-key infrastructure isn't wired yet; until it
            // is, the bring-up arc needs unsigned acceptance.
            ensure_feature(&mut args.features, "boot-init");
            ensure_feature(&mut args.features, "firmware-allow-unsigned");
            image_cmd(&args)
        }
        Cmd::GrubImage(mut args) => {
            // Keep direct-GRUB media behaviour aligned with the normal image:
            // it should start the init/userspace path rather than only the
            // async demo, and current bring-up firmware remains unsigned.
            ensure_feature(&mut args.build.features, "boot-init");
            ensure_feature(&mut args.build.features, "firmware-allow-unsigned");
            grub_image_cmd(&args)
        }
        Cmd::IsoBoot(mut args) => {
            // Default-on boot-init so the ISO actually spawns the
            // userspace init + shell tasks; without it the kernel
            // halts at the async-demo exit gate before reaching
            // boot_userspace_init().
            ensure_feature(&mut args.features, "boot-init");
            ensure_feature(&mut args.features, "firmware-allow-unsigned");
            iso_boot_cmd(&args)
        }
        Cmd::DiskWrite(args) => disk_write_cmd(&args),
        Cmd::DiskWritePartitioned(args) => disk_write_partitioned_cmd(&args),
        Cmd::UsbImage(mut args) => {
            // Same kernel configuration as `cargo narf build image`.
            ensure_feature(&mut args.build.features, "boot-init");
            ensure_feature(&mut args.build.features, "firmware-allow-unsigned");
            usb_image::usb_image_cmd(&args)
        }
        Cmd::PackFirmware(args) => pack_firmware_cmd(&args),
        Cmd::ImportFirmware(args) => import_firmware_cmd(&args),
        Cmd::WifiFirmware(args) => wifi_firmware::run(args),
        Cmd::WifiFixtures(args) => wifi_fixture_tools::run(args),
        Cmd::Demo(mut args) => {
            if args.features.is_empty() {
                args.features = "kernel-test,user-mode-testbin".into();
            } else {
                if !args.features.contains("kernel-test") {
                    args.features.push_str(",kernel-test");
                }
                if !args.features.contains("user-mode-testbin") {
                    args.features.push_str(",user-mode-testbin");
                }
            }
            if args.display == "none" {
                args.display = match args.gpu_backend {
                    GpuBackend::Auto | GpuBackend::Virtio2d => "gtk".into(),
                    GpuBackend::Virgl => "gtk,gl=on".into(),
                };
            }
            run_cmd(&args)
        }
    }
}

/// Every package `cargo narf test host-test` can run. `ci affected`
/// selects the subset a diff can affect; unset `--packages` runs all.
pub(crate) const HOST_TEST_PACKAGES: &[&str] = &[
    "narf-lib",
    "narf-boot-protocol",
    "narf-hid",
    "narf-bpf-isa",
    "narf-bpf-verifier",
    "narf-bpf-jit",
    "narf-bpf-btf",
    "narf-kallsyms",
    "narf-firmware-lookup",
    "cargo-narf",
    "narf-module-rt",
    "narf-drivers-video-uvcvideo",
    "narf-crypto",
    "narf-driver-macros",
    "narf-login-core",
];

fn host_test_cmd(args: &HostTestArgs) -> Result<()> {
    let selected: Option<std::collections::BTreeSet<&str>> = match &args.packages {
        None => None,
        Some(list) => {
            let set: std::collections::BTreeSet<&str> = list
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            if set.is_empty() {
                bail!("host-test --packages is empty; omit it to run the whole suite");
            }
            for package in &set {
                if !HOST_TEST_PACKAGES.contains(package) {
                    bail!("host-test: unknown package `{package}`");
                }
            }
            Some(set)
        }
    };
    let want = |package: &str| selected.as_ref().is_none_or(|set| set.contains(package));
    let root = workspace_root()?;
    let suites: &[(&str, &[&str])] = &[
        (
            "kernel workspace host-safe crates",
            &[
                "test",
                "-p",
                "narf-lib",
                "-p",
                "narf-boot-protocol",
                "-p",
                "narf-hid",
                "-p",
                "narf-bpf-isa",
                "-p",
                "narf-bpf-verifier",
                "-p",
                "narf-bpf-jit",
                // The BTF parser. Its input comes straight from a syscall
                // argument, so its negative tests are the whole point and CI
                // must run them on every push, not only when a kernel boots.
                "-p",
                "narf-bpf-btf",
                // The `/proc/kallsyms` table format. Its decoder reads bytes
                // the build wrote into the image and must never panic on a
                // corrupt or stale table; the encoder must match Linux's
                // token algorithm. Both are pure and host-testable.
                "-p",
                "narf-kallsyms",
                // The distro firmware loader's core: zstd decompression of
                // root-owned `/lib/firmware/*.zst`, Linux's path/suffix
                // order, and the signed-vs-raw admission rule. Its
                // truncated/corrupt/oversized cases are the point.
                "-p",
                "narf-firmware-lookup",
                // cargo-narf itself: `bench_stats` implements the §8 protocol, and
                // its distribution functions are anchored on closed forms
                // (Cauchy at ν=1, the ν=2 closed form, the normal at ±1.96).
                // A wrong tail there does not fail loudly — it silently
                // invalidates every perf conclusion drawn through it. Its
                // os-release detection and command construction (the `pkg`
                // group) must remain host-safe.
                "-p",
                "cargo-narf",
                // The loadable-module runtime: its executor, locks and
                // console splitting run against host stand-ins for the KABI,
                // so the concurrency and UTF-8 cases are checked on every
                // push rather than only inside a booted kernel.
                "-p",
                "narf-module-rt",
                // The UVC codec both webcam drivers link (built-in and
                // `uvcvideo.ko`): format, frame and alternate-setting
                // selection run on every push, since QEMU has no USB
                // camera to exercise them in a booted kernel.
                "-p",
                "narf-drivers-video-uvcvideo",
            ],
        ),
        (
            // Its own invocation: with the default `kernel` feature the crate
            // pulls in the kernel graph and cannot build for the host, and in
            // the shared invocation above cargo would unify that feature on.
            // Without it this is the algorithm set a loadable module links,
            // plus the module-installed entropy source.
            "kernel-free narf-crypto",
            &["test", "-p", "narf-crypto", "--no-default-features"],
        ),
        (
            // Its own invocation too: the `module` feature selects the
            // `narf_driver!` module-glue expansion (including the generated
            // `narf_module_exit`) in the macro crate's own test suite, and
            // must not leak onto the crates in the shared invocation above.
            "narf-driver-macros module expansion",
            &["test", "-p", "narf-driver-macros", "--features", "module"],
        ),
        (
            "isolated login-core workspace",
            &["test", "--manifest-path", "userspace/login-core/Cargo.toml"],
        ),
    ];

    for (name, args) in suites {
        // Package selection: the shared suite keeps only selected
        // `-p` packages; a single-package suite runs only when its
        // package is selected. Skipped suites are named, not silent.
        let mut run_args: Vec<&str> = Vec::new();
        let mut i = 0;
        let mut suite_packages = 0;
        while i < args.len() {
            if args[i] == "-p" && i + 1 < args.len() {
                suite_packages += 1;
                if want(args[i + 1]) {
                    run_args.push(args[i]);
                    run_args.push(args[i + 1]);
                }
                i += 2;
            } else {
                run_args.push(args[i]);
                i += 1;
            }
        }
        if suite_packages == 0 && !want("narf-login-core") {
            eprintln!("host-test: {name} SKIPPED (not selected — not a pass)");
            continue;
        }
        if suite_packages > 0 && !run_args.contains(&"-p") {
            eprintln!("host-test: {name} SKIPPED (not selected — not a pass)");
            continue;
        }
        eprintln!("host-test: {name}");
        let status = Command::new("cargo")
            .args(&run_args)
            .current_dir(&root)
            .status()
            .with_context(|| format!("failed to launch {name}"))?;
        if !status.success() {
            bail!("{name} failed with {status}");
        }
    }
    Ok(())
}

/// Source guard: the DEVICE address must never be dereferenced.
///
/// `DmaAddr::raw()` has to yield a `u64` — device registers and descriptor
/// fields need the integer — and any `u64` casts to a pointer, so the type
/// system cannot forbid `buf.dma_addr().raw() as *mut T` on its own.
///
/// The FIRST version of this guard matched only the contiguous one-line
/// literal, and an external review found ~15 live violations it was passing
/// over: the value gets laundered through a local (`let phys =
/// buf.dma_addr().raw();` … `(phys + off) as *mut T`), through a second hop
/// (`let resp = pool + 0x1000;`), or simply wrapped so the cast lands on a
/// different line. A guard that reports clean while the bug class is live is
/// worse than no guard, because the migration was signed off on its say-so.
///
/// So this scans STATEMENTS (split on `;`, so wrapping cannot hide a cast)
/// and taints locals bound from `dma_addr()`, following `let y = x + …`
/// aliases transitively. The CPU-side spelling is `cpu_ptr` / `cpu_mut_ptr`
/// / `_at`.
///
/// Two spellings are NOT the tainted local and must not be read as it: a
/// pattern constructor (`let Some(init)` binds `init`, not `Some`) and a
/// path segment or field sharing the local's name (`core::ptr::…` is not
/// a local called `ptr`). Reading either as the local flagged AHCI's
/// boxed-controller reference and its MMIO volatile accesses, neither of
/// which is a device address.
#[cfg(test)]
mod dma_addr_source_guard {
    use std::path::{Path, PathBuf};

    fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if name != "target" && name != ".git" {
                    rust_sources(&p, out);
                }
            } else if name.ends_with(".rs") {
                out.push(p);
            }
        }
    }

    /// Strip `//` comments so prose quoting the banned shape (including this
    /// module's own docs) cannot trip the scan.
    fn decomment(src: &str) -> String {
        src.lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//") && !t.starts_with('*')
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn is_ident_char(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }

    /// Whole-identifier search: `phys` must not match inside `rx_phys`.
    /// A path segment (`core::ptr::…`) or field (`self.ptr`) that happens
    /// to share a tainted local's name is not that local, so those
    /// occurrences do not count; a bare `ptr` still does.
    fn mentions(hay: &str, ident: &str) -> bool {
        let mut from = 0;
        while let Some(i) = hay[from..].find(ident) {
            let a = from + i;
            let b = a + ident.len();
            let before = &hay[..a];
            let before_ok = a == 0 || !before.chars().next_back().is_some_and(is_ident_char);
            let after_ok = b >= hay.len() || !hay[b..].chars().next().is_some_and(is_ident_char);
            let path_or_field =
                before.ends_with("::") || (before.ends_with('.') && !before.ends_with(".."));
            if before_ok && after_ok && !path_or_field {
                return true;
            }
            from = b;
        }
        false
    }

    /// The identifier a `let` binds, if this is a binding.
    ///
    /// A pattern's constructor is not a binding: `let Some(init) = …`
    /// binds `init`, and tainting `Some` instead flagged every later
    /// `Some(d) => &**d as *const Ahci` in the file. So scan the pattern
    /// (the part before `=`) for its first binding-shaped identifier —
    /// lowercase or `_`-led, per Rust naming convention — skipping
    /// constructors and `mut`/`ref`. A lone uppercase name is still a
    /// plain binding (`let PHYS = …`), not a constructor, when nothing
    /// but a type annotation follows it. A tuple/slice pattern binds
    /// several names and the first is not necessarily the device one
    /// (`let (cpu, bus, len) = (cpu_ptr, dma_addr, len)`), so it binds
    /// nothing here rather than guessing.
    fn bound_name(stmt: &str) -> Option<&str> {
        let rest = stmt.trim_start().strip_prefix("let ")?;
        let rest = rest.strip_prefix("mut ").unwrap_or(rest);
        if rest.starts_with(['(', '[']) {
            return None;
        }
        let pattern = rest.split('=').next().unwrap_or(rest);
        let mut from = 0;
        while from < pattern.len() {
            let start = pattern[from..].find(|c: char| c.is_alphabetic() || c == '_')? + from;
            let end = pattern[start..]
                .find(|c: char| !is_ident_char(c))
                .map_or(pattern.len(), |i| start + i);
            let name = &pattern[start..end];
            from = end;
            if matches!(name, "mut" | "ref" | "_") {
                continue;
            }
            if name
                .chars()
                .next()
                .is_some_and(|c| c.is_lowercase() || c == '_')
            {
                return Some(name);
            }
            // Uppercase: a constructor (`Some(…)`, `Foo { … }`) unless it
            // is the whole pattern, optionally with a type annotation.
            let after = pattern[end..].trim_start();
            if after.is_empty() || after.starts_with(':') {
                return Some(name);
            }
        }
        None
    }

    #[test]
    fn bound_name_reads_the_binding_not_the_constructor() {
        assert_eq!(bound_name("let phys = buf"), Some("phys"));
        assert_eq!(bound_name("let mut g = slot.lock()"), Some("g"));
        assert_eq!(
            bound_name("let Some(init) = &self._init_dma else"),
            Some("init")
        );
        assert_eq!(bound_name("let Ok(phys) = alloc()"), Some("phys"));
        assert_eq!(bound_name("let (cpu, bus, len) = triple"), None);
        assert_eq!(bound_name("let PHYS = phys"), Some("PHYS"));
        assert_eq!(bound_name("let Ok(()) = flush()"), None);
        assert_eq!(bound_name("phys = other"), None);
    }

    #[test]
    fn mentions_ignores_path_segments_and_fields() {
        assert!(mentions("(ptr + off)", "ptr"));
        assert!(mentions("..ptr", "ptr"));
        assert!(!mentions("core::ptr::read_volatile(x)", "ptr"));
        assert!(!mentions("self.ptr", "ptr"));
        assert!(!mentions("rx_phys", "phys"));
    }

    /// Conversions that yield a dereferenceable pointer or a CPU address, so
    /// a name bound from one is not a device address.
    const SANCTIONED: &[&str] = &[
        "ioremap(",
        "kernel_ptr",
        "kernel_mut_ptr",
        "cpu_ptr",
        "cpu_mut_ptr",
        "as_ptr(",
        "as_mut_ptr(",
    ];

    /// Statements that turn a device address into a physical one:
    /// `PhysAddr::new(buf.dma_addr().raw())`, or the same through locals.
    ///
    /// The two are equal only without translation. Behind an IOMMU the
    /// result names some other page of RAM, and `kernel_ptr` then hands out
    /// a perfectly valid pointer to it, which is how the virtqueue rings
    /// were written. Taint is followed inside one function, where a local's
    /// name means one thing.
    fn device_addresses_used_as_physical(src: &str) -> Vec<String> {
        // Split so this file does not match its own detector.
        let phys = concat!("PhysAddr", "::new(");
        let device = |s: &str| {
            s.contains(concat!("dma_addr", "()")) || s.contains(concat!("dma_addr", "_at("))
        };
        let text = decomment(src);
        let mut offenders = Vec::new();
        let mut tainted: Vec<&str> = Vec::new();
        for stmt in text.split([';', '}', '{']) {
            if mentions(stmt, "fn") {
                tainted.clear();
            }
            for (at, _) in stmt.match_indices(phys) {
                let arg = &stmt[at + phys.len()..];
                let mut depth = 1u32;
                let end = arg.find(|c: char| {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                });
                let arg = &arg[..end.unwrap_or(arg.len())];
                if device(arg) || tainted.iter().any(|t| mentions(arg, t)) {
                    offenders.push(stmt.split_whitespace().collect::<Vec<_>>().join(" "));
                    break;
                }
            }
            let Some(name) = bound_name(stmt) else {
                continue;
            };
            // The value alone: `let a = other;` names `a` and does not read it.
            let value = stmt.split_once('=').map_or("", |(_, value)| value);
            let dirty = device(value) || tainted.iter().any(|t| mentions(value, t));
            tainted.retain(|t| *t != name);
            if dirty && !SANCTIONED.iter().any(|k| stmt.contains(k)) {
                tainted.push(name);
            }
        }
        offenders
    }

    #[test]
    fn a_device_address_is_followed_into_a_physical_one() {
        let bad = concat!(
            "fn f() { let a = buf.dma_addr",
            "().raw(); let b = a + 16; let p = PhysAddr",
            "::new(b).kernel_mut_ptr::<u8>(); }",
        );
        assert_eq!(device_addresses_used_as_physical(bad).len(), 1);
        let direct = concat!("let p = PhysAddr", "::new(buf.dma_addr", "_at(8).raw());");
        assert_eq!(device_addresses_used_as_physical(direct).len(), 1);
        // A new binding made from the old one is still the device's address.
        let rebound = concat!(
            "let a = buf.dma_addr",
            "().raw(); let a = a + 16; PhysAddr",
            "::new(a);",
        );
        assert_eq!(device_addresses_used_as_physical(rebound).len(), 1);
        // The name means something else in the next function, after a new
        // binding, and as a field.
        for good in [
            concat!(
                "fn f() { let a = buf.dma_addr",
                "().raw(); } fn g(a: u64) { PhysAddr",
                "::new(a); }",
            ),
            concat!(
                "let a = buf.dma_addr",
                "().raw(); let a = frame.raw(); PhysAddr",
                "::new(a);",
            ),
            concat!("let a = buf.dma_addr", "(); PhysAddr", "::new(self.a);"),
            concat!(
                "write(REG, buf.dma_addr",
                "().raw()); PhysAddr",
                "::new(base);"
            ),
        ] {
            assert!(device_addresses_used_as_physical(good).is_empty(), "{good}");
        }
    }

    #[test]
    fn device_address_is_never_taken_for_a_physical_one() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root, &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut offenders = Vec::new();
        for f in &files {
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            let name = f.strip_prefix(&root).unwrap_or(f).display();
            for stmt in device_addresses_used_as_physical(&raw) {
                offenders.push(format!("{name}: {stmt}"));
            }
        }
        assert!(
            offenders.is_empty(),
            "a DEVICE address became a PhysAddr — use the buffer's phys_addr(), \
             or cpu_ptr/cpu_mut_ptr/_at for CPU access:\n{}",
            offenders.join("\n")
        );
    }

    /// Files whose compiler fences order no memory a device reads: a key wiped
    /// from the stack, and the fences around one full-system barrier.
    const COMPILER_FENCE_FILES: &[&str] = &[
        "drivers/storage/sdhci/src/sdhci/rpmb.rs",
        "drivers/gpu/src/scanout_access.rs",
    ];

    /// A driver that means "the device must see this first" needs
    /// `barrier::dma_wmb` and its siblings. `compiler_fence` in that place
    /// works on x86_64 and is no barrier at all on aarch64, where the CPU
    /// reorders what the compiler kept in order. The Intel GPU files use it
    /// between register accesses, which their accessors order anyway.
    #[test]
    fn drivers_do_not_order_a_device_with_a_compiler_fence() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root.join("bus/src"), &mut files);
        rust_sources(&root.join("drivers"), &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut offenders = Vec::new();
        for f in &files {
            let name = f.strip_prefix(&root).unwrap_or(f).display().to_string();
            if name.starts_with("drivers/gpu/src/intel_")
                || COMPILER_FENCE_FILES.contains(&name.as_str())
            {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            for (n, line) in raw.lines().enumerate() {
                let code = line.split("//").next().unwrap_or(line);
                if code.contains(concat!("compiler_", "fence(")) {
                    offenders.push(format!("{name}:{}", n + 1));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "use narf_arch::barrier or narf_driver_macros::barrier \
             (dma_wmb/dma_rmb/dma_mb) to order memory against a device:\n{}",
            offenders.join("\n")
        );
    }

    /// Register accesses whose address is a physical one: an accessor of
    /// `narf_arch::mmio` given `base.raw()`, or an `MmioRegion` whose
    /// `virt` is.
    ///
    /// The kernel maps no MMIO at its physical address, so such an access
    /// faults, or reaches whatever user page has that address.
    fn physical_addresses_used_as_registers(src: &str) -> Vec<String> {
        let raw = concat!(".raw", "()");
        let text = decomment(src);
        let mut offenders = Vec::new();
        for (at, call) in text.match_indices("mmio::") {
            let rest = &text[at + call.len()..];
            let Some(open) = rest.find('(') else {
                continue;
            };
            let name = &rest[..open];
            let width = name
                .strip_prefix("read")
                .or_else(|| name.strip_prefix("write"));
            if !matches!(width, Some("8" | "16" | "32" | "64")) {
                continue;
            }
            // The address is the first argument.
            let mut depth = 0u32;
            let end = rest[open + 1..].find(|c: char| match c {
                '(' => {
                    depth += 1;
                    false
                }
                ')' if depth > 0 => {
                    depth -= 1;
                    false
                }
                ')' | ',' => depth == 0,
                _ => false,
            });
            let arg = &rest[open + 1..];
            let arg = &arg[..end.unwrap_or(arg.len())];
            if arg.contains(raw) {
                offenders.push(format!("mmio::{name}({arg})"));
            }
        }
        for line in text.lines() {
            let field = line.trim();
            if field.starts_with("virt: ") && field.contains(raw) {
                offenders.push(field.to_string());
            }
        }
        offenders
    }

    #[test]
    fn a_physical_register_address_is_recognised() {
        for bad in [
            concat!("mmio::read32(self.base.raw", "() + off)"),
            concat!("narf_arch::mmio::write8(\n a.raw", "() + (r << 2), v)"),
            concat!("virt: phys.raw", "(),"),
        ] {
            assert_eq!(physical_addresses_used_as_registers(bad).len(), 1, "{bad}");
        }
        for good in [
            "mmio::read32(self.base + off)",
            concat!("mmio::write64(self.regs + LO, buf.phys_addr().raw", "())"),
            concat!("phys: bar.raw", "(),"),
            "mmio::claim(x)",
        ] {
            assert!(
                physical_addresses_used_as_registers(good).is_empty(),
                "{good}"
            );
        }
    }

    #[test]
    fn registers_are_never_reached_at_their_physical_address() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root, &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut offenders = Vec::new();
        for f in &files {
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            let name = f.strip_prefix(&root).unwrap_or(f).display();
            for access in physical_addresses_used_as_registers(&raw) {
                offenders.push(format!("{name}: {access}"));
            }
        }
        assert!(
            offenders.is_empty(),
            "a PHYSICAL address is used as a register pointer — map the window with \
             narf_bus::claim_mmio (devicetree, ACPI) or narf_bus::map_bar (PCI) and \
             use the region it returns:\n{}",
            offenders.join("\n")
        );
    }

    /// Whether a source maps Device memory with the unchecked `ioremap`.
    /// `ioremap_window` takes a claimed window, so it does not count.
    fn maps_device_memory_unchecked(src: &str) -> bool {
        let text = decomment(src);
        text.contains(concat!("MmioAttrs::", "Device")) && text.contains(concat!("ior", "emap("))
    }

    #[test]
    fn an_unchecked_device_mapping_is_recognised() {
        assert!(maps_device_memory_unchecked(concat!(
            "let m = ior",
            "emap(p, 4096, MmioAttrs::",
            "Device);"
        )));
        assert!(!maps_device_memory_unchecked(concat!(
            "let m = ioremap_window(&w, MmioAttrs::",
            "Device);"
        )));
        assert!(!maps_device_memory_unchecked(concat!(
            "let m = ior",
            "emap(p, 16, MmioAttrs::WriteBack);"
        )));
    }

    /// `ioremap` maps what it is told to, System RAM included. A driver's
    /// register window comes from a devicetree, ACPI or a BAR, so it goes
    /// through `claim_mmio` or `map_bar`, which refuse a description that
    /// names RAM or registers that another driver holds.
    #[test]
    fn drivers_claim_the_register_windows_they_map() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root.join("drivers"), &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut offenders = Vec::new();
        for f in &files {
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            if maps_device_memory_unchecked(&raw) {
                offenders.push(f.strip_prefix(&root).unwrap_or(f).display().to_string());
            }
        }
        assert!(
            offenders.is_empty(),
            "map a register window with narf_bus::claim_mmio or narf_bus::map_bar, and \
             memory the firmware kept with narf_bus::claim_firmware, not with \
             ioremap:\n{}",
            offenders.join("\n")
        );
    }

    /// The drivers whose registers lie in a range that another driver holds
    /// or maps as well, so that they may not reserve it. Each says at the
    /// call who the others are.
    const MAPS_REGISTERS_UNRESERVED: [&str; 10] = [
        "drivers/gpu/src/amdgpu_cp_navi22.rs",
        "drivers/gpu/src/amdgpu_mes12_hw.rs",
        "drivers/gpu/src/intel_gpu_lt_phy.rs",
        "drivers/platform/src/amd_pmc.rs",
        "drivers/platform/src/amd_pmc_debugfs.rs",
        "drivers/platform/src/amd_smu.rs",
        "drivers/platform/src/edac/igen6.rs",
        "drivers/platform/src/intel_pmc_core.rs",
        "drivers/platform/src/pcc.rs",
        "drivers/soc/qcom/src/io.rs",
    ];

    /// Whether a source maps a register window without reserving it.
    fn maps_registers_unreserved(src: &str) -> bool {
        let text = decomment(src);
        [
            concat!("map_mmio_", "shared("),
            concat!("map_firmware_", "shared("),
            concat!("claim_device_", "window("),
            concat!("claim_firmware_", "window("),
        ]
        .iter()
        .any(|call| text.contains(call))
    }

    #[test]
    fn an_unreserved_mapping_is_recognised() {
        for bad in [
            concat!("unsafe { narf_bus::map_mmio_", "shared(phys, 4) }"),
            concat!("ioremap_cap::claim_device_", "window(phys, 4)"),
        ] {
            assert!(maps_registers_unreserved(bad), "{bad}");
        }
        for good in [
            "unsafe { narf_bus::claim_mmio(phys, 4, path) }",
            concat!("// not map_mmio_", "shared(phys, 4)"),
        ] {
            assert!(!maps_registers_unreserved(good), "{good}");
        }
    }

    /// Two drivers that get the same registers work against each other, and
    /// neither can tell. A driver that maps a window without reserving it has
    /// to be in the list, and leaves the list when it no longer does.
    #[test]
    fn drivers_reserve_the_register_windows_they_map() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root.join("drivers"), &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut found = Vec::new();
        for f in &files {
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            if maps_registers_unreserved(&raw) {
                found.push(f.strip_prefix(&root).unwrap_or(f).display().to_string());
            }
        }
        found.sort();
        assert_eq!(
            found, MAPS_REGISTERS_UNRESERVED,
            "a register window is reserved with narf_bus::claim_mmio or \
             narf_bus::claim_firmware. Only a range that several drivers use is \
             mapped without, and its driver is in MAPS_REGISTERS_UNRESERVED"
        );
    }

    /// The drivers that use I/O ports which somebody else reserved. The two of
    /// the PC keyboard controller: the kernel reserves its ports as
    /// `keyboard`, as Linux does. PCC: two channels may ring one doorbell. The
    /// 8250: its probes claim the ports, and handles are made over them later.
    const USES_PORTS_UNRESERVED: [&str; 4] = [
        "drivers/input/src/i8042.rs",
        "drivers/input/src/i8042_mouse.rs",
        "drivers/platform/src/pcc.rs",
        "drivers/serial/src/uart_8250.rs",
    ];

    /// Whether a source uses I/O ports without reserving them.
    fn uses_ports_unreserved(src: &str) -> bool {
        let text = decomment(src);
        let raw = [
            concat!("io_", "port::"),
            concat!("\"in ", "al, dx\""),
            concat!("\"in ", "ax, dx\""),
            concat!("\"in ", "eax, dx\""),
            concat!("\"out ", "dx, al\""),
            concat!("\"out ", "dx, ax\""),
            concat!("\"out ", "dx, eax\""),
        ]
        .iter()
        .any(|access| text.contains(access));
        let claims = text.contains(concat!("claim_", "ports("));
        (raw && !claims) || text.contains(concat!("PortRegion::", "shared("))
    }

    #[test]
    fn an_unreserved_port_is_recognised() {
        for bad in [
            concat!("unsafe { narf_arch::x86_64::io_", "port::inb(0x2E) }"),
            concat!("asm!(\"out ", "dx, al\", in(\"dx\") port)"),
            concat!("unsafe { PortRegion::", "shared(0x2E, 2) }"),
        ] {
            assert!(uses_ports_unreserved(bad), "{bad}");
        }
        for good in [
            "narf_bus::claim_ports(0x2E, 2, name)?.region().read8(0)",
            concat!(
                "let ports = narf_bus::claim_ports(base, 2, name)?;\n",
                "unsafe { io_",
                "port::inb(base) }"
            ),
            concat!("// io_", "port::inb(0x2E)"),
        ] {
            assert!(!uses_ports_unreserved(good), "{good}");
        }
    }

    /// A port has no page and no capability, so its reservation is all that
    /// keeps two drivers off one device. The rule is that of
    /// [`drivers_reserve_the_register_windows_they_map`].
    #[test]
    fn drivers_reserve_the_ports_they_use() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root.join("drivers"), &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut found = Vec::new();
        for f in &files {
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            if uses_ports_unreserved(&raw) {
                found.push(f.strip_prefix(&root).unwrap_or(f).display().to_string());
            }
        }
        found.sort();
        assert_eq!(
            found, USES_PORTS_UNRESERVED,
            "I/O ports are reserved with narf_bus::claim_ports, \
             narf_bus::claim_ports_muxed or narf_bus::map_io_bar. Only ports that \
             somebody else reserved are used without, and their driver is in \
             USES_PORTS_UNRESERVED"
        );
    }

    /// Interrupt handlers installed without saying whose memory they touch.
    fn undeclared_handlers(src: &str) -> usize {
        let text = decomment(src);
        [
            concat!("install_", "handler("),
            concat!("install_", "handler_named("),
        ]
        .iter()
        .map(|call| text.matches(call).count())
        .sum()
    }

    #[test]
    fn an_undeclared_handler_is_recognised() {
        let bad = concat!(
            "narf_interrupts::install_",
            "handler(v, isr); dispatch::install_",
            "handler_named(v, \"x\", 0, isr);",
        );
        assert_eq!(undeclared_handlers(bad), 2);
        for good in [
            "install_handler_named_domain(v, \"x\", 0, isr, 9)",
            "install_handler_named_domain_once(v, \"x\", isr, 9)",
            "action.install(v)",
        ] {
            assert_eq!(undeclared_handlers(good), 0, "{good}");
        }
    }

    /// A handler that declares no domain is denied every driver's memory,
    /// its own driver's too, on a machine that enforces them. The two calls
    /// that declare none are for the kernel core; a driver uses
    /// `narf_interrupts::IrqAction` or `install_handler_named_domain`, and so
    /// does the bus, whose handlers stand in for drivers'.
    #[test]
    fn drivers_declare_the_domain_of_their_interrupt_handlers() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root.join("bus/src"), &mut files);
        rust_sources(&root.join("drivers"), &mut files);
        assert!(files.len() > 100, "the source walk found nothing");
        let mut offenders = Vec::new();
        for f in &files {
            // A test's handler touches the test's own statics.
            let file = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file.contains("test") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            if undeclared_handlers(&raw) > 0 {
                offenders.push(f.strip_prefix(&root).unwrap_or(f).display().to_string());
            }
        }
        assert!(
            offenders.is_empty(),
            "an interrupt handler declares no protection domain — install it with \
             narf_interrupts::IrqAction:\n{}",
            offenders.join("\n")
        );
    }

    /// Whether `src` starts a kernel task without declaring its domain.
    fn spawns_undeclared(src: &str) -> bool {
        let text = decomment(src);
        for call in ["scheduler::spawn", "irq_thread::spawn_irq_thread"] {
            for (at, _) in text.match_indices(call) {
                // The rest of the function's name, up to its arguments.
                let rest = &text[at + call.len()..];
                let end = rest.find(|c| !is_ident_char(c)).unwrap_or(rest.len());
                if rest[end..].starts_with('(') && !rest[..end].ends_with("_in_domain") {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn an_undeclared_task_is_recognised() {
        for bad in [
            "narf_scheduler::spawn(pump());",
            "narf_scheduler::spawn_with_spec(\n pump(), spec);",
            "narf_interrupts::irq_thread::spawn_irq_thread(v, pump);",
            "narf_scheduler::spawn_in_domain(a, d); narf_scheduler::spawn(b);",
        ] {
            assert!(spawns_undeclared(bad), "{bad}");
        }
        for good in [
            "narf_scheduler::spawn_with_spec_in_domain(pump(), spec, d);",
            "narf_interrupts::irq_thread::spawn_irq_thread_in_domain(v, pump, d);",
            "use narf_scheduler::spawn;",
            "// narf_scheduler::spawn(pump())",
        ] {
            assert!(!spawns_undeclared(good), "{good}");
        }
    }

    /// A network or radio driver's task that declares no domain is denied
    /// every driver's memory, so somebody has to have looked at what it works
    /// on. The census in `docs/BUILTIN_DOMAIN_SCOPING.md` has a row for each
    /// crate with such tasks, and none for others.
    #[test]
    fn undeclared_network_tasks_are_in_the_census() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let doc = std::fs::read_to_string(root.join("docs/BUILTIN_DOMAIN_SCOPING.md"))
            .expect("the domain census");
        let section = doc
            .split("\n## ")
            .find(|s| s.starts_with("Undeclared network task census"))
            .expect("the census of undeclared network tasks");
        let listed: std::collections::BTreeSet<String> = section
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
            .map(str::to_string)
            .collect();
        let mut found = std::collections::BTreeSet::new();
        for family in ["drivers/net", "drivers/wireless", "drivers/wwan"] {
            let mut files = Vec::new();
            rust_sources(&root.join(family), &mut files);
            for f in &files {
                let file = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if file.contains("test") {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(f) else {
                    continue;
                };
                if spawns_undeclared(&raw) {
                    let path = f.strip_prefix(&root).unwrap_or(f);
                    let name: Vec<_> = path
                        .components()
                        .take(3)
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect();
                    found.insert(name.join("/"));
                }
            }
        }
        assert!(found.len() > 10, "the source walk found nothing");
        assert_eq!(
            found, listed,
            "left: crates that start a task without a domain; right: their rows in \
             docs/BUILTIN_DOMAIN_SCOPING.md"
        );
    }

    #[test]
    fn device_address_is_never_dereferenced() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo narf manifest dir has a workspace grandparent")
            .to_path_buf();
        let mut files = Vec::new();
        rust_sources(&root, &mut files);
        assert!(
            files.len() > 100,
            "source scan found only {} files — the walk is broken, not the tree",
            files.len()
        );

        // Split so this file does not match its own detector.
        let dma = concat!("dma_addr", "()");
        let cast_mut = concat!(" as *", "mut ");
        let cast_const = concat!(" as *", "const ");

        let mut offenders = Vec::new();
        for f in &files {
            let Ok(raw) = std::fs::read_to_string(f) else {
                continue;
            };
            let text = decomment(&raw);
            // Function bodies are not tracked separately: a name bound from a
            // device address anywhere in a file is suspect everywhere in it.
            // Over-approximating is right here — a false positive is a code
            // review, a false negative is silent DMA corruption.
            let split = |t: &str| -> Vec<String> {
                t.split([';', '}', '{']).map(|s| s.to_string()).collect()
            };
            let mut tainted: Vec<String> = Vec::new();
            for stmt in split(&text) {
                let stmt = stmt.as_str();
                if stmt.contains(dma) {
                    if let Some(n) = bound_name(stmt) {
                        tainted.push(n.to_string());
                    }
                }
            }
            for _ in 0..3 {
                let snapshot = tainted.clone();
                for stmt in split(&text) {
                    let stmt = stmt.as_str();
                    let Some(n) = bound_name(stmt) else { continue };
                    if tainted.iter().any(|t| t == n) {
                        continue;
                    }
                    // `ioremap` and the kernel_*/cpu_* accessors are the
                    // sanctioned physical -> virtual conversions. A value
                    // produced by one is a VALID pointer, so taint stops
                    // here rather than propagating into every use of it.
                    if SANCTIONED.iter().any(|k| stmt.contains(k)) {
                        continue;
                    }
                    if snapshot.iter().any(|t| mentions(stmt, t)) {
                        tainted.push(n.to_string());
                    }
                }
            }

            for stmt in split(&text) {
                let stmt = stmt.as_str();
                if !stmt.contains(cast_mut) && !stmt.contains(cast_const) {
                    continue;
                }
                // A cast whose operand is already a POINTER (`as_ptr()`,
                // `as_mut_ptr()`, `Arc::as_ptr`) is a pointer->pointer cast,
                // not a device address being dereferenced.
                if SANCTIONED.iter().any(|k| stmt.contains(k)) {
                    continue;
                }
                let hit = stmt.contains(dma) || tainted.iter().any(|t| mentions(stmt, t));
                if hit {
                    offenders.push(format!(
                        "{}: {}",
                        f.strip_prefix(&root).unwrap_or(f).display(),
                        stmt.split_whitespace().collect::<Vec<_>>().join(" ")
                    ));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "a DEVICE address reached a pointer cast — use cpu_ptr/cpu_mut_ptr/_at \
             for CPU access; dma_addr() is what the hardware dereferences:\n{}",
            offenders.join("\n")
        );
    }
}

#[derive(Parser, Debug)]
pub(crate) struct PassthroughArgs {
    /// A device to pass through, as `03:00.0` or `0000:03:00.0`. Repeat for
    /// each function — an AMD GPU is normally two, the GPU and its HD-audio
    /// function.
    #[arg(long = "device", short = 'd', required = true)]
    devices: Vec<passthrough::Bdf>,
}

/// `cargo narf run passthrough -d 03:00.0 -d 03:00.1`
fn passthrough_cmd(args: &PassthroughArgs) -> Result<()> {
    use passthrough::{explain, note, preflight, qemu_fragment};

    let pf = preflight(&args.devices, Some(qemu_guest_mem_mb() << 20));
    print!("{}", pf.report);
    std::io::stdout()
        .flush()
        .context("flushing PCI passthrough preflight report")?;

    for a in &pf.advisories {
        println!("\nnote: {}", note(a));
    }
    if !pf.blockers.is_empty() {
        for b in &pf.blockers {
            eprintln!("\nblocked: {}", explain(b));
        }
        bail!(
            "{} blocker(s) — the host is not ready to pass these devices through",
            pf.blockers.len()
        );
    }

    // `phys-bits=40,host-phys-bits-limit=40` is applied to `max` and `host`
    // by `Arch::clamp_cpu_phys_bits`. Both keep the q35 64-bit PCI
    // hole — and so the card's BARs — inside the window NARF maps. Do not
    // override `NARF_QEMU_CPU` with a wider width here.
    let cli_devices = args
        .devices
        .iter()
        .map(|device| format!("--passthrough-device {}", device.0))
        .collect::<Vec<_>>()
        .join(" ");
    println!(
        "\nhost is ready. Launch with:\n\n  cargo narf run run --arch=x86_64 {cli_devices}\n\n\
         Equivalent QEMU arguments: {}\n",
        qemu_fragment(&args.devices)
    );
    println!(
        "The default `max` and KVM `host` CPU models use phys-bits=40,host-phys-bits-limit=40,\n\
         which parks the q35 64-bit PCI hole inside the phys range NARF maps.\n"
    );
    Ok(())
}
