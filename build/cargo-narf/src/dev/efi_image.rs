// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native, self-contained EFI images. Existing Limine image commands retain
//! their established layout while this path gains hardware acceptance.

use super::*;
use narf_boot_protocol::{ElfImage, CMDLINE_CAP};

#[derive(clap::Args)]
pub struct Args {
    /// Target architecture (native single-file images currently support x86_64).
    #[arg(long, value_enum, default_value_t = Arch::X86_64)]
    arch: Arch,
    /// Retain debug assertions and symbols in the canonical kernel ELF.
    #[arg(long)]
    debug: bool,
    /// Comma-separated kernel Cargo features.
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
    /// External kernel composition manifest.
    #[arg(long, value_name = "FILE")]
    composition: Option<PathBuf>,
    /// External crate linked into the kernel; repeatable.
    #[arg(long = "builtin-crate", value_name = "MANIFEST")]
    builtin_crates: Vec<PathBuf>,
    /// External module included in the generated archive; repeatable.
    #[arg(long = "module-crate", value_name = "MANIFEST")]
    module_crates: Vec<PathBuf>,
    /// Permit unsigned modules selected by the external composition.
    #[arg(long)]
    allow_unsigned_modules: bool,
    /// QEMU display backend; serial is always available.
    #[arg(long, default_value = "none")]
    display: String,
    /// Include matching target/firmware/ blobs in the generated archive;
    /// repeatable. Unselected firmware is not installed anywhere.
    #[arg(long, value_name = "GLOB")]
    initramfs_firmware: Vec<String>,
    /// Build with the existing kernel address-sanitizer configuration.
    #[arg(long)]
    kasan: bool,
    /// Build the native profile (maximum optimization for this
    /// machine's CPU; see `cargo narf build build --native`).
    #[arg(long)]
    native: bool,
    /// Use this exact kernel ELF instead of rebuilding it.
    #[arg(long, value_name = "ELF")]
    prebuilt: Option<PathBuf>,
    /// Embed this uncompressed CPIO newc archive instead of generating one.
    #[arg(long, value_name = "CPIO")]
    initramfs: Option<PathBuf>,
    /// Embedded kernel command line. EFI load options cannot override it.
    #[arg(long, default_value = "narf.disks=all")]
    cmdline: String,
    /// Destination EFI file (default: target/narf-x86_64[-smoke].efi).
    #[arg(long, value_name = "EFI")]
    output: Option<PathBuf>,
    /// Attach a regular raw root-disk image to QEMU using a disposable snapshot.
    #[arg(long, value_name = "RAW")]
    root_image: Option<PathBuf>,
    /// Boot the image interactively under OVMF after building it.
    #[arg(long, conflicts_with = "smoke")]
    run: bool,
    /// Build with boot-smoke, boot under OVMF, and require a clean shutdown.
    #[arg(long, conflicts_with = "run")]
    smoke: bool,
    /// Test: the loader holds a page in the middle of the kernel's link range
    /// as ACPI NVS before placing the kernel, as some firmware holds part of
    /// it, so the boot takes the path that places the kernel higher.
    #[arg(long)]
    occupy_link_range: bool,
}

impl Args {
    fn build_args(&self) -> BuildArgs {
        let mut build = BuildArgs {
            arch: self.arch,
            // efi-image is x86_64-only (see `run`); `raspi4b` requires
            // aarch64, so the generic baseline is the only board here.
            board: Board::Generic,
            debug: self.debug,
            package: "narf-frame".into(),
            features: self.features.clone(),
            config: self.config.clone(),
            composition: self.composition.clone(),
            builtin_crates: self.builtin_crates.clone(),
            module_crates: self.module_crates.clone(),
            allow_unsigned_modules: self.allow_unsigned_modules,
            display: self.display.clone(),
            gpu_backend: GpuBackend::Auto,
            hw_profile: HwProfile::Minimal,
            passthrough_devices: Vec::new(),
            initramfs_firmware: self.initramfs_firmware.clone(),
            kasan: self.kasan,
            native: self.native,
        };
        if self.smoke {
            build.features = without_kernel_test_features(&build.features);
            ensure_feature(&mut build.features, "boot-smoke");
        }
        let init = self
            .cmdline
            .split_ascii_whitespace()
            .find_map(|arg| arg.strip_prefix("init="));
        if matches!(
            init,
            Some("/sbin/init" | "/sbin/openrc-init" | "/usr/lib/systemd/systemd")
        ) {
            configure_distro_pid1_build(&mut build, false);
        } else {
            ensure_feature(&mut build.features, "boot-init");
            ensure_feature(&mut build.features, "firmware-allow-unsigned");
        }
        build
    }
}

pub fn run(args: &Args) -> Result<()> {
    if let Some(path) = &args.root_image {
        if (!args.run && !args.smoke) || !path.is_file() || path.to_string_lossy().contains(',') {
            bail!("--root-image requires --run/--smoke and a regular raw file whose path contains no comma");
        }
    }
    if args.arch != Arch::X86_64 {
        bail!("efi-image currently supports x86_64; aarch64 uses cargo narf build image --arch=aarch64");
    }
    let root = workspace_root()?;
    let build = args.build_args();
    let plan = composition_plan(&build, &root)?;
    let extra = composition::boot_arguments(&plan).join(" ");
    let cmdline = if extra.is_empty() {
        args.cmdline.clone()
    } else {
        format!("{} {extra}", args.cmdline)
    };
    if cmdline.len() >= CMDLINE_CAP || cmdline.as_bytes().contains(&0) {
        bail!(
            "embedded command line must fit {} bytes including its terminating NUL",
            CMDLINE_CAP
        );
    }
    if args.prebuilt.is_some() && plan.modules().next().is_some() {
        bail!("--prebuilt cannot build composed modules; build the composition without --prebuilt");
    }
    let kernel = if let Some(path) = &args.prebuilt {
        path.canonicalize()
            .with_context(|| format!("locating selected kernel {}", path.display()))?
    } else {
        cargo_build(&build, &root)?.join(&build.package)
    };
    let stage = root.join(if args.smoke {
        "target/native-uefi-x86_64-smoke"
    } else {
        "target/native-uefi-x86_64"
    });
    std::fs::create_dir_all(&stage)?;
    // Remove all non-loadable ELF sections, keeping the canonical ELF intact
    // for GDB. This greatly reduces EFI's own resident image allocation.
    let staged_kernel = stage.join("kernel.elf");
    run_checked(
        Command::new(llvm_objcopy()?)
            .arg("--strip-all")
            .arg(&kernel)
            .arg(&staged_kernel),
        "stripping EFI kernel payload",
    )?;
    let bytes = std::fs::read(&staged_kernel)?;
    let elf = ElfImage::parse(&bytes).map_err(|error| anyhow!("EFI kernel rejected: {error:?}"))?;
    println!(
        "cargo narf build efi-image: kernel {} (SHA256 {})",
        kernel.display(),
        sha256_file(&kernel)?
    );
    println!(
        "cargo narf build efi-image: physical load {:#x}..{:#x}",
        elf.load_start, elf.load_end
    );

    let cpio = if let Some(path) = &args.initramfs {
        if !build.initramfs_firmware.is_empty() || plan.modules().next().is_some() {
            bail!("--initramfs supplies the complete archive; firmware globs and composed modules cannot be added to it");
        }
        std::fs::read(path).with_context(|| format!("reading initramfs {}", path.display()))?
    } else {
        default_initramfs(&build, &root, &plan)?
    };
    if cpio.len() < 110 || !cpio.starts_with(b"070701") {
        bail!("initramfs must be an uncompressed CPIO newc archive (070701)");
    }
    let initramfs = stage.join("initramfs.cpio");
    std::fs::write(&initramfs, &cpio)?;
    let target = root.join("target/uefi-loader");
    let mut loader = Command::new("cargo");
    if args.occupy_link_range {
        loader.env("NARF_EFI_OCCUPY_LINK", "1");
    } else {
        loader.env_remove("NARF_EFI_OCCUPY_LINK");
    }
    run_checked(
        loader
            .args([
                "build",
                "--release",
                "--target",
                "x86_64-unknown-uefi",
                "-Zbuild-std=core,compiler_builtins,alloc",
                "-Zbuild-std-features=compiler-builtins-mem",
            ])
            .arg("--manifest-path")
            .arg(root.join("build/uefi-loader/Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("NARF_EFI_KERNEL", &staged_kernel)
            .env("NARF_EFI_INITRAMFS", &initramfs)
            .env("NARF_EFI_CMDLINE", &cmdline)
            .current_dir(&root),
        "building native EFI application",
    )?;
    let output = args.output.clone().unwrap_or_else(|| {
        root.join(if args.smoke {
            "target/narf-x86_64-smoke.efi"
        } else {
            "target/narf-x86_64.efi"
        })
    });
    if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(
        target.join("x86_64-unknown-uefi/release/narf-uefi-loader.efi"),
        &output,
    )?;
    let esp = stage.join("esp");
    let efi_directory = esp.join("EFI/BOOT");
    std::fs::create_dir_all(&efi_directory)?;
    std::fs::copy(&output, efi_directory.join("BOOTX64.EFI"))?;
    println!(
        "cargo narf build efi-image: wrote {} ({} bytes; initramfs {} bytes)",
        output.display(),
        std::fs::metadata(&output)?.len(),
        cpio.len()
    );
    println!("cargo narf build efi-image: embedded cmdline: {cmdline}");
    if args.run || args.smoke {
        boot(args, &esp)?;
    }
    Ok(())
}

fn llvm_objcopy() -> Result<PathBuf> {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .context("locating Rust sysroot")?;
    if !sysroot.status.success() {
        bail!("rustc --print sysroot failed");
    }
    let rustlib = PathBuf::from(String::from_utf8(sysroot.stdout)?.trim()).join("lib/rustlib");
    std::fs::read_dir(&rustlib)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path().join("bin/llvm-objcopy"))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            anyhow!("llvm-objcopy missing; install the pinned toolchain's llvm-tools component")
        })
}

fn default_initramfs(build: &BuildArgs, root: &Path, plan: &composition::Plan) -> Result<Vec<u8>> {
    let mut files = Vec::new();
    for (directory, binary, linker, guest) in [
        ("userspace/init", "init", "init.ld", "init"),
        ("userspace/shell", "shell", "shell.ld", "shell"),
        ("userspace/coreutils/echo", "echo", "echo.ld", "bin/echo"),
        (
            "userspace/coreutils/narf-bootctl",
            "narf-bootctl",
            "narf-bootctl.ld",
            "bin/narf-bootctl",
        ),
        ("userspace/coreutils/pwd", "pwd", "pwd.ld", "bin/pwd"),
        ("userspace/coreutils/cat", "cat", "cat.ld", "bin/cat"),
        ("userspace/coreutils/ls", "ls", "ls.ld", "bin/ls"),
        ("userspace/coreutils/ps", "ps", "ps.ld", "bin/ps"),
    ] {
        let elf = build_user_binary(root, directory, binary, linker)?;
        files.push((guest.to_string(), std::fs::read(elf)?));
    }
    files.extend(initramfs_firmware_entries(build, root)?);
    for component in plan.modules() {
        let path = composition::module_output_path(root, plan, build.arch.triple(), component);
        files.push((
            composition::module_guest_path(component),
            std::fs::read(path)?,
        ));
    }
    let entries: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    Ok(encode_boot_initramfs(&entries))
}

fn boot(args: &Args, esp: &Path) -> Result<()> {
    let firmware = ovmf_code_path();
    if !firmware.is_file() {
        bail!(
            "OVMF firmware not found at {}; install OVMF or set OVMF_CODE",
            firmware.display()
        );
    }
    let mut command = Command::new("qemu-system-x86_64");
    command
        .args(["-machine", "q35", "-cpu"])
        .arg(std::env::var("XTASK_CPU").unwrap_or_else(|_| "max".into()))
        .arg("-m")
        .arg(std::env::var("XTASK_MEM").unwrap_or_else(|_| "4096M".into()))
        .arg("-smp")
        .arg(std::env::var("XTASK_SMP").unwrap_or_else(|_| "2".into()))
        .arg("-drive")
        .arg(format!(
            "if=pflash,format=raw,readonly=on,file={}",
            firmware.display()
        ))
        // The isolated ESP contains only BOOTX64.EFI. QEMU's read-only FAT
        // backend avoids image tools and proves no sidecar is needed to boot.
        .arg("-drive")
        .arg(format!(
            "if=virtio,format=raw,readonly=on,file=fat:{}",
            esp.display()
        ))
        .args(["-serial", "stdio", "-display"])
        .arg(&args.display)
        .args([
            "-monitor",
            "none",
            "-no-reboot",
            "-nic",
            "none",
            "-device",
            "qemu-xhci,id=xhci0",
            "-device",
            "usb-kbd,bus=xhci0.0",
            "-device",
            "usb-tablet,bus=xhci0.0",
        ]);
    if let Ok(accel) = std::env::var("XTASK_QEMU_ACCEL") {
        command.args(["-accel", &accel]);
    }
    if let Some(path) = &args.root_image {
        let temporary = esp.parent().unwrap_or(esp).join("qemu-tmp");
        std::fs::create_dir_all(&temporary)?;
        command.env("TMPDIR", &temporary);
        command
            .arg("-drive")
            .arg(format!(
                "if=none,id=narf-root,format=raw,snapshot=on,file={}",
                path.display()
            ))
            .args([
                "-device",
                "virtio-blk-pci,drive=narf-root,disable-legacy=on,disable-modern=off",
            ]);
    }
    println!(
        "cargo narf build efi-image: booting {} through OVMF",
        esp.display()
    );
    if args.smoke {
        let child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let secs = std::env::var("XTASK_BOOT_SMOKE_TIMEOUT_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(180);
        wait_for_boot_smoke(child, "native-efi", secs, Arch::X86_64)
    } else {
        run_checked(&mut command, "running native EFI image")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn efi_defaults_to_writable_disks() {
        let cli = Cli::try_parse_from(["cargo-narf", "build", "efi-image"]).unwrap();
        let TopCommand::Build(BuildCmd::EfiImage(args)) = cli.command else {
            panic!("wrong command")
        };
        assert_eq!(args.cmdline, "narf.disks=all");
        assert_eq!(args.build_args().board, Board::Generic);
    }

    #[test]
    fn efi_config_release_parses_and_plumbs() {
        let cli = Cli::try_parse_from(["cargo-narf", "build", "efi-image", "--config", "release"])
            .unwrap();
        let TopCommand::Build(BuildCmd::EfiImage(args)) = cli.command else {
            panic!("wrong command")
        };
        assert_eq!(args.config.as_deref(), Some("release"));
        assert_eq!(args.build_args().config.as_deref(), Some("release"));
    }

    #[test]
    fn efi_distro_init_selects_native_cgroups_and_namespaces() {
        for (cmdline, distro) in [
            ("rw init=/sbin/openrc-init", true),
            ("rw init=/sbin/init", true),
            ("init=/bin/sh init=/sbin/init", false),
            ("init=/usr/lib/systemd/systemd quiet", true),
            ("openrc_pid1=0", false),
            ("systemd_pid1", false),
            ("openrc_pid1", false),
            ("init=openrc_pid1", false),
            ("narf.disks=boot-only", false),
        ] {
            let cli = Cli::try_parse_from([
                "cargo-narf",
                "build",
                "efi-image",
                "--cmdline",
                cmdline,
                "--features",
                "user-task-smp",
            ])
            .unwrap();
            let TopCommand::Build(BuildCmd::EfiImage(args)) = cli.command else {
                panic!("wrong command")
            };
            let build = args.build_args();
            let features: Vec<_> = build.features.split(',').collect();
            assert_eq!(features.contains(&"cgroup-all"), distro, "{cmdline}");
            assert_eq!(features.contains(&"container"), distro, "{cmdline}");
            assert!(!features.contains(&"qemu-net"));
            assert!(features.contains(&"user-task-smp"));
            assert!(features.contains(&"boot-init"));
        }
    }

    #[test]
    fn efi_cli_is_opt_in_and_has_distinct_run_and_smoke_modes() {
        let cli = Cli::try_parse_from([
            "cargo-narf",
            "build",
            "efi-image",
            "--cmdline",
            "root=UUID=123 narf.disks=root-ro",
            "--smoke",
        ])
        .unwrap();
        let TopCommand::Build(BuildCmd::EfiImage(args)) = cli.command else {
            panic!("wrong command")
        };
        assert!(args.smoke);
        assert!(!args.run);
        assert_eq!(args.cmdline, "root=UUID=123 narf.disks=root-ro");
        assert!(
            Cli::try_parse_from(["cargo-narf", "build", "efi-image", "--run", "--smoke"]).is_err()
        );
    }
}
