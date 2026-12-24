// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cargo narf build bzimage` — kexec-loadable bzImage emission
//! (issue #4008, slice 1b).
//!
//! Post-processes the linked kernel ELF into the Linux bzImage file
//! format a source kernel (Linux today, NARF once it has a kexec source, #4275/#4274) can `kexec -c -l`: setup area with the protocol
//! 2.12 setup header at 0x1f1, then the protected-mode payload (the
//! ELF's PT_LOAD span flattened at its physical load addresses, gaps
//! and `.bss` tail zero-filled). The byte layout, header honesty
//! fields and verification live in `narf_boot_protocol::bzimage`,
//! shared with the kernel-side `boot_params` parser, so the emitted
//! header is round-tripped through the same reader the kernel uses
//! before this command reports success.
//!
//! Initrd and cmdline are NOT embedded — the bzImage protocol
//! carries both through the loader, and the file's
//! `ramdisk_*`/`cmd_line_ptr` fields stay zero for the loader to
//! fill in the zero page. `--initrd`/`--append` here only validate
//! what the printed `kexec` recipe will pass: the initrd must be an
//! uncompressed CPIO newc archive (what the kernel's initramfs
//! parser reads), and the append string must fit the kernel's
//! 2048-byte cmdline buffer. `append=` is transport only: NARF
//! honors its own recognized parameters and ignores + counts Linux
//! parameters it does not implement (see `docs/KEXEC.md`).

use super::*;
use narf_boot_protocol::bzimage::{bzimage_len, emit_bzimage, verify_bzimage, BzImageInfo};
use narf_boot_protocol::{ElfImage, CMDLINE_CAP};

#[derive(clap::Args)]
pub struct Args {
    /// Target architecture (bzImage is the x86_64 boot protocol;
    /// aarch64 kexec uses the Image header + DTB, a later slice).
    #[arg(long, value_enum, default_value_t = Arch::X86_64)]
    arch: Arch,
    /// Retain debug assertions and symbols in the kernel ELF.
    #[arg(long)]
    debug: bool,
    /// Comma-separated kernel Cargo features.
    #[arg(long, default_value = "")]
    features: String,
    /// TOML driver configuration: a preset name or a path, as in
    /// `cargo narf build build --config`.
    #[arg(long, value_name = "NAME-OR-PATH")]
    config: Option<String>,
    /// Use this exact kernel ELF instead of rebuilding it. It must
    /// be a canonical `cargo narf build build` product — KASLR
    /// relocation and kallsyms tables already patched in, `.symtab`
    /// retained so the entry shim can be verified — not a stripped
    /// or raw `cargo build` output.
    #[arg(long, value_name = "ELF", conflicts_with = "verify")]
    prebuilt: Option<PathBuf>,
    /// Destination bzImage file (default: target/narf-bzImage).
    #[arg(long, value_name = "BZIMAGE", conflicts_with = "verify")]
    output: Option<PathBuf>,
    /// Initrd the printed kexec recipe will pass with `--initrd=`.
    /// Validated (uncompressed CPIO newc) and hashed, never
    /// embedded: the loader supplies it at `kexec -c -l` time.
    #[arg(long, value_name = "CPIO", conflicts_with = "verify")]
    initrd: Option<PathBuf>,
    /// Cmdline the printed kexec recipe will pass with `--append=`.
    /// Validated against the kernel's 2048-byte buffer and used to
    /// select the matching kernel build (a distro `init=` builds
    /// the distro-PID1 kernel, as in `efi-image`); never embedded.
    #[arg(long, default_value = "", conflicts_with = "verify")]
    append: String,
    /// Verify an existing bzImage file (header round-trip through
    /// the kernel's reader, honesty fields, exact sizing, entry
    /// shim present) and exit without building.
    #[arg(long, value_name = "BZIMAGE")]
    verify: Option<PathBuf>,
}

impl Args {
    fn build_args(&self) -> BuildArgs {
        let mut build = BuildArgs {
            arch: self.arch,
            board: Board::Generic,
            debug: self.debug,
            package: "narf-frame".into(),
            features: self.features.clone(),
            config: self.config.clone(),
            composition: None,
            builtin_crates: Vec::new(),
            module_crates: Vec::new(),
            allow_unsigned_modules: false,
            display: "none".into(),
            gpu_backend: GpuBackend::Auto,
            hw_profile: HwProfile::Minimal,
            passthrough_devices: Vec::new(),
            initramfs_firmware: Vec::new(),
            kasan: false,
            native: false,
        };
        // Same init selection as efi-image: a distro init on the
        // append line builds the distro-PID1 kernel; otherwise the
        // in-tree boot-init path, so the image matches the recipe.
        let init = self
            .append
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

/// The append string must fit the kernel cmdline buffer including
/// its terminating NUL, and carry no NUL of its own.
fn validate_append(append: &str) -> Result<()> {
    if append.len() >= CMDLINE_CAP || append.as_bytes().contains(&0) {
        bail!(
            "--append must fit {CMDLINE_CAP} bytes including its terminating NUL \
             (the header's cmdline_size); got {} bytes",
            append.len()
        );
    }
    Ok(())
}

/// The kernel initramfs parser reads uncompressed CPIO newc only;
/// a gzip/zstd initrd a Linux host would accept must be rejected
/// here, at packaging time, not discovered as a rootless boot.
fn validate_initrd(path: &Path) -> Result<u64> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("reading initrd {}", path.display()))?
        .len();
    let mut magic = [0u8; 6];
    let read = std::fs::File::open(path)
        .and_then(|mut file| {
            use std::io::Read as _;
            file.read(&mut magic)
        })
        .with_context(|| format!("reading initrd {}", path.display()))?;
    if read < 6 || &magic != b"070701" {
        bail!(
            "--initrd {} is not an uncompressed CPIO newc archive (070701 magic); \
             NARF does not decompress initrds — unpack it first",
            path.display()
        );
    }
    Ok(len)
}

/// Flatten `kernel_bytes` into a bzImage at `output`, verifying the
/// entry shim's placement in the ELF first and the emitted file
/// (read back from disk) afterwards.
fn emit_file(kernel_bytes: &[u8], output: &Path) -> Result<BzImageInfo> {
    let elf = ElfImage::parse(kernel_bytes)
        .map_err(|error| anyhow!("kernel ELF rejected for bzImage emission: {error:?}"))?;
    // The protocol enters the payload base (32-bit entry) or
    // payload + 0x200 (64-bit entry), and loader choice decides
    // which: without XLF_CAN_BE_LOADED_ABOVE_4G the bzImage64
    // loaders probe-reject the image and the 32-bit-entry userspace
    // loader is the path that runs (#4158). The linker script
    // asserts both stubs sit at their offsets; verify them in this
    // ELF anyway — a --prebuilt image from another layout must fail
    // here, not as a jump into padding on the host.
    for (symbol, offset) in [
        (
            "bzimage_entry32",
            narf_boot_protocol::bzimage::ENTRY32_OFFSET,
        ),
        (
            "bzimage_entry64",
            narf_boot_protocol::bzimage::ENTRY64_OFFSET,
        ),
    ] {
        let at = kallsyms::symbol_value(kernel_bytes, symbol)?.with_context(|| {
            format!("kernel ELF has no {symbol} symbol — was it stripped, or built before the kexec entry slices?")
        })?;
        let want = elf.load_start + offset as u64;
        if at != want {
            bail!(
                "{symbol} at {at:#x}, but the bzImage protocol enters \
                 load base + {offset:#x} = {want:#x}; refusing to emit"
            );
        }
    }
    let len = bzimage_len(&elf)
        .map_err(|error| anyhow!("kernel ELF cannot be described as a bzImage: {error:?}"))?;
    let mut image = vec![0u8; len];
    let info = emit_bzimage(&elf, &mut image)
        .map_err(|error| anyhow!("bzImage emission failed: {error:?}"))?;
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, &image)
        .with_context(|| format!("writing bzImage {}", output.display()))?;
    // Read back and verify what is actually on disk, through the
    // same reader the kernel parser uses.
    let written = std::fs::read(output)?;
    let verified = verify_bzimage(&written)
        .map_err(|error| anyhow!("emitted bzImage failed verification: {error:?}"))?;
    if verified != info {
        bail!("emitted bzImage verification disagrees with emission: {verified:?} vs {info:?}");
    }
    Ok(info)
}

fn print_info(path: &Path, info: &BzImageInfo) {
    let hdr = &info.header;
    println!(
        "cargo narf build bzimage: {} ({} bytes, SHA256 {})",
        path.display(),
        info.file_len,
        sha256_file(path).unwrap_or_else(|_| "<unavailable>".into())
    );
    println!(
        "  setup header protocol {:#06x}, setup_sects {}, payload at file offset {} \
         ({} bytes incl. .bss zero tail)",
        hdr.version, hdr.setup_sects, info.payload_offset, info.payload_len
    );
    println!(
        "  code32_start/pref_address {:#x}, init_size {:#x}, kernel_alignment {:#x}, \
         relocatable {} (pref-bounded placement), xloadflags {:#x} (64-bit entry, no above-4G claim)",
        hdr.code32_start, hdr.init_size, hdr.kernel_alignment, hdr.relocatable, hdr.xloadflags
    );
    println!(
        "  cmdline_size {}, initrd_addr_max {:#x}; initrd/cmdline are loader-supplied, not embedded",
        hdr.cmdline_size, hdr.initrd_addr_max
    );
}

/// The exact host-side load recipe for the emitted image. Printed,
/// never executed: `kexec -e` replaces the running host kernel and
/// is the operator's explicit step (docs/KEXEC.md).
fn kexec_recipe(output: &Path, initrd: Option<&Path>, append: &str) -> String {
    // -c forces the kexec_load syscall path: default auto mode
    // (kexec-tools >= 2.0.27) tries kexec_file_load, whose bzImage64
    // probe rejects this image (no XLF_CAN_BE_LOADED_ABOVE_4G), then
    // falls back to the userspace loader with an empty memory-range
    // list and dies in locate_hole (#4158). -c populates the ranges
    // and uses the 32-bit-entry loader the image supports.
    let mut recipe = format!("sudo kexec -c -l {}", output.display());
    if let Some(initrd) = initrd {
        recipe.push_str(&format!(" --initrd={}", initrd.display()));
    }
    if !append.is_empty() {
        recipe.push_str(&format!(" --append='{}'", append.replace('\'', "'\\''")));
    }
    recipe.push_str("\nsync && sudo kexec -e");
    recipe
}

pub fn run(args: &Args) -> Result<()> {
    if let Some(path) = &args.verify {
        let bytes =
            std::fs::read(path).with_context(|| format!("reading bzImage {}", path.display()))?;
        let info = verify_bzimage(&bytes).map_err(|error| {
            anyhow!("{} is not a valid NARF bzImage: {error:?}", path.display())
        })?;
        print_info(path, &info);
        println!("cargo narf build bzimage: verify OK");
        return Ok(());
    }
    if args.arch != Arch::X86_64 {
        bail!(
            "bzimage is the x86_64 boot protocol; aarch64 kexec (Image header + DTB) is a later slice of #4008"
        );
    }
    validate_append(&args.append)?;
    let initrd_len = args.initrd.as_deref().map(validate_initrd).transpose()?;

    let root = workspace_root()?;
    let build = args.build_args();
    let kernel = if let Some(path) = &args.prebuilt {
        path.canonicalize()
            .with_context(|| format!("locating selected kernel {}", path.display()))?
    } else {
        // cargo_build patches the KASLR relocation + kallsyms tables
        // into the ELF on every link; flattening happens after, so
        // the payload carries the patched tables.
        cargo_build(&build, &root)?.join(&build.package)
    };
    let kernel_bytes = std::fs::read(&kernel)
        .with_context(|| format!("reading kernel ELF {}", kernel.display()))?;
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| root.join("target").join("narf-bzImage"));
    let info = emit_file(&kernel_bytes, &output)?;
    println!(
        "cargo narf build bzimage: kernel {} (SHA256 {})",
        kernel.display(),
        sha256_file(&kernel)?
    );
    print_info(&output, &info);
    if let (Some(initrd), Some(len)) = (&args.initrd, initrd_len) {
        println!(
            "  initrd {} ({} bytes, SHA256 {}), passed by the loader, not embedded",
            initrd.display(),
            len,
            sha256_file(initrd)?
        );
    }
    println!(
        "load it from a Linux host (Secure Boot/lockdown off — the image is unsigned; \
         pref_address range must be free RAM):\n{}",
        kexec_recipe(&output, args.initrd.as_deref(), &args.append)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic kernel ELF with a `.symtab`: one PT_LOAD at the real
    /// 256 MiB base, shim bytes at image offset 0x200, `_start` entry
    /// after it, `.bss` tail (memsz > filesz), and symbols pinning
    /// `bzimage_entry64` / `_start`.
    fn kernel_elf(shim_at: u64, entry32_at: u64) -> Vec<u8> {
        let mut image = vec![0u8; 0x6000];
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        image[24..32].copy_from_slice(&0x1000_0280u64.to_le_bytes()); // e_entry
        image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        image[40..48].copy_from_slice(&0x4000u64.to_le_bytes()); // e_shoff
        image[52..54].copy_from_slice(&64u16.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        image[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        image[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        image[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx
                                                            // PT_LOAD: file 0x1000..0x3000 at 0x1000_0000, mem to +0x4000.
        let ph = 64;
        image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        image[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        image[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        image[ph + 16..ph + 24].copy_from_slice(&0x1000_0000u64.to_le_bytes());
        image[ph + 24..ph + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes());
        image[ph + 32..ph + 40].copy_from_slice(&0x2000u64.to_le_bytes());
        image[ph + 40..ph + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        image[0x1000..0x1010].copy_from_slice(b"BZIMAGE-ENTRY32!");
        image[0x1200..0x1210].copy_from_slice(b"BZIMAGE-SHIM-64!");
        // .strtab at 0x5000, .symtab at 0x5100, .shstrtab at 0x5300.
        let strtab = b"\0bzimage_entry64\0_start\0bzimage_entry32\0";
        image[0x5000..0x5000 + strtab.len()].copy_from_slice(strtab);
        let sym = |image: &mut [u8], i: usize, name_off: u32, value: u64| {
            let at = 0x5100 + i * 24;
            image[at..at + 4].copy_from_slice(&name_off.to_le_bytes());
            image[at + 4] = 0x12; // GLOBAL FUNC
            image[at + 6..at + 8].copy_from_slice(&1u16.to_le_bytes());
            image[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        };
        sym(&mut image, 1, 1, shim_at);
        sym(&mut image, 2, 17, 0x1000_0280);
        sym(&mut image, 3, 24, entry32_at);
        let shstrtab = b"\0.symtab\0.strtab\0.shstrtab\0";
        image[0x5300..0x5300 + shstrtab.len()].copy_from_slice(shstrtab);
        // Section headers at 0x4000: null, .symtab, .strtab, .shstrtab.
        let sh = |image: &mut [u8],
                  i: usize,
                  name_off: u32,
                  sh_type: u32,
                  offset: u64,
                  size: u64,
                  link: u32,
                  entsize: u64| {
            let at = 0x4000 + i * 64;
            image[at..at + 4].copy_from_slice(&name_off.to_le_bytes());
            image[at + 4..at + 8].copy_from_slice(&sh_type.to_le_bytes());
            image[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
            image[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
            image[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
            image[at + 56..at + 64].copy_from_slice(&entsize.to_le_bytes());
        };
        sh(&mut image, 1, 1, 2, 0x5100, 96, 2, 24); // SHT_SYMTAB, link .strtab
        sh(&mut image, 2, 9, 3, 0x5000, strtab.len() as u64, 0, 0);
        sh(&mut image, 3, 17, 3, 0x5300, shstrtab.len() as u64, 0, 0);
        image
    }

    fn temp_output(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("narf-bzimage-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn emit_file_round_trips_and_places_the_shim() {
        let output = temp_output("ok");
        let info = emit_file(&kernel_elf(0x1000_0200, 0x1000_0000), &output).unwrap();
        assert_eq!(info.header.code32_start, 0x1000_0000);
        assert_eq!(info.header.pref_address, 0x1000_0000);
        assert!(info.header.relocatable);
        assert_eq!(info.payload_len, 0x4000, "payload includes .bss tail");
        assert_eq!(info.header.init_size, 0x4000);
        let bytes = std::fs::read(&output).unwrap();
        assert_eq!(&bytes[0x202..0x206], b"HdrS");
        let payload = &bytes[info.payload_offset..];
        assert_eq!(&payload[0..0x10], b"BZIMAGE-ENTRY32!");
        assert_eq!(&payload[0x200..0x210], b"BZIMAGE-SHIM-64!");
        assert!(
            payload[0x2000..0x4000].iter().all(|&b| b == 0),
            "bss zero tail"
        );
        assert_eq!(verify_bzimage(&bytes).unwrap(), info);
        let _ = std::fs::remove_file(&output);
    }

    #[test]
    fn emit_file_rejects_a_misplaced_shim() {
        let output = temp_output("bad-shim");
        let err = emit_file(&kernel_elf(0x1000_0400, 0x1000_0000), &output).unwrap_err();
        assert!(err.to_string().contains("bzimage_entry64"), "{err}");
        assert!(!output.exists(), "nothing emitted on refusal");
    }

    #[test]
    fn emit_file_rejects_a_misplaced_entry32() {
        let output = temp_output("bad-entry32");
        let err = emit_file(&kernel_elf(0x1000_0200, 0x1000_0400), &output).unwrap_err();
        assert!(err.to_string().contains("bzimage_entry32"), "{err}");
        assert!(!output.exists(), "nothing emitted on refusal");
    }

    #[test]
    fn append_and_initrd_validation_match_the_kernel() {
        assert!(validate_append("init=/usr/lib/systemd/systemd quiet").is_ok());
        assert!(validate_append(&"x".repeat(CMDLINE_CAP - 1)).is_ok());
        assert!(validate_append(&"x".repeat(CMDLINE_CAP)).is_err());

        let initrd = temp_output("initrd.cpio");
        std::fs::write(&initrd, b"070701rest-of-archive").unwrap();
        assert_eq!(validate_initrd(&initrd).unwrap(), 21);
        std::fs::write(&initrd, [0x1f, 0x8b, 0x08, 0, 0, 0]).unwrap();
        let err = validate_initrd(&initrd).unwrap_err();
        assert!(err.to_string().contains("newc"), "{err}");
        let _ = std::fs::remove_file(&initrd);
    }

    #[test]
    fn recipe_is_loader_supplied_initrd_and_append() {
        let recipe = kexec_recipe(
            Path::new("target/narf-bzImage"),
            Some(Path::new("target/initrd.cpio")),
            "init=/usr/lib/systemd/systemd",
        );
        assert_eq!(
            recipe,
            "sudo kexec -c -l target/narf-bzImage --initrd=target/initrd.cpio \
             --append='init=/usr/lib/systemd/systemd'\nsync && sudo kexec -e"
        );
    }

    #[test]
    fn cli_parses_build_bzimage() {
        let cli = Cli::try_parse_from([
            "cargo-narf",
            "build",
            "bzimage",
            "--prebuilt",
            "kernel.elf",
            "--output",
            "narf-bzImage",
            "--append",
            "quiet",
        ])
        .expect("build bzimage must parse");
        let TopCommand::Build(BuildCmd::BzImage(args)) = cli.command else {
            panic!("build bzimage must dispatch to BuildCmd::BzImage");
        };
        assert_eq!(args.prebuilt.as_deref(), Some(Path::new("kernel.elf")));
        assert_eq!(args.append, "quiet");
        let cli =
            Cli::try_parse_from(["cargo-narf", "build", "bzimage", "--verify", "narf-bzImage"])
                .expect("build bzimage --verify must parse");
        let TopCommand::Build(BuildCmd::BzImage(args)) = cli.command else {
            panic!("build bzimage --verify must dispatch to BuildCmd::BzImage");
        };
        assert_eq!(args.verify.as_deref(), Some(Path::new("narf-bzImage")));
    }
}
