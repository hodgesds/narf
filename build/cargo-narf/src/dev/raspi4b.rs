// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! QEMU `raspi4b` boot smoke (`cargo narf test boot-smoke
//! --arch=aarch64 --board=raspi4b`), tracker #3565.
//!
//! The generic aarch64 boot-smoke boots the kernel ELF on QEMU `virt`
//! and waits for the guest to power itself off through PSCI
//! `SYSTEM_OFF`. Neither half of that works on the Pi 4 board: the
//! firmware (and QEMU's `raspi4b` machine, which models it) loads a
//! raw arm64 `Image` at 0x80000, enters it at EL2 with the MMU off,
//! hands over a device tree, and provides no PSCI — secondaries wait
//! in the spin table and there is no firmware power-off to exit
//! through. So this smoke flattens the linked ELF into the raw
//! `Image` the board loads, boots it on `-machine raspi4b` with a
//! caller-supplied `bcm2711-rpi-4-b.dtb`, and judges the serial
//! transcript by markers instead of by QEMU exiting: the Stage 1
//! banner (Image relocation, EL2→EL1, DT console (mini-UART per stdout-path), the
//! `-lse` Cortex-A72 baseline past the first atomic) and all four
//! spin-table CPUs online. QEMU is killed as soon as both markers
//! have been seen; a panic marker before that point, QEMU exiting
//! early, or the timeout all fail the smoke.
//!
//! Scope, honestly: this is an early-boot smoke. It does not cover
//! late init, rootfs mount (no SD image is attached), networking,
//! or power-off, and QEMU's `raspi4b` model is not the hardware —
//! several BCM2711 blocks (the AON island among them) are not
//! emulated at all. Hardware validation remains tracker #3565's
//! open boot milestone.
//!
//! QEMU's `raspi4b` machine generates no device tree of its own
//! (`-machine raspi4b,dumpdtb=...` is an error: "This machine
//! doesn't have an FDT"), so the DTB must come from outside, exactly
//! as the Pi firmware supplies it on hardware. The path is read
//! from `NARF_RASPI4B_DTB`; CI fetches the pinned
//! `bcm2711-rpi-4-b.dtb` from the Raspberry Pi firmware repository
//! (`.github/actions/setup-raspi-dtb`), and a local run can point
//! at the same file from a firmware checkout or a Linux `dtbs`
//! build. The blob is sanity-checked (FDT magic, totalsize, the
//! `raspberrypi,4-model-b` / `brcm,bcm2711` root compatibles)
//! before QEMU sees it, so a wrong-board DTB fails here with a
//! clear message instead of as a silent guest hang.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};

use super::{emit_serial_tail, qemu_append, serial_tee_enabled, BuildArgs, PANIC_MARKERS};

/// Serial markers that together mean the early boot this smoke
/// covers actually happened. The banner is printed from Rust after
/// the Image stub has relocated the kernel, dropped EL2→EL1 and
/// resolved the console from the DT; the SMP line is printed after
/// the three spin-table secondaries have been released and come
/// online. Both strings are the kernel's own (`bare_main`), pinned
/// here so a wording change fails loudly instead of timing out.
const REQUIRED_MARKERS: &[&str] = &["NARF Stage 1 Wave 1", "4 CPU(s) online"];

/// Upper bound on the flattened `Image`. The kernel's PT_LOAD
/// extents are a few hundred MiB; a span past this is a malformed
/// or wrong-arch ELF, not a kernel to hand QEMU.
const IMAGE_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Environment variable naming the `bcm2711-rpi-4-b.dtb` to boot
/// with. See the module docs for why the DTB is external.
const DTB_ENV: &str = "NARF_RASPI4B_DTB";

/// How a serial transcript stands against this smoke's markers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    /// Neither the required markers nor a panic marker yet.
    Pending,
    /// Both required markers seen, with no panic before them.
    Ready,
    /// A panic marker appeared before the required markers
    /// completed.
    Panicked,
}

/// Judge `transcript` against the required and panic markers.
///
/// Order matters, not just presence: a panic after the required
/// markers have completed is outside this smoke's early-boot scope
/// (the harness kills QEMU the moment the markers complete, so a
/// later panic is only ever seen when it lands in the same serial
/// chunk), while a panic before completion is a failed boot even
/// if the banner already printed.
fn classify(transcript: &str) -> Verdict {
    let ready_at = REQUIRED_MARKERS
        .iter()
        .map(|marker| transcript.find(marker).map(|at| at + marker.len()))
        .collect::<Option<Vec<_>>>()
        .and_then(|ends| ends.into_iter().max());
    let panic_at = PANIC_MARKERS
        .iter()
        .filter_map(|marker| transcript.find(marker))
        .min();
    match (ready_at, panic_at) {
        (Some(ready), Some(panic)) if panic < ready => Verdict::Panicked,
        (Some(_), _) => Verdict::Ready,
        (None, Some(_)) => Verdict::Panicked,
        (None, None) => Verdict::Pending,
    }
}

/// Flatten a linked aarch64 kernel ELF into the raw arm64 `Image`
/// byte layout: every `PT_LOAD` segment's file bytes placed at
/// `p_paddr - min(p_paddr)`, gaps zero-filled. This is what
/// `objcopy -O binary` produces for this linker script (segment
/// LMAs are contiguous physical addresses from `KERNEL_LOAD_BASE`),
/// done in-process so the smoke needs no binutils and the layout is
/// fixture-testable. BSS (`p_memsz > p_filesz`) is not emitted:
/// the Image stub zeroes it, as it does for the firmware load.
///
/// The result is checked for the arm64 Image magic (`ARM\x64` at
/// offset 56, Linux `Documentation/arch/arm64/booting.rst`) so a
/// kernel built without the Image header fails here rather than
/// branching into ELF bytes on the board.
pub(crate) fn flatten_image(elf: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        elf.len() >= 64 && &elf[..7] == b"\x7fELF\x02\x01\x01",
        "kernel must be an ELF64 little-endian version 1 file"
    );
    ensure!(
        matches!(le16(elf, 16)?, 2 | 3) && le16(elf, 18)? == 183 && le32(elf, 20)? == 1,
        "kernel ELF type/machine/version is not an AArch64 executable"
    );
    ensure!(
        le16(elf, 52)? == 64 && le16(elf, 54)? == 56,
        "unsupported ELF header/program-header extent"
    );
    let ph_offset = usize::try_from(le64(elf, 32)?).context("ELF program-header offset")?;
    let ph_count = usize::from(le16(elf, 56)?);
    ensure!(
        (1..=4096).contains(&ph_count) && ph_offset >= 64,
        "unsupported ELF program-header count/offset"
    );
    let ph_end = ph_offset
        .checked_add(ph_count * 56)
        .context("ELF program-header table overflow")?;
    ensure!(ph_end <= elf.len(), "truncated ELF program-header table");

    // (physical address, file offset, file size, memory size)
    let mut loads: Vec<(u64, u64, u64, u64)> = Vec::new();
    for index in 0..ph_count {
        let entry = &elf[ph_offset + index * 56..ph_offset + (index + 1) * 56];
        if le32(entry, 0)? != 1 {
            continue;
        }
        let (offset, paddr, filesz, memsz) = (
            le64(entry, 8)?,
            le64(entry, 24)?,
            le64(entry, 32)?,
            le64(entry, 40)?,
        );
        ensure!(filesz <= memsz, "ELF PT_LOAD file size exceeds memory size");
        ensure!(
            offset
                .checked_add(filesz)
                .is_some_and(|end| end <= elf.len() as u64),
            "ELF PT_LOAD file extent is truncated/overflowing"
        );
        paddr
            .checked_add(memsz)
            .context("ELF PT_LOAD physical memory extent overflow")?;
        if memsz != 0 {
            loads.push((paddr, offset, filesz, memsz));
        }
    }
    ensure!(!loads.is_empty(), "kernel ELF has no PT_LOAD segments");
    loads.sort_by_key(|&(paddr, ..)| paddr);
    for pair in loads.windows(2) {
        ensure!(
            pair[0].0 + pair[0].3 <= pair[1].0,
            "ELF PT_LOAD segments overlap in physical memory"
        );
    }
    let base = loads[0].0;
    let end = loads
        .iter()
        .map(|&(paddr, _, filesz, _)| paddr + filesz)
        .max()
        .context("kernel ELF has no PT_LOAD file bytes")?;
    let size = end - base;
    ensure!(
        size > 64 && size <= IMAGE_MAX_BYTES,
        "flattened Image is {size} bytes, outside the sane range"
    );
    let mut image = vec![0u8; usize::try_from(size).context("Image size")?];
    for &(paddr, offset, filesz, _) in &loads {
        let at = usize::try_from(paddr - base).context("Image segment offset")?;
        let from = usize::try_from(offset).context("Image segment file offset")?;
        let len = usize::try_from(filesz).context("Image segment length")?;
        image[at..at + len].copy_from_slice(&elf[from..from + len]);
    }
    ensure!(
        &image[56..60] == b"ARM\x64",
        "flattened kernel has no arm64 Image magic at offset 56 — \
         the .boot.header Image header is missing"
    );
    Ok(image)
}

fn le16(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .context("truncated ELF field")?
            .try_into()?,
    ))
}

fn le32(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .context("truncated ELF field")?
            .try_into()?,
    ))
}

fn le64(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .context("truncated ELF field")?
            .try_into()?,
    ))
}

/// Write the flattened `Image` for `kernel` (the linked ELF) under
/// `root/target/raspi4b/` and return its path.
fn write_image(root: &Path, kernel: &Path) -> Result<PathBuf> {
    let elf = std::fs::read(kernel)
        .with_context(|| format!("reading kernel ELF {}", kernel.display()))?;
    let image = flatten_image(&elf)?;
    let dir = root.join("target").join("raspi4b");
    std::fs::create_dir_all(&dir).with_context(|| format!("mkdir {}", dir.display()))?;
    let path = dir.join("Image");
    std::fs::write(&path, &image).with_context(|| format!("writing {}", path.display()))?;
    println!(
        "cargo narf: raspi4b Image {} ({} bytes from {})",
        path.display(),
        image.len(),
        kernel.display()
    );
    Ok(path)
}

/// Resolve and sanity-check the board DTB from [`DTB_ENV`].
fn dtb_path() -> Result<PathBuf> {
    let raw = std::env::var(DTB_ENV).map_err(|_| {
        anyhow::anyhow!(
            "{DTB_ENV} is not set: QEMU's raspi4b machine generates no device \
             tree, so the smoke needs a bcm2711-rpi-4-b.dtb from outside \
             (the Raspberry Pi firmware repository's boot/ directory, or a \
             Linux dtbs build). CI provides it via \
             .github/actions/setup-raspi-dtb."
        )
    })?;
    let path = PathBuf::from(raw);
    let bytes = std::fs::read(&path)
        .with_context(|| format!("reading {DTB_ENV} DTB {}", path.display()))?;
    validate_dtb(&bytes).with_context(|| format!("{DTB_ENV}={}", path.display()))?;
    Ok(path)
}

/// Check that `bytes` is an FDT for the Pi 4 Model B: magic,
/// totalsize within the file, and the root compatibles the Linux
/// `bcm2711-rpi-4-b.dts` declares. The compatible strings are
/// searched as NUL-terminated byte strings anywhere in the blob —
/// this is a wrong-board guard, not a device-tree parser; the
/// guest does the real parsing.
fn validate_dtb(bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() >= 40, "DTB is shorter than an FDT header");
    let be32 = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
    ensure!(be32(0) == 0xd00d_feed, "DTB has no FDT magic");
    let total = be32(4) as usize;
    ensure!(
        (40..=bytes.len()).contains(&total),
        "DTB totalsize {total} is outside the {}-byte file",
        bytes.len()
    );
    for compatible in [b"raspberrypi,4-model-b\0".as_slice(), b"brcm,bcm2711\0"] {
        ensure!(
            bytes[..total]
                .windows(compatible.len())
                .any(|window| window == compatible),
            "DTB does not declare the {} compatible — is this \
             bcm2711-rpi-4-b.dtb?",
            String::from_utf8_lossy(&compatible[..compatible.len() - 1])
        );
    }
    Ok(())
}

/// The QEMU command line for the board boot, pure over its inputs
/// so the machine shape is fixture-testable.
///
/// - `-machine raspi4b -cpu cortex-a72 -smp 4 -m 2G` is the board
///   QEMU models (BCM2711, 4× Cortex-A72, 2 GiB); the generic
///   aarch64 arm's `virt` machine, `-cpu max`, MTE and virtio
///   devices do not exist here.
/// - Both serial slots (PL011 UART0 and the mini-UART) mux onto
///   stdio: the DTB's `stdout-path` names the mini-UART
///   (`serial0`), so the console transcript arrives on that slot,
///   not the PL011 — capturing only one slot reads as a boot hang.
/// - `-nic none`: no SD image and no network are attached; this
///   smoke stops at SMP-online, before either could matter, and a
///   default user-net backend would only add host variance.
/// - `-no-reboot`: a guest watchdog reset exits QEMU instead of
///   rebooting into a second, confusing boot.
fn qemu_args(image: &Path, dtb: &Path, display: &str, append: &str) -> Vec<String> {
    let mut args: Vec<String> = [
        "-machine",
        "raspi4b",
        "-cpu",
        "cortex-a72",
        "-smp",
        "4",
        "-m",
        "2G",
        "-chardev",
        "stdio,id=sermux,mux=on,signal=off",
        "-serial",
        "chardev:sermux",
        "-serial",
        "chardev:sermux",
        "-display",
        display,
        "-no-reboot",
        "-nic",
        "none",
        "-kernel",
    ]
    .iter()
    .map(|arg| arg.to_string())
    .collect();
    args.push(image.display().to_string());
    args.push("-dtb".into());
    args.push(dtb.display().to_string());
    // BCM2711 has no SMMU backend in NARF: identity DMA is the
    // explicit `iommu=pt` opt-in, named on every boot.
    args.push("-append".into());
    args.push(if append.is_empty() {
        "iommu=pt".to_string()
    } else {
        format!("iommu=pt {append}")
    });
    args
}

/// Boot the already-built raspi4b kernel on QEMU `raspi4b` and
/// judge the transcript by [`REQUIRED_MARKERS`]. `args` carries
/// the board/display/composition selections; the kernel ELF is
/// flattened here, after `cargo_build` has patched the KASLR
/// relocation and kallsyms tables into it.
pub(crate) fn boot_smoke(
    args: &BuildArgs,
    root: &Path,
    kernel: &Path,
    timeout_secs: u64,
) -> Result<()> {
    let image = write_image(root, kernel)?;
    let dtb = dtb_path()?;
    let plan = super::composition_plan(args, root)?;
    let append = qemu_append(&[
        std::env::var("XTASK_QEMU_APPEND").unwrap_or_default(),
        super::composition::boot_arguments(&plan).join(" "),
    ])?;
    let qemu = args.arch.qemu_bin();
    let mut cmd = Command::new(qemu);
    cmd.args(qemu_args(&image, &dtb, &args.display, &append));
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());
    println!(
        "cargo narf test boot-smoke (raspi4b): launching {qemu} -machine raspi4b \
         -kernel {} -dtb {}",
        image.display(),
        dtb.display()
    );
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {qemu}"))?;
    let stdout = child.stdout.take().context("qemu child has no stdout")?;
    let transcript = Arc::new(Mutex::new(Vec::<u8>::new()));
    let reader = {
        let transcript = Arc::clone(&transcript);
        let tee = serial_tee_enabled();
        std::thread::spawn(move || {
            let mut stdout = stdout;
            let mut chunk = [0u8; 16 * 1024];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(length) => {
                        let chunk = &chunk[..length];
                        if tee {
                            let mut out = std::io::stdout().lock();
                            let _ = out.write_all(chunk).and_then(|()| out.flush());
                        }
                        transcript
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .extend_from_slice(chunk);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
    };
    let snapshot = |transcript: &Arc<Mutex<Vec<u8>>>| {
        transcript
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let outcome = loop {
        let bytes = snapshot(&transcript);
        let verdict = classify(&String::from_utf8_lossy(&bytes));
        if verdict != Verdict::Pending {
            break verdict;
        }
        if let Some(status) = child.try_wait()? {
            // QEMU exited on its own (guest watchdog reset under
            // -no-reboot, or an emulator error). Give the reader a
            // moment to drain the pipe, then judge what arrived.
            let _ = reader.join();
            let bytes = snapshot(&transcript);
            let verdict = classify(&String::from_utf8_lossy(&bytes));
            if verdict == Verdict::Ready {
                println!(
                    "cargo narf test boot-smoke (raspi4b): markers seen, \
                     QEMU exited with {status}"
                );
                return Ok(());
            }
            emit_serial_tail(&bytes);
            bail!(
                "cargo narf test boot-smoke (raspi4b): QEMU exited with \
                 {status} before the boot markers completed"
            );
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            emit_serial_tail(&snapshot(&transcript));
            bail!(
                "cargo narf test boot-smoke (raspi4b): boot markers not seen \
                 within {timeout_secs}s — possible boot hang"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // Markers completed or a panic landed: this smoke's verdict is
    // in, and the guest has no power-off to wait for. Kill QEMU
    // rather than letting late init run on into devices QEMU does
    // not model.
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    match outcome {
        Verdict::Ready => {
            println!(
                "cargo narf test boot-smoke (raspi4b): Stage 1 banner and \
                 4 CPU(s) online, no panic markers"
            );
            Ok(())
        }
        Verdict::Panicked => {
            let bytes = snapshot(&transcript);
            emit_serial_tail(&bytes);
            bail!("cargo narf test boot-smoke (raspi4b): kernel panic during boot");
        }
        Verdict::Pending => unreachable!("the poll loop only breaks on a verdict"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal AArch64 ELF64 with the given PT_LOAD segments:
    /// `(paddr, file bytes, memsz)`. File bytes are laid out after
    /// the header + program headers.
    fn elf(loads: &[(u64, &[u8], u64)]) -> Vec<u8> {
        let header_len = 64 + loads.len() * 56;
        let mut bytes = vec![0u8; header_len];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&(loads.len() as u16).to_le_bytes());
        for (index, &(paddr, file, memsz)) in loads.iter().enumerate() {
            let offset = bytes.len();
            bytes.extend_from_slice(file);
            let at = 64 + index * 56;
            bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&(offset as u64).to_le_bytes());
            // Deliberately unrelated to p_paddr: flattening must use
            // the physical address, never the kernel-half VA.
            bytes[at + 16..at + 24].copy_from_slice(&(paddr | 0xffff_ff80_0000_0000).to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&paddr.to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&(file.len() as u64).to_le_bytes());
            bytes[at + 40..at + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        bytes
    }

    fn boot_segment() -> Vec<u8> {
        let mut segment = vec![0u8; 128];
        segment[56..60].copy_from_slice(b"ARM\x64");
        segment
    }

    #[test]
    fn flatten_places_segments_by_paddr_with_zero_gaps() {
        let boot = boot_segment();
        // Out of order in the program headers, a gap between the
        // segments, and BSS past the second segment's file bytes:
        // the Image carries file bytes only, gap zero-filled.
        let raw = elf(&[(0x4009_0000, b"DATA", 0x2000), (0x4008_0000, &boot, 0x8000)]);
        let image = flatten_image(&raw).unwrap();
        assert_eq!(image.len(), 0x1_0004);
        assert_eq!(&image[..128], &boot[..]);
        assert!(image[128..0x1_0000].iter().all(|byte| *byte == 0));
        assert_eq!(&image[0x1_0000..], b"DATA");
    }

    #[test]
    fn flatten_rejects_missing_magic_overlap_and_truncation() {
        // No Image header: an ELF the board would branch into raw.
        let raw = elf(&[(0x4008_0000, &[0u8; 128], 128)]);
        assert!(flatten_image(&raw).is_err());
        // Overlapping physical extents (BSS counts).
        let boot = boot_segment();
        let raw = elf(&[(0x4008_0000, &boot, 0x1_0000), (0x4008_8000, b"X", 1)]);
        assert!(flatten_image(&raw).is_err());
        // A segment claiming file bytes past the end of the file.
        let mut raw = elf(&[(0x4008_0000, &boot, 128)]);
        raw[64 + 32..64 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(flatten_image(&raw).is_err());
        // Not an ELF at all, and a wrong-machine ELF.
        assert!(flatten_image(b"not a kernel").is_err());
        let mut raw = elf(&[(0x4008_0000, &boot, 128)]);
        raw[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert!(flatten_image(&raw).is_err());
    }

    #[test]
    fn qemu_args_are_the_board_shape() {
        let args = qemu_args(
            Path::new("target/raspi4b/Image"),
            Path::new("bcm2711-rpi-4-b.dtb"),
            "none",
            "",
        );
        assert_eq!(
            args,
            [
                "-machine",
                "raspi4b",
                "-cpu",
                "cortex-a72",
                "-smp",
                "4",
                "-m",
                "2G",
                "-chardev",
                "stdio,id=sermux,mux=on,signal=off",
                "-serial",
                "chardev:sermux",
                "-serial",
                "chardev:sermux",
                "-display",
                "none",
                "-no-reboot",
                "-nic",
                "none",
                "-kernel",
                "target/raspi4b/Image",
                "-dtb",
                "bcm2711-rpi-4-b.dtb",
                "-append",
                "iommu=pt",
            ]
        );
        // A command line rides -append, which QEMU injects into
        // the -dtb blob's /chosen/bootargs.
        let args = qemu_args(Path::new("Image"), Path::new("board.dtb"), "none", "quiet");
        assert_eq!(&args[args.len() - 2..], ["-append", "iommu=pt quiet"]);
    }

    #[test]
    fn dtb_validation_accepts_pi4_and_rejects_other_boards() {
        let mut dtb = vec![0u8; 40];
        dtb[0..4].copy_from_slice(&0xd00d_feedu32.to_be_bytes());
        dtb.extend_from_slice(b"raspberrypi,4-model-b\0brcm,bcm2711\0");
        let total = dtb.len() as u32;
        dtb[4..8].copy_from_slice(&total.to_be_bytes());
        assert!(validate_dtb(&dtb).is_ok());
        // Wrong board, bad magic, and a totalsize past the file.
        let mut other = dtb.clone();
        other[40..47].copy_from_slice(b"raspber");
        other[47] = b'x';
        assert!(validate_dtb(&other).is_err());
        let mut bad_magic = dtb.clone();
        bad_magic[0] = 0;
        assert!(validate_dtb(&bad_magic).is_err());
        let mut truncated = dtb;
        truncated[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(validate_dtb(&truncated).is_err());
    }

    #[test]
    fn classify_requires_both_markers_without_an_earlier_panic() {
        assert_eq!(classify(""), Verdict::Pending);
        assert_eq!(
            classify("NARF Stage 1 Wave 1 — hello\n  smp: started 3 AP(s); 4 CPU(s) online\n"),
            Verdict::Ready
        );
        // Banner alone is not a boot: the spin-table secondaries
        // are half of what this smoke exists to prove.
        assert_eq!(classify("NARF Stage 1 Wave 1 — hello\n"), Verdict::Pending);
        assert_eq!(
            classify("NARF Stage 1 Wave 1\n*** KERNEL PANIC ***\n"),
            Verdict::Panicked
        );
        // A panic after the markers completed is late-init, outside
        // this smoke's scope; the harness has already killed QEMU.
        assert_eq!(
            classify("NARF Stage 1 Wave 1\n4 CPU(s) online\n*** KERNEL PANIC ***\n"),
            Verdict::Ready
        );
    }
}
