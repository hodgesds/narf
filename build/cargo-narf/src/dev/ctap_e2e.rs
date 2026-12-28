// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cargo narf smoke ctap-e2e`: fixture CTAP2 token + fixture-TPM
//! acceptance in a booted QEMU guest (#1007).
//!
//! QEMU has no CTAP HID device model, so the guest half
//! (`power/src/ctap_e2e.rs`, built only under the `ctap-e2e`
//! feature) runs the fixture token in-guest speaking real CTAPHID
//! reports through the `HidPipe` seam, and the fixture TPM
//! answering the real TPM 2.0 command stream. This harness builds
//! that kernel, boots it with `narf.ctap_e2e=acceptance`, and
//! requires every stage marker plus `CTAP-E2E: PASS` and the
//! matching QEMU debug-exit status. `--tpm-socket` additionally
//! attaches a host swtpm as tpm-crb (x86_64; NARF does not start
//! swtpm) so the same boot exercises the real CRB transport's
//! presence alongside the fixture conversation.
//!
//! Silicon remainder, stated plainly: a real CTAP2 token and a
//! real TPM on hardware. This harness proves enrollment,
//! hmac-secret resume, and the TPM slot conversation in a booted
//! guest under harness control; it does not claim hardware.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

const MARKER: &str = "CTAP-E2E:";
/// `power::ctap_e2e::EXIT_PASS`.
const EXIT_PASS_CODE: i32 = 0x20;
const EXPECTED_STAGES: [&str; 11] = [
    "token-primary-resume",
    "token-backup-resume",
    "token-wrong-pin",
    "token-unplugged",
    "token-forged",
    "token-enrolled token-resumed",
    "tpm-round-trip",
    "tpm-pcr-drift",
    "tpm-absent",
    "tpm-nv-epoch",
    "tpm-sealed tpm-unsealed",
];

/// QEMU's status for a guest exit code: isa-debug-exit reports
/// `code << 1 | 1`; aarch64 semihosting reports the code itself.
fn exit_status(arch: super::Arch, code: i32) -> i32 {
    match arch {
        super::Arch::X86_64 => (code << 1) | 1,
        super::Arch::Aarch64 => code,
    }
}

/// Options for `cargo narf smoke ctap-e2e`.
#[derive(clap::Args, Clone)]
pub struct Args {
    #[command(flatten)]
    pub build: super::BuildArgs,

    /// Seconds the boot may take.
    #[arg(long, default_value_t = 600)]
    pub timeout_secs: u64,

    /// A swtpm control socket to attach as a TPM 2.0 (tpm-crb,
    /// x86_64 only); the host has to provide swtpm.
    #[arg(long, value_name = "SOCKET")]
    pub tpm_socket: Option<PathBuf>,

    /// Boot this kernel instead of building one. It must have been
    /// built with the `ctap-e2e` feature.
    #[arg(long, value_name = "PATH")]
    pub kernel: Option<PathBuf>,
}

fn qemu_args(args: &Args, kernel: &Path, append: &str) -> Result<Vec<String>> {
    let mut q = match args.build.arch {
        super::Arch::X86_64 => {
            let kvm = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/kvm")
                .is_ok();
            let mut q: Vec<String> = vec![
                "-machine".into(),
                "q35".into(),
                "-cpu".into(),
                "max,phys-bits=40".into(),
                "-smp".into(),
                "1".into(),
                "-m".into(),
                "2048M".into(),
            ];
            if kvm {
                q.extend(["-accel".into(), "kvm".into()]);
            }
            q.extend([
                "-nodefaults".into(),
                "-serial".into(),
                "stdio".into(),
                "-display".into(),
                "none".into(),
                "-no-reboot".into(),
                "-device".into(),
                "isa-debug-exit,iobase=0xf4,iosize=0x04".into(),
            ]);
            if let Some(socket) = &args.tpm_socket {
                q.extend([
                    "-chardev".into(),
                    format!("socket,id=chrtpm,path={}", socket.display()),
                    "-tpmdev".into(),
                    "emulator,id=tpm0,chardev=chrtpm".into(),
                    "-device".into(),
                    "tpm-crb,tpmdev=tpm0".into(),
                ]);
            }
            q.extend([
                "-append".into(),
                append.into(),
                "-kernel".into(),
                kernel.display().to_string(),
            ]);
            q
        }
        super::Arch::Aarch64 => {
            if args.tpm_socket.is_some() {
                bail!("ctap-e2e: --tpm-socket is x86_64-only (tpm-crb wiring)");
            }
            let mut q = args.build.arch.qemu_args(
                kernel,
                "none",
                super::HwProfile::LegacyOnly,
                super::GpuBackend::Virtio2d,
                append,
            )?;
            if let Some(at) = q.iter().position(|a| a == "-smp") {
                q[at + 1] = "1".into();
            }
            q
        }
    };
    Ok(std::mem::take(&mut q))
}

pub fn run(args: &Args) -> Result<()> {
    if super::which(args.build.arch.qemu_bin()).is_none() {
        bail!("ctap-e2e: `{}` not on $PATH", args.build.arch.qemu_bin());
    }
    let root = super::workspace_root()?;
    let kernel = match &args.kernel {
        Some(k) => k.clone(),
        None => {
            // The guest half exists only in ctap-e2e builds; never
            // boot a production kernel and call it acceptance.
            let mut build = args.build.clone();
            if !build.features.split(',').any(|f| f.trim() == "ctap-e2e") {
                if build.features.is_empty() {
                    build.features = "ctap-e2e".into();
                } else {
                    build.features = format!("{},ctap-e2e", build.features);
                }
            }
            super::cargo_build(&build, &root)?.join(&build.package)
        }
    };
    if !kernel.exists() {
        bail!("ctap-e2e: no kernel at {}", kernel.display());
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let run_dir = root.join("target/ctap-e2e").join(format!("run-{stamp}"));
    std::fs::create_dir_all(&run_dir)?;
    let log = run_dir.join("serial.log");
    println!(
        "ctap-e2e: booting {} (logs in {})",
        kernel.display(),
        run_dir.display()
    );
    let qemu = qemu_args(args, &kernel, "iommu=pt narf.ctap_e2e=acceptance")?;
    let mut child = Command::new(args.build.arch.qemu_bin())
        .args(qemu)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning QEMU")?;
    let stdout = child.stdout.take().context("QEMU stdout")?;
    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut lines = Vec::new();
    let mut out = std::fs::File::create(&log)?;
    let status = loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                use std::io::Write as _;
                let _ = writeln!(out, "{line}");
                if line.contains(MARKER) {
                    println!("  {line}");
                }
                lines.push(line);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break child.wait()?.code();
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
    };
    let _ = reader.join();
    if let Some(line) = lines.iter().find(|l| l.contains(&format!("{MARKER} FAIL"))) {
        bail!(
            "ctap-e2e: guest reported failure: {line} (log {})",
            log.display()
        );
    }
    for stage in EXPECTED_STAGES {
        if !lines
            .iter()
            .any(|l| l.contains(&format!("{MARKER} {stage}")))
        {
            bail!(
                "ctap-e2e: missing stage marker `{stage}` (status {status:?}, log {})",
                log.display()
            );
        }
    }
    if !lines.iter().any(|l| l.contains(&format!("{MARKER} PASS"))) {
        bail!(
            "ctap-e2e: no PASS marker (status {status:?}, log {})",
            log.display()
        );
    }
    let want = exit_status(args.build.arch, EXIT_PASS_CODE);
    if status != Some(want) {
        bail!(
            "ctap-e2e: QEMU status {status:?}, want {want} (log {})",
            log.display()
        );
    }
    println!("ctap-e2e: PASS (fixture token + fixture TPM, guest acceptance)");
    Ok(())
}
