// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cargo narf report` — host-side bug reporting.
//!
//! Collects only the §7c allow-list from the one-line-install design
//! record (`~/workspace/queue/one-line-install-2026-12-02.md` §7),
//! redacts it, shows a mandatory preview, and files a public GitHub
//! issue via `gh` (primary), `GH_TOKEN` + curl (fallback), or prints
//! the report for manual filing (no auth). No new dependencies: the
//! crate already has only anyhow + clap, and posting goes through
//! subprocesses the user already trusts.
//!
//! The in-NARF path (L13) is intentionally not here: under NARF there
//! is no `lspci`/`lsusb` and no `gh`, so that path collects from
//! NARF-native sources and saves to a file instead of posting.

use std::collections::HashMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, ValueEnum};

/// Maximum size of the attached `narf-report.json` file (64 KiB, §7i).
pub const MAX_ATTACHMENT_BYTES: usize = 64 * 1024;
/// How many lines of a saved boot log are ever included (§7c).
pub const BOOT_LOG_TAIL_LINES: usize = 50;

/// A command runner: production spawns real commands, tests inject
/// fixture outputs. `output` returns `None` when the program is
/// missing or exits non-zero — a missing collector is omitted from
/// the report, never fatal.
pub trait Runner {
    fn output(&self, program: &str, args: &[&str]) -> Option<String>;
    fn status(&self, program: &str, args: &[&str]) -> bool;
}

pub struct RealRunner;

impl Runner for RealRunner {
    fn output(&self, program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).output().ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn status(&self, program: &str, args: &[&str]) -> bool {
        Command::new(program)
            .args(args)
            .output()
            .is_ok_and(|out| out.status.success())
    }
}

/// Fake runner for unit tests: exact (program, args) lookup.
#[cfg(test)]
pub struct FakeRunner {
    outputs: HashMap<(String, Vec<String>), String>,
    statuses: HashMap<(String, Vec<String>), bool>,
}

#[cfg(test)]
impl FakeRunner {
    fn new() -> Self {
        Self {
            outputs: HashMap::new(),
            statuses: HashMap::new(),
        }
    }

    fn with_output(mut self, program: &str, args: &[&str], output: &str) -> Self {
        self.outputs.insert(
            (
                program.to_string(),
                args.iter().map(|arg| (*arg).to_string()).collect(),
            ),
            output.to_string(),
        );
        self
    }
}

#[cfg(test)]
impl Runner for FakeRunner {
    fn output(&self, program: &str, args: &[&str]) -> Option<String> {
        self.outputs
            .get(&(
                program.to_string(),
                args.iter().map(|arg| (*arg).to_string()).collect(),
            ))
            .cloned()
    }

    fn status(&self, program: &str, args: &[&str]) -> bool {
        self.statuses
            .get(&(
                program.to_string(),
                args.iter().map(|arg| (*arg).to_string()).collect(),
            ))
            .copied()
            .unwrap_or(false)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum DeviceStatus {
    #[default]
    Fails,
    Works,
    Partial,
    Untested,
}

impl DeviceStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fails => "fails",
            Self::Works => "works",
            Self::Partial => "partial",
            Self::Untested => "untested",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "fails" => Some(Self::Fails),
            "works" => Some(Self::Works),
            "partial" => Some(Self::Partial),
            "untested" => Some(Self::Untested),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bus {
    Pci,
    Usb,
}

impl Bus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pci => "pci",
            Self::Usb => "usb",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PciDevice {
    pub slot: String,
    pub vendor_id: String,
    pub device_id: String,
    pub class: Option<String>,
    pub driver: Option<String>,
    pub description: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsbDevice {
    pub vendor_id: String,
    pub product_id: String,
    pub description: String,
}

/// One entry of the §7j structured metadata `devices[]` array.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceMeta {
    pub bus: Bus,
    pub vendor_id: String,
    pub device_id: String,
    pub subsystem_vendor_id: Option<String>,
    pub subsystem_device_id: Option<String>,
    pub class: Option<String>,
    pub driver: Option<String>,
    pub status: DeviceStatus,
}

/// The §7j v1 report metadata. `narf_commit` is omitted when unknown
/// — never guessed. `kernel_release` is the NARF UTS string systemd
/// sees (`uname -r` under NARF, currently `6.1.0-narf`, hardcoded at
/// `userspace/src/handlers/sys_uname.rs:8`) — it is independent of
/// both the release version (`narf_version`, 0.1.0) and the workspace
/// Cargo version (`/proc/sys/kernel/*` strings, which do track
/// `CARGO_PKG_VERSION`). The two are recorded separately so a report
/// never confuses them. Open decision for Daniel (D22): is the
/// v0.1.0 tag still the plan, with UTS staying 6.x, or does the
/// release move to 6.x — or to 7.0, as Daniel floated 2026-12-02?
/// The 7.0 float is ambiguous three ways: (a) release tag / NARF
/// version v7.0.0, (b) UTS_RELEASE 7.0.0-narf, or (c) both aligned
/// at 7.0. Risk if (b): `sys_uname.rs:40-42` notes software gates
/// features on `uname -r >= X.Y`, so reporting a version ahead of
/// what NARF implements could make systemd/glibc enable code paths
/// expecting features NARF lacks; 6.1.0 already clears systemd's
/// 5.4 floor. If (a) only, UTS can stay 6.1.0 and the release is
/// just versioning. Confirm which before any version-bump lane runs.
#[derive(Clone, Debug)]
pub struct ReportMetadata {
    pub narf_version: String,
    pub arch: String,
    pub install_channel: String,
    pub narf_commit: Option<String>,
    pub kernel_release: Option<String>,
    pub devices: Vec<DeviceMeta>,
    pub symptom: String,
    pub repro: Option<String>,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Short summary of the problem (becomes the issue title).
    #[arg(long)]
    title: String,

    /// What happened, in your own words (required — a report with no
    /// human description is unactionable).
    #[arg(long)]
    symptom: String,

    /// Steps to reproduce, in your own words.
    #[arg(long)]
    repro: Option<String>,

    /// Extra free-text details to append to the report.
    #[arg(long)]
    body: Option<String>,

    /// A device this report is about, as VENDOR:DEVICE (lowercase
    /// 4-hex, e.g. 14c3:0616), optionally prefixed with pci:/usb:
    /// and suffixed with :works|:partial|:fails|:untested.
    /// Repeatable. Devices not listed here stay in the raw lspci
    /// output but do not enter the structured metadata.
    #[arg(long = "device", value_name = "ID")]
    devices: Vec<String>,

    /// NARF version to record (default: the installed payload
    /// version file, else "unknown").
    #[arg(long)]
    narf_version: Option<String>,

    /// NARF commit to record (default: release-manifest.json, else
    /// git HEAD in a checkout; omitted when unknown — never guessed).
    #[arg(long)]
    narf_commit: Option<String>,

    /// NARF kernel release (UTS string) to record, e.g. 6.1.0-narf.
    /// Default: the UTS_RELEASE constant in a checkout's
    /// userspace/src/handlers/sys_uname.rs when one is found, else
    /// omitted. This is NOT the host Linux kernel (see --os-release
    /// / uname -r) and NOT the release version (--narf-version).
    #[arg(long)]
    kernel_release: Option<String>,

    /// Architecture to record (default: the host architecture).
    #[arg(long)]
    arch: Option<String>,

    /// Install channel: "tagged" (a vX.Y.Z release) or "head"
    /// (built from source). Default: tagged when a version is known,
    /// else head.
    #[arg(long)]
    install_channel: Option<String>,

    /// os-release file used for host distro detection.
    #[arg(long, default_value = "/etc/os-release")]
    os_release: PathBuf,

    /// Saved NARF boot log to take the last 50 lines from (default:
    /// /var/log/narf-boot-0001.log when it exists).
    #[arg(long)]
    boot_log: Option<PathBuf>,

    /// Write the rendered body to this directory as
    /// narf-report-body.md plus narf-report.json, instead of posting.
    #[arg(long)]
    save: Option<PathBuf>,

    /// Open $EDITOR on the rendered body before the preview step.
    #[arg(long)]
    edit: bool,

    /// Print the preview and exit without posting.
    #[arg(long, visible_alias = "print-only")]
    dry_run: bool,

    /// Skip the confirmation prompt (the preview is still printed).
    #[arg(long)]
    yes: bool,

    /// GitHub repository to file the issue in, as `owner/repo`.
    /// Named `--target-repo` (not `--repo`) because the top-level
    /// `--repo PATH` flag — the NARF checkout path, used by the `pkg`
    /// group — is global, and clap panics when a subcommand redefines
    /// a global arg with a different type.
    #[arg(long = "target-repo", default_value = "hodgesds/narf")]
    target_repo: String,

    /// Label to apply to the created issue (omitted on retry if the
    /// label does not exist — a missing label never loses a report).
    #[arg(long, default_value = "bug-report")]
    label: String,

    /// Skip the PCI-ID dedupe search over open issues.
    #[arg(long)]
    no_dedupe: bool,
}

/// The collected, redacted report: rendered body + attachment JSON.
pub struct CollectedReport {
    pub title: String,
    pub body: String,
    /// Full attachment file: metadata JSON plus raw diagnostics.
    pub attachment_json: String,
    pub pci_ids: Vec<String>,
}

pub fn run_report(args: ReportArgs) -> Result<()> {
    run_report_with(&RealRunner, args)
}

fn run_report_with(runner: &dyn Runner, args: ReportArgs) -> Result<()> {
    let mut report = collect(runner, &args)?;
    if args.edit {
        report.body = edit_body(&report.body)?;
    }
    if let Some(save_dir) = &args.save {
        return save_report(save_dir, &report);
    }
    print_preview(&args.target_repo, &report);
    if args.dry_run {
        println!("--dry-run: not posted.");
        return Ok(());
    }
    if !args.no_dedupe {
        print_dedupe_matches(runner, &args.target_repo, &report.pci_ids);
    }
    if !args.yes && !confirm_post()? {
        println!("Not posted.");
        return Ok(());
    }
    post_report(runner, &args, &report)
}

fn collect(runner: &dyn Runner, args: &ReportArgs) -> Result<CollectedReport> {
    let hostname = env::var("HOSTNAME").ok().or_else(|| {
        runner
            .output("hostname", &[])
            .map(|out| out.trim().to_string())
    });
    let username = env::var("USER").ok();
    let home = env::var("HOME").ok();
    let redactor = Redactor {
        hostname: hostname.as_deref(),
        username: username.as_deref(),
        home: home.as_deref(),
    };

    let narf_version = args.narf_version.clone().unwrap_or_else(|| {
        read_first_line(Path::new("/usr/lib/narf/uefi/version"))
            .unwrap_or_else(|| "unknown".to_string())
    });
    let arch = args
        .arch
        .clone()
        .unwrap_or_else(|| env::consts::ARCH.to_string());
    let install_channel = match &args.install_channel {
        Some(channel) => match channel.as_str() {
            "tagged" => format!("tagged v{narf_version}"),
            "head" => "head".to_string(),
            other => bail!("--install-channel must be 'tagged' or 'head', not '{other}'"),
        },
        None => {
            if narf_version == "unknown" {
                "head".to_string()
            } else {
                format!("tagged v{narf_version}")
            }
        }
    };
    let narf_commit = args.narf_commit.clone().or_else(|| {
        read_manifest_commit(Path::new("/usr/lib/narf/uefi/release-manifest.json")).or_else(|| {
            runner
                .output("git", &["rev-parse", "HEAD"])
                .map(|out| out.trim().to_string())
        })
    });
    let kernel_release = args
        .kernel_release
        .clone()
        .or_else(find_checkout_uts_release);

    let os_release = fs::read_to_string(&args.os_release).unwrap_or_default();
    let (distro, format) = describe_os_release(&os_release);
    let host_kernel = runner
        .output("uname", &["-r"])
        .map(|out| out.trim().to_string());
    let cpu_model = read_cpu_model(Path::new("/proc/cpuinfo"));
    let mem_total = read_mem_total(Path::new("/proc/meminfo"));
    let secure_boot = runner.output("mokutil", &["--sb-state"]).and_then(|out| {
        let lower = out.to_ascii_lowercase();
        if lower.contains("enabled") {
            Some("enabled")
        } else if lower.contains("disabled") {
            Some("disabled")
        } else {
            None
        }
    });

    let lspci_raw = runner.output("lspci", &["-nn"]).unwrap_or_default();
    let lspci_k = runner.output("lspci", &["-k"]).unwrap_or_default();
    let pci_devices = parse_pci_devices(&lspci_raw, &lspci_k);
    let lsusb_raw = runner.output("lsusb", &[]).unwrap_or_default();
    let usb_devices = parse_usb_devices(&lsusb_raw);
    let uefi_status = runner.output("narf-uefi", &["status"]);
    let boot_log = boot_log_tail(args.boot_log.as_deref());

    let mut devices = Vec::new();
    for selector in &args.devices {
        devices.push(select_device(selector, &pci_devices, &usb_devices)?);
    }
    let pci_ids: Vec<String> = devices
        .iter()
        .filter(|device| device.bus == Bus::Pci)
        .map(|device| format!("{}:{}", device.vendor_id, device.device_id))
        .collect();

    let metadata = ReportMetadata {
        narf_version: narf_version.clone(),
        arch: arch.clone(),
        install_channel: install_channel.clone(),
        narf_commit: narf_commit.clone(),
        kernel_release: kernel_release.clone(),
        devices: devices.clone(),
        symptom: args.symptom.clone(),
        repro: args.repro.clone(),
    };
    let attachment_json = render_attachment_json(
        &metadata,
        &lspci_raw,
        &lsusb_raw,
        &uefi_status,
        &boot_log,
        &redactor,
    );
    let body = render_body(
        &metadata,
        &distro,
        &format,
        host_kernel.as_deref(),
        cpu_model.as_deref(),
        mem_total.as_deref(),
        secure_boot,
        &pci_devices,
        &usb_devices,
        &lspci_raw,
        &lsusb_raw,
        uefi_status.as_deref(),
        boot_log.as_deref(),
        args.body.as_deref(),
        &redactor,
    );
    let body = redactor.redact(&body);
    let title = format!(
        "[bug-report] {}{}",
        args.title,
        pci_ids
            .first()
            .map(|id| format!(" ({id})"))
            .unwrap_or_default()
    );

    Ok(CollectedReport {
        title,
        body,
        attachment_json,
        pci_ids,
    })
}

/// Pick one `--device` selector out of the enumerated devices,
/// filling class/driver from the enumeration when found.
fn select_device(
    selector: &str,
    pci_devices: &[PciDevice],
    usb_devices: &[UsbDevice],
) -> Result<DeviceMeta> {
    let (bus, vendor_id, device_id, status) = parse_device_selector(selector)?;
    let (class, driver) = match bus {
        Some(Bus::Pci) | None => pci_devices
            .iter()
            .find(|device| device.vendor_id == vendor_id && device.device_id == device_id)
            .map(|device| (device.class.clone(), device.driver.clone()))
            .unwrap_or((None, None)),
        Some(Bus::Usb) => (None, None),
    };
    let bus = match bus {
        Some(bus) => bus,
        None => {
            if pci_devices
                .iter()
                .any(|device| device.vendor_id == vendor_id && device.device_id == device_id)
            {
                Bus::Pci
            } else if usb_devices
                .iter()
                .any(|device| device.vendor_id == vendor_id && device.product_id == device_id)
            {
                Bus::Usb
            } else {
                Bus::Pci
            }
        }
    };
    Ok(DeviceMeta {
        bus,
        vendor_id,
        device_id,
        subsystem_vendor_id: None,
        subsystem_device_id: None,
        class,
        driver,
        status,
    })
}

/// Parse `--device` selectors: `14c3:0616`, `pci:14c3:0616`,
/// `usb:13d3:3604`, optionally suffixed with `:fails` etc.
pub fn parse_device_selector(
    selector: &str,
) -> Result<(Option<Bus>, String, String, DeviceStatus)> {
    let mut parts: Vec<&str> = selector.split(':').collect();
    let mut bus = None;
    if parts.len() >= 3 && matches!(parts[0], "pci" | "usb") {
        bus = Some(if parts[0] == "pci" {
            Bus::Pci
        } else {
            Bus::Usb
        });
        parts.remove(0);
    }
    let mut status = DeviceStatus::Fails;
    if parts.len() == 3 {
        status = DeviceStatus::parse(parts[2]).ok_or_else(|| {
            anyhow!(
                "unknown device status '{}' in --device '{selector}'",
                parts[2]
            )
        })?;
        parts.remove(2);
    }
    if parts.len() != 2 {
        bail!("--device must look like 14c3:0616, pci:14c3:0616, or 14c3:0616:fails, not '{selector}'");
    }
    let (vendor_id, device_id) = (parts[0], parts[1]);
    if !is_hex4(vendor_id) || !is_hex4(device_id) {
        bail!("--device IDs must be lowercase 4-hex, not '{selector}'");
    }
    Ok((
        bus,
        vendor_id.to_ascii_lowercase(),
        device_id.to_ascii_lowercase(),
        status,
    ))
}

fn is_hex4(value: &str) -> bool {
    value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Parse `lspci -nn` output, joining `lspci -k` driver lines by slot.
pub fn parse_pci_devices(lspci_nn: &str, lspci_k: &str) -> Vec<PciDevice> {
    let mut drivers: HashMap<String, String> = HashMap::new();
    let mut current_slot: Option<String> = None;
    for line in lspci_k.lines() {
        if let Some(slot) = line.split_whitespace().next() {
            if !line.starts_with('\t') && !line.starts_with(' ') && slot.contains(':') {
                current_slot = Some(slot.to_string());
            }
        }
        if let Some(driver) = line.trim().strip_prefix("Kernel driver in use: ") {
            if let Some(slot) = &current_slot {
                drivers.insert(slot.clone(), driver.trim().to_string());
            }
        }
    }
    let mut devices = Vec::new();
    for line in lspci_nn.lines() {
        let Some((slot, rest)) = line.split_once(' ') else {
            continue;
        };
        // Last bracket holds vendor:device, e.g. [8086:1c20].
        let Some(open) = rest.rfind('[') else {
            continue;
        };
        let Some(close) = rest[open..].find(']') else {
            continue;
        };
        let ids = &rest[open + 1..open + close];
        let Some((vendor_id, device_id)) = ids.split_once(':') else {
            continue;
        };
        if !is_hex4(vendor_id) || !is_hex4(device_id) {
            continue;
        }
        // First bracket holds the class code, e.g. [0403].
        let class = rest
            .find('[')
            .and_then(|first| {
                rest[first..].find(']').map(|end| {
                    let code = &rest[first + 1..first + end];
                    if code.len() == 4 && code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                        Some(code.to_string())
                    } else {
                        None
                    }
                })
            })
            .flatten();
        devices.push(PciDevice {
            slot: slot.to_string(),
            vendor_id: vendor_id.to_ascii_lowercase(),
            device_id: device_id.to_ascii_lowercase(),
            class,
            driver: drivers.get(slot).cloned(),
            description: rest.trim().to_string(),
        });
    }
    devices
}

/// Parse `lsusb` output: `Bus 001 Device 002: ID 13d3:3604 ...`.
pub fn parse_usb_devices(lsusb: &str) -> Vec<UsbDevice> {
    let mut devices = Vec::new();
    for line in lsusb.lines() {
        let Some(id_at) = line.find("ID ") else {
            continue;
        };
        let rest = &line[id_at + 3..];
        let mut parts = rest.splitn(2, ' ');
        let Some(ids) = parts.next() else {
            continue;
        };
        let Some((vendor_id, product_id)) = ids.split_once(':') else {
            continue;
        };
        if !is_hex4(vendor_id) || !is_hex4(product_id) {
            continue;
        }
        devices.push(UsbDevice {
            vendor_id: vendor_id.to_ascii_lowercase(),
            product_id: product_id.to_ascii_lowercase(),
            description: parts.next().unwrap_or("").trim().to_string(),
        });
    }
    devices
}

/// Redactor (§7c): runs on every collected byte before it is shown,
/// saved, or posted.
pub struct Redactor<'a> {
    pub hostname: Option<&'a str>,
    pub username: Option<&'a str>,
    pub home: Option<&'a str>,
}

impl Redactor<'_> {
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        // Most specific first: the hostname may contain the username
        // (e.g. hostname "daniel-laptop", username "daniel"), and the
        // home path contains the username too. Replacing the username
        // first would corrupt the longer strings before they match.
        if let Some(hostname) = self.hostname {
            if !hostname.is_empty() {
                out = out.replace(hostname, "<host>");
            }
        }
        if let Some(home) = self.home {
            if !home.is_empty() {
                out = out.replace(home, "~");
            }
        }
        if let Some(username) = self.username {
            if !username.is_empty() {
                out = out.replace(username, "<user>");
            }
        }
        redact_patterns(&out)
    }
}

/// Replace MAC-shaped and UUID-shaped strings with placeholders.
fn redact_patterns(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = match_uuid(bytes, i) {
            out.push_str("<uuid>");
            i = end;
        } else if let Some(end) = match_mac(bytes, i) {
            out.push_str("<mac>");
            i = end;
        } else {
            // Copy one UTF-8 character, not one byte.
            let ch_len = utf8_len(bytes[i]);
            let end = (i + ch_len).min(bytes.len());
            out.push_str(&text[i..end]);
            i = end;
        }
    }
    out
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

/// UUID: 8-4-4-4-12 hex, hyphen-separated.
fn match_uuid(bytes: &[u8], start: usize) -> Option<usize> {
    let groups: [usize; 5] = [8, 4, 4, 4, 12];
    let mut i = start;
    for (n, len) in groups.iter().enumerate() {
        if n > 0 {
            if bytes.get(i) != Some(&b'-') {
                return None;
            }
            i += 1;
        }
        for _ in 0..*len {
            if !bytes.get(i).is_some_and(|byte| is_hex(*byte)) {
                return None;
            }
            i += 1;
        }
    }
    Some(i)
}

/// MAC: 6 groups of 2 hex, separated by ':' or '-' (one separator).
fn match_mac(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut separator: Option<u8> = None;
    for group in 0..6 {
        if group > 0 {
            let sep = *bytes.get(i)?;
            if sep != b':' && sep != b'-' {
                return None;
            }
            if let Some(seen) = separator {
                if seen != sep {
                    return None;
                }
            }
            separator = Some(sep);
            i += 1;
        }
        for _ in 0..2 {
            if !bytes.get(i).is_some_and(|byte| is_hex(*byte)) {
                return None;
            }
            i += 1;
        }
    }
    Some(i)
}

/// Minimal JSON string escaping (no JSON dependency in this crate).
pub fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

fn json_string(value: &str) -> String {
    format!("\"{}\"", json_escape(value))
}

fn json_string_or_null(value: &Option<String>) -> String {
    match value {
        Some(value) => json_string(value),
        None => "null".to_string(),
    }
}

/// Render the §7j v1 metadata JSON (pretty, 2-space indent).
pub fn render_metadata_json(metadata: &ReportMetadata) -> String {
    let mut out = String::from("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str(&format!(
        "  \"narf_version\": {},\n",
        json_string(&metadata.narf_version)
    ));
    out.push_str(&format!("  \"arch\": {},\n", json_string(&metadata.arch)));
    out.push_str(&format!(
        "  \"install_channel\": {},\n",
        json_string(&metadata.install_channel)
    ));
    if let Some(commit) = &metadata.narf_commit {
        out.push_str(&format!("  \"narf_commit\": {},\n", json_string(commit)));
    }
    if let Some(kernel_release) = &metadata.kernel_release {
        out.push_str(&format!(
            "  \"kernel_release\": {},\n",
            json_string(kernel_release)
        ));
    }
    out.push_str("  \"devices\": [");
    if metadata.devices.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (index, device) in metadata.devices.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!(
                "      \"bus\": {},\n",
                json_string(device.bus.as_str())
            ));
            out.push_str(&format!(
                "      \"vendor_id\": {},\n",
                json_string(&device.vendor_id)
            ));
            out.push_str(&format!(
                "      \"device_id\": {},\n",
                json_string(&device.device_id)
            ));
            if let Some(value) = &device.subsystem_vendor_id {
                out.push_str(&format!(
                    "      \"subsystem_vendor_id\": {},\n",
                    json_string(value)
                ));
            }
            if let Some(value) = &device.subsystem_device_id {
                out.push_str(&format!(
                    "      \"subsystem_device_id\": {},\n",
                    json_string(value)
                ));
            }
            if let Some(value) = &device.class {
                out.push_str(&format!("      \"class\": {},\n", json_string(value)));
            }
            out.push_str(&format!(
                "      \"driver\": {},\n",
                json_string_or_null(&device.driver)
            ));
            out.push_str(&format!(
                "      \"status\": {}\n",
                json_string(device.status.as_str())
            ));
            out.push_str(if index + 1 == metadata.devices.len() {
                "    }\n"
            } else {
                "    },\n"
            });
        }
        out.push_str("  ],\n");
    }
    out.push_str(&format!(
        "  \"symptom\": {}\n",
        json_string(&metadata.symptom)
    ));
    if let Some(repro) = &metadata.repro {
        out.push_str(&format!(",\n  \"repro\": {}", json_string(repro)));
    }
    out.push_str("\n}");
    out
}

/// The attachment file: the §7j metadata plus the raw diagnostics
/// under a `diagnostics` key, capped at 64 KiB (§7i).
fn render_attachment_json(
    metadata: &ReportMetadata,
    lspci_raw: &str,
    lsusb_raw: &str,
    uefi_status: &Option<String>,
    boot_log: &Option<String>,
    redactor: &Redactor<'_>,
) -> String {
    let mut json = render_metadata_json(metadata);
    // Insert the diagnostics object before the closing brace.
    let diagnostics = format!(
        ",\n  \"diagnostics\": {{\n    \"lspci\": {},\n    \"lsusb\": {},\n    \"narf_uefi_status\": {},\n    \"boot_log_tail\": {}\n  }}\n",
        json_string(&redactor.redact(lspci_raw)),
        json_string(&redactor.redact(lsusb_raw)),
        json_string_or_null(&uefi_status.as_ref().map(|value| redactor.redact(value))),
        json_string_or_null(&boot_log.as_ref().map(|value| redactor.redact(value))),
    );
    json.pop(); // closing '}'
    json.push_str(&diagnostics);
    json.push('}');
    truncate_attachment(json)
}

/// Truncate the attachment to the 64 KiB cap with a visible marker
/// rather than silently dropping content (§7i).
fn truncate_attachment(json: String) -> String {
    if json.len() <= MAX_ATTACHMENT_BYTES {
        return json;
    }
    let marker = "\n…[truncated: attachment exceeded 64 KiB]\n";
    let mut truncated = json;
    truncated.truncate(MAX_ATTACHMENT_BYTES - marker.len());
    truncated.push_str(marker);
    truncated
}

#[allow(clippy::too_many_arguments)]
fn render_body(
    metadata: &ReportMetadata,
    distro: &str,
    format: &str,
    host_kernel: Option<&str>,
    cpu_model: Option<&str>,
    mem_total: Option<&str>,
    secure_boot: Option<&str>,
    pci_devices: &[PciDevice],
    usb_devices: &[UsbDevice],
    lspci_raw: &str,
    lsusb_raw: &str,
    uefi_status: Option<&str>,
    boot_log: Option<&str>,
    extra_body: Option<&str>,
    redactor: &Redactor<'_>,
) -> String {
    let metadata_json = render_metadata_json(metadata);
    let mut body = String::new();
    body.push_str("```narf-report\n");
    body.push_str(&metadata_json);
    body.push_str("\n```\n\n");
    body.push_str("## Symptom\n\n");
    body.push_str(&metadata.symptom);
    body.push_str("\n\n## Environment\n\n");
    body.push_str(&format!("- NARF version: {}\n", metadata.narf_version));
    body.push_str(&format!("- Architecture: {}\n", metadata.arch));
    body.push_str(&format!(
        "- Install channel: {}\n",
        metadata.install_channel
    ));
    body.push_str(&format!(
        "- NARF commit: {}\n",
        metadata.narf_commit.as_deref().unwrap_or("unknown")
    ));
    if let Some(kernel_release) = &metadata.kernel_release {
        body.push_str(&format!(
            "- NARF kernel release (UTS, what systemd sees): {kernel_release}\n"
        ));
    }
    body.push_str(&format!("- Install method: {format} package\n"));
    body.push_str(&format!("- Host distro: {distro}\n"));
    if let Some(kernel) = host_kernel {
        body.push_str(&format!("- Host kernel: {kernel}\n"));
    }
    if let Some(cpu) = cpu_model {
        body.push_str(&format!("- CPU: {cpu}\n"));
    }
    if let Some(mem) = mem_total {
        body.push_str(&format!("- Memory: {mem}\n"));
    }
    body.push_str(&format!(
        "- Secure Boot: {}\n",
        secure_boot.unwrap_or("unknown")
    ));
    body.push_str("\n## Hardware\n\n");
    if metadata.devices.is_empty() {
        body.push_str("No devices selected for the structured report. See the `lspci` / `lsusb` output in the diagnostics below.\n");
    } else {
        for device in &metadata.devices {
            body.push_str(&format!(
                "- `{}:{}` ({}",
                device.vendor_id,
                device.device_id,
                device.bus.as_str()
            ));
            if let Some(class) = &device.class {
                body.push_str(&format!(", class {class}"));
            }
            match &device.driver {
                Some(driver) => body.push_str(&format!(", driver {driver}")),
                None => body.push_str(", no driver bound"),
            }
            body.push_str(&format!(") — {}\n", device.status.as_str()));
        }
    }
    if let Some(repro) = &metadata.repro {
        body.push_str("\n## Repro\n\n");
        body.push_str(repro);
        body.push('\n');
    }
    if let Some(extra) = extra_body {
        body.push_str("\n## Details\n\n");
        body.push_str(extra);
        body.push('\n');
    }
    if let Some(status) = uefi_status {
        body.push_str("\n## `narf-uefi status`\n\n```\n");
        body.push_str(status);
        if !status.ends_with('\n') {
            body.push('\n');
        }
        body.push_str("```\n");
    }
    if let Some(log) = boot_log {
        body.push_str("\n## Boot log (last 50 lines)\n\n```\n");
        body.push_str(log);
        if !log.ends_with('\n') {
            body.push('\n');
        }
        body.push_str("```\n");
    }
    body.push_str("\n## Diagnostics\n\n<details>\n<summary>Full diagnostics (narf-report.json contents)</summary>\n\n");
    body.push_str("```json\n");
    body.push_str(&render_attachment_json(
        metadata,
        lspci_raw,
        lsusb_raw,
        &uefi_status.map(str::to_string),
        &boot_log.map(str::to_string),
        redactor,
    ));
    body.push_str("\n```\n\n</details>\n");
    let _ = (pci_devices, usb_devices);
    body
}

fn print_preview(repo: &str, report: &CollectedReport) {
    println!("--- This is exactly what will be posted publicly on GitHub ---");
    println!("Repository: {repo}");
    println!("Title: {}", report.title);
    println!();
    println!("{}", report.body);
    println!("--- end preview ---");
    println!(
        "Attachment: narf-report.json ({} bytes, cap {} bytes)",
        report.attachment_json.len(),
        MAX_ATTACHMENT_BYTES
    );
    println!("This issue will be public on GitHub.");
}

fn confirm_post() -> Result<bool> {
    if !io::stdin().is_terminal() {
        bail!("not a terminal: pass --yes to post, or --dry-run to print without posting");
    }
    print!("Post this as a public GitHub issue? [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().eq_ignore_ascii_case("y"))
}

fn edit_body(body: &str) -> Result<String> {
    let editor = env::var("EDITOR").unwrap_or_else(|_| "vi".to_string());
    let path = env::temp_dir().join(format!("narf-report-body-{}.md", std::process::id()));
    fs::write(&path, body).context("writing body for editing")?;
    let status = Command::new(&editor)
        .arg(&path)
        .status()
        .with_context(|| format!("launching editor {editor}"))?;
    if !status.success() {
        bail!("editor {editor} failed with {status}");
    }
    let edited = fs::read_to_string(&path).context("reading edited body")?;
    let _ = fs::remove_file(&path);
    Ok(edited)
}

fn save_report(save_dir: &Path, report: &CollectedReport) -> Result<()> {
    fs::create_dir_all(save_dir).with_context(|| format!("creating {}", save_dir.display()))?;
    let body_path = save_dir.join("narf-report-body.md");
    let json_path = save_dir.join("narf-report.json");
    fs::write(&body_path, &report.body).context("writing report body")?;
    fs::write(&json_path, &report.attachment_json).context("writing narf-report.json")?;
    println!("Saved report (not posted):");
    println!("  {}", body_path.display());
    println!("  {}", json_path.display());
    println!("Title: {}", report.title);
    Ok(())
}

/// Dedupe (§7f): search open issues for the same PCI vendor:device ID.
fn print_dedupe_matches(runner: &dyn Runner, repo: &str, pci_ids: &[String]) {
    if pci_ids.is_empty() {
        return;
    }
    for id in pci_ids {
        match dedupe_search(runner, repo, id) {
            Some(matches) if !matches.is_empty() => {
                println!("Possibly related open issues for {id}:");
                for (number, title, state) in matches {
                    println!("  #{number} [{state}] {title}");
                }
                println!("Post anyway? (answer at the confirmation prompt)");
            }
            Some(_) => {}
            None => {
                println!(
                    "Dedupe search for {id} unavailable (offline or unauthenticated) — proceeding."
                );
            }
        }
    }
}

fn dedupe_search(
    runner: &dyn Runner,
    repo: &str,
    pci_id: &str,
) -> Option<Vec<(u64, String, String)>> {
    // Prefer `gh search` when gh is authenticated.
    if runner.status("gh", &["auth", "status"]) {
        let output = runner.output(
            "gh",
            &[
                "search",
                "issues",
                pci_id,
                "--repo",
                repo,
                "--json",
                "number,title,state",
                "--limit",
                "5",
            ],
        )?;
        return Some(parse_gh_search_results(&output));
    }
    if env::var_os("GH_TOKEN").is_some() {
        let query = format!("repo:{repo}+\"{pci_id}\"");
        let output = runner.output(
            "curl",
            &[
                "-fsSL",
                &format!("https://api.github.com/search/issues?q={query}"),
            ],
        )?;
        return Some(parse_api_search_results(&output));
    }
    None
}

/// Exact argv for `gh issue create` — tested without network (§5.7).
pub fn gh_issue_create_argv(
    repo: &str,
    title: &str,
    body_file: &Path,
    label: Option<&str>,
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        "issue".into(),
        "create".into(),
        "--repo".into(),
        repo.into(),
        "--title".into(),
        title.into(),
        "--body-file".into(),
        body_file.as_os_str().to_os_string(),
    ];
    if let Some(label) = label {
        argv.push("--label".into());
        argv.push(label.into());
    }
    argv
}

/// Exact JSON payload for `POST /repos/{repo}/issues` — tested
/// without network (§5.7).
pub fn api_create_payload(title: &str, body: &str, label: Option<&str>) -> String {
    let mut payload = format!(
        "{{\"title\": {}, \"body\": {}",
        json_string(title),
        json_string(body)
    );
    if let Some(label) = label {
        payload.push_str(&format!(", \"labels\": [{}]", json_string(label)));
    }
    payload.push('}');
    payload
}

fn post_report(runner: &dyn Runner, args: &ReportArgs, report: &CollectedReport) -> Result<()> {
    let body_path = env::temp_dir().join(format!("narf-report-body-{}.md", std::process::id()));
    fs::write(&body_path, &report.body).context("writing body for posting")?;
    let result = post_report_inner(runner, args, report, &body_path);
    let _ = fs::remove_file(&body_path);
    result
}

fn post_report_inner(
    runner: &dyn Runner,
    args: &ReportArgs,
    report: &CollectedReport,
    body_path: &Path,
) -> Result<()> {
    // Primary: gh CLI (the narf CLI never sees a token in this path).
    if runner.status("gh", &["auth", "status"]) {
        let argv = gh_issue_create_argv(
            &args.target_repo,
            &report.title,
            body_path,
            Some(&args.label),
        );
        if run_gh(runner, &argv) {
            println!("Posted via gh.");
            return Ok(());
        }
        // A missing label must never lose a report (§7f): retry bare.
        eprintln!("gh issue create with --label failed; retrying without the label.");
        let argv = gh_issue_create_argv(&args.target_repo, &report.title, body_path, None);
        if run_gh(runner, &argv) {
            println!(
                "Posted via gh (without the label — create the bug-report label and re-apply it)."
            );
            return Ok(());
        }
        bail!(
            "gh issue create failed; run with --dry-run to inspect the report, or file it manually"
        );
    }
    // Fallback: GH_TOKEN at runtime, one curl call, token never written.
    if env::var_os("GH_TOKEN").is_some() {
        let payload = api_create_payload(&report.title, &report.body, Some(&args.label));
        let payload_path =
            env::temp_dir().join(format!("narf-report-payload-{}.json", std::process::id()));
        fs::write(&payload_path, &payload).context("writing API payload")?;
        let output = runner.output(
            "curl",
            &[
                "-fsSL",
                "-X",
                "POST",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "Authorization: Bearer $GH_TOKEN",
                "--data",
                &format!("@{}", payload_path.display()),
                &format!("https://api.github.com/repos/{}/issues", args.target_repo),
            ],
        );
        let _ = fs::remove_file(&payload_path);
        match output {
            Some(response) => {
                println!("Posted via the GitHub API.");
                if let Some(url) = extract_html_url(&response) {
                    println!("{url}");
                }
                return Ok(());
            }
            None => {
                bail!("GitHub API issue creation failed; run with --dry-run to inspect the report")
            }
        }
    }
    // Fallback: no auth — print, don't post (§7e).
    print_no_auth_instructions(args, report);
    Ok(())
}

fn run_gh(runner: &dyn Runner, argv: &[OsString]) -> bool {
    // The runner abstraction only captures stdout; gh prints the
    // created issue URL there on success. A missing gh binary or a
    // non-zero exit surfaces as None.
    let args: Vec<&str> = argv.iter().map(|arg| arg.to_str().unwrap_or("")).collect();
    runner.output("gh", &args).is_some()
}

fn print_no_auth_instructions(args: &ReportArgs, report: &CollectedReport) {
    println!("Not posted — no GitHub authentication found (gh is not authenticated and GH_TOKEN is unset).");
    println!("The report is printed above; to post it, run:");
    println!(
        "  gh issue create --repo {} --title {} --body-file <body-file> --label {}",
        args.target_repo,
        shell_quote(&report.title),
        args.label
    );
    println!("or open the prefilled web form:");
    println!(
        "  https://github.com/{}/issues/new?labels={}&title={}",
        args.target_repo,
        url_encode(&args.label),
        url_encode(&report.title)
    );
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_.,:=+@%-() ".contains(&byte))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push_str("%20"),
            byte => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Best-effort `"html_url": "..."` extraction from an API response.
fn extract_html_url(response: &str) -> Option<String> {
    let key = "\"html_url\":";
    let at = response.find(key)?;
    let rest = response[at + key.len()..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Parse `gh search issues --json number,title,state` output.
pub fn parse_gh_search_results(json: &str) -> Vec<(u64, String, String)> {
    parse_search_objects(json)
}

/// Parse GitHub `search/issues` API output (`{"items": [...]}`).
pub fn parse_api_search_results(json: &str) -> Vec<(u64, String, String)> {
    parse_search_objects(json)
}

/// Naive field scan: finds `"number"`, `"title"`, `"state"` triples
/// in document order. Best-effort only — used for dedupe hints.
fn parse_search_objects(json: &str) -> Vec<(u64, String, String)> {
    let mut results = Vec::new();
    let mut rest = json;
    while let Some(number_at) = rest.find("\"number\"") {
        let after = &rest[number_at + 9..];
        let number_str: String = after
            .chars()
            .skip_while(|ch| !ch.is_ascii_digit())
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        let Ok(number) = number_str.parse::<u64>() else {
            break;
        };
        let Some(title) = extract_json_string_field(after, "\"title\"") else {
            break;
        };
        let Some(state) = extract_json_string_field(after, "\"state\"") else {
            break;
        };
        results.push((number, title, state));
        // Continue after this object's state field.
        let Some(state_at) = after.find("\"state\"") else {
            break;
        };
        rest = &after[state_at + 7..];
    }
    results
}

fn extract_json_string_field(text: &str, field: &str) -> Option<String> {
    let at = text.find(field)?;
    let after = &text[at + field.len()..];
    let after = after.trim_start_matches([':', ' ', '\t', '\n']);
    let after = after.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                _ => {}
            },
            '"' => return Some(out),
            ch => out.push(ch),
        }
    }
    None
}

fn read_first_line(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()?
        .lines()
        .next()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
}

/// Best-effort read of the NARF UTS string from a checkout:
/// `userspace/src/handlers/sys_uname.rs` holds
/// `UTS_RELEASE: &str = "6.1.0-narf"` (verified at tip). Returns
/// `None` outside a checkout — the field is then omitted, never guessed.
fn find_checkout_uts_release() -> Option<String> {
    let current = env::current_dir().ok()?;
    for candidate in current.ancestors() {
        let path = candidate.join("userspace/src/handlers/sys_uname.rs");
        if path.is_file() {
            return fs::read_to_string(&path)
                .ok()
                .and_then(|contents| parse_uts_release(&contents));
        }
    }
    None
}

/// Extract the string literal from `UTS_RELEASE: &str = "...";`.
pub fn parse_uts_release(contents: &str) -> Option<String> {
    let at = contents.find("UTS_RELEASE")?;
    let after_eq = contents[at..].find('=')?;
    let rest = contents[at + after_eq + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let value = &rest[..end];
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn read_manifest_commit(path: &Path) -> Option<String> {
    let contents = fs::read_to_string(path).ok()?;
    let key = "\"git_commit\"";
    let at = contents.find(key)?;
    let after = contents[at + key.len()..].trim_start_matches([':', ' ', '\t', '\n', '"']);
    let end = after.find('"')?;
    let commit = &after[..end];
    if commit.len() >= 7 && commit.chars().all(|ch| ch.is_ascii_hexdigit()) {
        Some(commit.to_string())
    } else {
        None
    }
}

fn describe_os_release(contents: &str) -> (String, String) {
    let mut id = String::new();
    let mut version_id = String::new();
    for line in contents.lines() {
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim().trim_matches(['\'', '"']);
            match key {
                "ID" => id = value.to_string(),
                "VERSION_ID" => version_id = value.to_string(),
                _ => {}
            }
        }
    }
    let distro = if version_id.is_empty() {
        id.clone()
    } else {
        format!("{id} {version_id}")
    };
    let format = crate::pkg::detect_format_name(contents)
        .unwrap_or("unknown")
        .to_string();
    (distro, format)
}

fn read_cpu_model(path: &Path) -> Option<String> {
    let contents = fs::read_to_string(path).ok()?;
    for line in contents.lines() {
        if let Some(value) = line.strip_prefix("model name") {
            return value
                .trim_start_matches([':', ' ', '\t'])
                .trim()
                .to_string()
                .into();
        }
    }
    None
}

fn read_mem_total(path: &Path) -> Option<String> {
    let contents = fs::read_to_string(path).ok()?;
    for line in contents.lines() {
        if let Some(value) = line.strip_prefix("MemTotal:") {
            return Some(value.trim().to_string());
        }
    }
    None
}

fn boot_log_tail(explicit: Option<&Path>) -> Option<String> {
    let path = explicit.map(PathBuf::from).or_else(|| {
        let candidate = Path::new("/var/log/narf-boot-0001.log");
        if candidate.is_file() {
            Some(candidate.to_path_buf())
        } else {
            None
        }
    })?;
    let contents = fs::read_to_string(&path).ok()?;
    let lines: Vec<&str> = contents.lines().collect();
    let start = lines.len().saturating_sub(BOOT_LOG_TAIL_LINES);
    Some(lines[start..].join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LSPCI_NN: &str = "00:14.3 Network controller [0280]: Intel Corporation Alder Lake-P PCH CNVi WiFi [8086:51f1] (rev 01)\n03:00.0 VGA compatible controller [0300]: Advanced Micro Devices, Inc. [AMD/ATI] Navi 22 [Radeon RX 6700/6750 XT] [1002:73df] (rev c1)\n04:00.0 Network controller [0280]: MEDIATEK Corp. MT7922 802.11ax PCI Express Wireless Network Adapter [14c3:0616]\n";
    const LSPCI_K: &str = "00:14.3 Network controller [0280]: Intel Corporation Alder Lake-P PCH CNVi WiFi [8086:51f1]\n\tSubsystem: Intel Corporation Device [8086:0094]\n\tKernel driver in use: iwlwifi\n03:00.0 VGA compatible controller [0300]: Advanced Micro Devices, Inc. [AMD/ATI] Navi 22 [1002:73df]\n\tKernel driver in use: amdgpu\n04:00.0 Network controller [0280]: MEDIATEK Corp. MT7922 [14c3:0616]\n\tKernel driver in use: mt7921e\n";
    const LSUSB: &str = "Bus 001 Device 002: ID 13d3:3604 IMC Networks Bluetooth Radio\nBus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub\n";

    fn fake_runner() -> FakeRunner {
        FakeRunner::new()
            .with_output("lspci", &["-nn"], LSPCI_NN)
            .with_output("lspci", &["-k"], LSPCI_K)
            .with_output("lsusb", &[], LSUSB)
            .with_output("uname", &["-r"], "6.8.0-52-generic\n")
            .with_output(
                "narf-uefi",
                &["status"],
                "NARF 0.1.0 installed\nESP: /boot/efi\n",
            )
    }

    fn base_args() -> ReportArgs {
        ReportArgs {
            title: "wifi not detected".to_string(),
            symptom: "wifi not detected after boot".to_string(),
            repro: Some("boot NARF, open a terminal, no wlan interface appears".to_string()),
            body: None,
            devices: vec!["14c3:0616".to_string()],
            narf_version: Some("0.1.0".to_string()),
            narf_commit: Some("1b6dc175d3b53a9d3f94191bd1ebc895a67d4f8f".to_string()),
            kernel_release: Some("6.1.0-narf".to_string()),
            arch: Some("x86_64".to_string()),
            install_channel: None,
            os_release: PathBuf::from("/nonexistent-os-release"),
            boot_log: None,
            save: None,
            edit: false,
            dry_run: true,
            yes: false,
            target_repo: "hodgesds/narf".to_string(),
            label: "bug-report".to_string(),
            no_dedupe: true,
        }
    }

    #[test]
    fn parses_pci_devices_with_drivers() {
        let devices = parse_pci_devices(LSPCI_NN, LSPCI_K);
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].vendor_id, "8086");
        assert_eq!(devices[0].device_id, "51f1");
        assert_eq!(devices[0].class.as_deref(), Some("0280"));
        assert_eq!(devices[0].driver.as_deref(), Some("iwlwifi"));
        assert_eq!(devices[1].driver.as_deref(), Some("amdgpu"));
        assert_eq!(devices[2].vendor_id, "14c3");
        assert_eq!(devices[2].device_id, "0616");
        assert_eq!(devices[2].driver.as_deref(), Some("mt7921e"));
    }

    #[test]
    fn parses_usb_devices() {
        let devices = parse_usb_devices(LSUSB);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].vendor_id, "13d3");
        assert_eq!(devices[0].product_id, "3604");
    }

    #[test]
    fn device_selectors_accept_all_forms() {
        let (bus, vendor, device, status) = parse_device_selector("14c3:0616").unwrap();
        assert_eq!(bus, None);
        assert_eq!((vendor.as_str(), device.as_str()), ("14c3", "0616"));
        assert_eq!(status, DeviceStatus::Fails);
        let (bus, _, _, status) = parse_device_selector("usb:13d3:3604:works").unwrap();
        assert_eq!(bus, Some(Bus::Usb));
        assert_eq!(status, DeviceStatus::Works);
        let (bus, _, _, status) = parse_device_selector("pci:14c3:0616:partial").unwrap();
        assert_eq!(bus, Some(Bus::Pci));
        assert_eq!(status, DeviceStatus::Partial);
    }

    #[test]
    fn device_selectors_reject_bad_forms() {
        assert!(parse_device_selector("14c3:616").is_err());
        assert!(parse_device_selector("14c3:0616:broken").is_err());
        assert!(parse_device_selector("not-an-id").is_err());
    }

    #[test]
    fn redactor_strips_planted_secrets() {
        let redactor = Redactor {
            hostname: Some("daniel-laptop"),
            username: Some("daniel"),
            home: Some("/home/daniel"),
        };
        let input = "host daniel-laptop user daniel path /home/daniel/.config/x mac 02:42:ac:11:00:02 uuid 550e8400-e29b-41d4-a716-446655440000 pci 14c3:0616";
        let redacted = redactor.redact(input);
        assert!(!redacted.contains("daniel-laptop"));
        assert!(!redacted.contains("/home/daniel"));
        assert!(!redacted.contains("02:42:ac:11:00:02"));
        assert!(!redacted.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(redacted.contains("<host>"));
        assert!(redacted.contains("<user>"));
        assert!(redacted.contains("<mac>"));
        assert!(redacted.contains("<uuid>"));
        // A PCI ID is not a MAC: it must survive redaction.
        assert!(redacted.contains("14c3:0616"));
    }

    #[test]
    fn metadata_json_matches_schema_v1() {
        let metadata = ReportMetadata {
            narf_version: "0.1.0".to_string(),
            arch: "x86_64".to_string(),
            install_channel: "tagged v0.1.0".to_string(),
            narf_commit: Some("1b6dc175d3b53a9d3f94191bd1ebc895a67d4f8f".to_string()),
            kernel_release: Some("6.1.0-narf".to_string()),
            devices: vec![DeviceMeta {
                bus: Bus::Pci,
                vendor_id: "14c3".to_string(),
                device_id: "0616".to_string(),
                subsystem_vendor_id: None,
                subsystem_device_id: None,
                class: Some("0280".to_string()),
                driver: Some("mt7921e".to_string()),
                status: DeviceStatus::Fails,
            }],
            symptom: "wifi not detected after boot".to_string(),
            repro: Some("boot NARF".to_string()),
        };
        let json = render_metadata_json(&metadata);
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"kernel_release\": \"6.1.0-narf\""));
        assert!(json.contains("\"vendor_id\": \"14c3\""));
        assert!(json.contains("\"status\": \"fails\""));
        assert!(json.contains("\"driver\": \"mt7921e\""));
        // Commit omitted when unknown — never guessed.
        let mut no_commit = metadata.clone();
        no_commit.narf_commit = None;
        assert!(!render_metadata_json(&no_commit).contains("narf_commit"));
    }

    #[test]
    fn uts_release_parses_from_sys_uname() {
        let contents = "pub(crate) const UTS_RELEASE: &str = \"6.1.0-narf\";\n";
        assert_eq!(parse_uts_release(contents).as_deref(), Some("6.1.0-narf"));
        assert_eq!(parse_uts_release("no constant here"), None);
    }

    #[test]
    fn collected_report_renders_template_sections() {
        let report = collect(&fake_runner(), &base_args()).unwrap();
        assert_eq!(report.title, "[bug-report] wifi not detected (14c3:0616)");
        assert!(report.body.contains("```narf-report"));
        assert!(report.body.contains("\"schema_version\": 1"));
        assert!(report.body.contains("## Environment"));
        assert!(report.body.contains("## Hardware"));
        assert!(report.body.contains("14c3:0616"));
        assert!(report.body.contains("## Symptom"));
        assert!(report.body.contains("wifi not detected after boot"));
        assert!(report.body.contains("## Repro"));
        assert!(report.body.contains("narf-uefi status"));
        assert!(report.body.contains("<details>"));
        assert!(report.attachment_json.contains("\"diagnostics\""));
        assert!(report.attachment_json.len() <= MAX_ATTACHMENT_BYTES);
    }

    #[test]
    fn gh_argv_and_api_payload_are_exact() {
        let argv = gh_issue_create_argv(
            "hodgesds/narf",
            "[bug-report] wifi (14c3:0616)",
            Path::new("/tmp/body.md"),
            Some("bug-report"),
        );
        let argv: Vec<String> = argv
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            argv,
            [
                "issue",
                "create",
                "--repo",
                "hodgesds/narf",
                "--title",
                "[bug-report] wifi (14c3:0616)",
                "--body-file",
                "/tmp/body.md",
                "--label",
                "bug-report"
            ]
        );
        let payload = api_create_payload("t", "b\"ody", Some("bug-report"));
        assert_eq!(
            payload,
            r#"{"title": "t", "body": "b\"ody", "labels": ["bug-report"]}"#
        );
    }

    #[test]
    fn search_result_parsing_finds_numbered_issues() {
        let json =
            r#"[{"number": 2715, "title": "wifi not detected (14c3:0616)", "state": "open"}]"#;
        let results = parse_gh_search_results(json);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, 2715);
        assert_eq!(results[0].1, "wifi not detected (14c3:0616)");
        assert_eq!(results[0].2, "open");
    }

    #[test]
    fn attachment_is_capped() {
        let big = "x".repeat(MAX_ATTACHMENT_BYTES * 2);
        let truncated = truncate_attachment(big);
        assert!(truncated.len() <= MAX_ATTACHMENT_BYTES);
        assert!(truncated.contains("[truncated: attachment exceeded 64 KiB]"));
    }

    #[test]
    fn json_escape_covers_control_characters() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
