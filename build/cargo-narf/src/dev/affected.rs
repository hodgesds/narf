// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cargo narf ci affected` — compute which CI jobs and kernel-test
//! subsystems a change can affect, so CI can skip work a diff cannot
//! influence.
//!
//! The kernel is a single bootable binary (`narf-frame`) that links ~all
//! workspace crates, so the dominant CI cost is compilation, and the big
//! lever is skipping *orthogonal jobs* (a `drivers/gpu` change need not run
//! `net-smoke`) rather than splitting the build. This command implements a
//! selection for PRs, backed by the full matrix on `main` and the scheduled
//! runs:
//!
//! 1. `git diff` the merge-base with the base ref → changed files.
//! 2. Map each file to its owning workspace crate (longest manifest-dir
//!    prefix), via `cargo metadata --no-deps`.
//! 3. Select kernel tests from the changed crates and the crates that depend
//!    on them directly, over workspace-local dependency edges. The full
//!    reverse closure decides only whether a kernel crate changed at all;
//!    its tests run on `main`. Jobs that build their own image follow the
//!    changed crates alone (the gate tables below).
//! 4. Trip `full = true` (run everything, exactly like today) when the
//!    change touches build infrastructure, a hub crate, an unrecognized
//!    path, or when the CI event is a nightly / manual run — or a push
//!    to `main`, whose oracle must always run the whole matrix.
//! 5. Leaf-driver narrowing: when every non-ignorable changed file falls
//!    under a directory in `driver-test-map.toml`, the kernel-test
//!    filter narrows to that driver's tags plus `frame`, instead of
//!    following dependents (which would pull in every sibling driver via
//!    the family aggregator crate). Anything not leaf-covered falls
//!    through to the rule above, unchanged.
//! 6. Packaging-only narrowing: a diff confined to `packaging/**` (plus
//!    docs) owns no crate and cannot change the kernel image, so it runs
//!    only the packaging job and `boot-smoke` (whose steps drive the
//!    packaging boot scripts) instead of tripping the unmapped-path
//!    full run. See [`Plan::packaging_only`].
//! 7. Boot x86_64, and aarch64 when the diff touches code that can differ
//!    there ([`test_arches`]). Clippy covers both either way.
//!
//! The policy (which crates are hubs, which crates map to which job) lives
//! in this one file so there is a single place to reason about correctness;
//! the leaf-driver map is the one exception — it lives in the data file
//! `build/cargo-narf/driver-test-map.toml` so it can be reviewed and extended
//! without touching the decision code. Everything below the I/O helpers
//! is pure and unit-tested in `host-test`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::Parser;

/// Crates whose public surface is depended on so broadly that a change
/// almost certainly reaches the whole tree. Touching one forces a full run
/// rather than trusting the closure to be complete.
const HUB_CRATES: &[&str] = &[
    "narf-lib",
    "narf-arch",
    "narf-kernel-test",
    "narf-capabilities",
    "narf-memory",
    "narf-abi",
    // Owns the runner and cross-cutting integration harnesses.
    "narf-verification",
];

// ── PR gate tables ──────────────────────────────────────────────────
// Each job below builds its own image or boots a slow scenario, so on a PR
// it runs when one of these crates is itself in the diff. Matching the
// reverse closure instead ran nearly all of them on nearly every PR: a FAT
// fix reached `narf-userspace` and ran musl-demo, a power fix reached
// `narf-net` and ran net-smoke. A break that only shows up further along
// the graph is caught by the full matrix on `main` and the scheduled runs.

/// Linux-compat userspace execution path (`musl-demo`).
const MUSL_CRATES: &[&str] = &[
    "narf-userspace",
    "narf-filesystem",
    "narf-memory",
    "narf-scheduler",
    "narf-abi",
    "narf-ipc",
    "narf-shmem",
    "narf-time",
];

/// Off-box networking path (`net-smoke`).
const NET_CRATES: &[&str] = &[
    "narf-net",
    "narf-ipc",
    "narf-io",
    "narf-drivers-net",
    "narf-drivers-net-core",
    "narf-drivers-virtio",
];

/// Frame placement at 8 GiB (`large-memory` shard).
const LARGE_MEMORY_CRATES: &[&str] = &["narf-memory", "narf-boot", "narf-arch", KERNEL_BIN];

/// Interrupt delivery and CPU topology (`xAPIC` boot, `apic-gapped` shard).
const APIC_CRATES: &[&str] = &[
    "narf-acpi",
    "narf-interrupts",
    "narf-memory",
    "narf-scheduler",
    "narf-arch",
    KERNEL_BIN,
];

/// Populated virtio-mmio transport (aarch64 shard).
const VIRTIO_MMIO_CRATES: &[&str] = &[
    "narf-drivers-virtio",
    "narf-bus",
    "narf-io",
    "narf-arch",
    KERNEL_BIN,
    VERIFICATION,
];

/// Two-device e1000 boot (`second-NIC` shard).
const SECOND_NIC_CRATES: &[&str] = &[
    "narf-drivers-net-e1000",
    "narf-drivers-net",
    "narf-drivers-net-core",
    "narf-bus",
    KERNEL_BIN,
    VERIFICATION,
];

/// Real ring-3 / EL0 execution (`user-mode` shard, its own feature build).
const USER_MODE_CRATES: &[&str] = &[
    "narf-userspace",
    "narf-interrupts",
    "narf-memory",
    "narf-scheduler",
    "narf-abi",
    KERNEL_BIN,
    VERIFICATION,
];

/// Native submission ring (`native-ring` shard, its own feature build). A
/// change to an item or module that names the feature selects it as well
/// ([`DiffFacts::native_ring_files`]).
const NATIVE_RING_CRATES: &[&str] = &["narf-abi", "narf-ipc", "narf-scheduler", KERNEL_BIN];

/// Everything between firmware and the first kernel instruction: a change
/// here runs all of `boot-smoke`'s firmware, board and packaging legs, not
/// just the plain boot.
const FIRMWARE_BOOT_CRATES: &[&str] = &[
    "narf-acpi",
    "narf-arch",
    "narf-boot",
    "narf-boot-protocol",
    "narf-efi",
    "narf-firmware-fdt",
    "narf-initramfs",
    "narf-memory",
    KERNEL_BIN,
];

/// Crates that run on both architectures' boot, trap and paging paths. A
/// change here tests on x86_64 and aarch64 even when the changed file has
/// no `target_arch` of its own.
const BOTH_ARCH_CRATES: &[&str] = &[
    "narf-acpi",
    "narf-arch",
    "narf-boot",
    "narf-boot-protocol",
    "narf-efi",
    "narf-firmware-fdt",
    "narf-initramfs",
    "narf-interrupts",
    "narf-memory",
    "narf-scheduler",
    KERNEL_BIN,
];

/// Words in a path that mark code for an Arm platform. Such a file is
/// compiled on both architectures often enough, but only an aarch64 boot
/// (devicetree, GIC, PSCI) really runs it.
const ARM_PATH_WORDS: &[&str] = &[
    "aarch64", "ahb", "arm64", "dt", "dwc2", "dwc3", "fdt", "gic", "pl011", "pl022", "pl031",
    "psci", "scmi", "smccc", "qcom", "smmu", "smmuv3",
];

/// Names that make the item around them matter to an aarch64 boot: a
/// `target_arch` condition, a devicetree match or a devicetree probe
/// (x86_64 boots from ACPI). They count inside longer names too.
const ARCH_WORDS: &[&str] = &[
    "target_arch",
    "DtPlatform",
    "DtMatch",
    "dt_probe",
    "probe_dt",
    "dt_pwm_fan",
];

/// The same for Raspberry Pi 4 hardware, which only `boot-smoke`'s raspi4b
/// leg has.
const RASPI4B_PATH_WORDS: &[&str] = &[
    "bcm",
    "bcm2711",
    "bcm2835",
    "bcm2835aux",
    "brcmstb",
    "genet",
    "raspi4b",
];

/// Whether a path holds one of `words`, split at the usual separators.
fn names_any(rel: &str, words: &[&str]) -> bool {
    rel.split(['/', '.', '_', '-'])
        .any(|word| words.contains(&word))
}

/// The boot against real cryptsetup images. The device-mapper glue in
/// `narf-filesystem` is matched by file name ([`touches_encrypted_root`]).
const ENCRYPTED_ROOT_CRATES: &[&str] = &["narf-block", "narf-crypto"];

/// Family crates whose `*-module-only` features only the release
/// composition compiles.
const RELEASE_COMPOSITION_CRATES: &[&str] = &["narf-drivers-net", "narf-drivers-wireless"];

/// Module support code that every `modules/e2e` boot loads or links.
const MODULE_SUPPORT_CRATES: &[&str] = &[
    "narf-driver-macros",
    "narf-module-rt",
    "narf-module-rt-smoke",
    "narf-test-module",
];

fn touches_encrypted_root(rel: &str) -> bool {
    rel.starts_with("filesystem/")
        && ["device_mapper", "dm_crypt", "luks", "root_mount"]
            .iter()
            .any(|word| rel.contains(word))
}

/// Owns the KABI export table every `.ko` is checked against.
const KABI_CRATE: &str = "narf-modules";

/// The host-side btrfs crash harness.
const BTRFS_HOST: &str = "narf-btrfs-host";

/// Crates whose kernel-test registrations partition cleanly by directory,
/// so a change confined to one partition cell narrows the kernel-test
/// filter to that cell's tags instead of the crate's whole tag set.
/// Each entry is (crate, segments below the crate dir that define one
/// cell). Soundness condition, verified before allowlisting: every tag
/// registered in the crate is registered only inside a single cell, and
/// no test outside a cell carries a cell-scoped tag (a parent-dir test
/// file registering a subdir tag is the failure mode that rules out
/// deeper splits).
///
/// `narf-drivers-wireless`: cells are `src/<family>/` (depth 2).
/// Verified against the tree at authoring time: 0 leaks at family
/// level, but 14 leaks at subdir level (e.g. a family-root test file
/// registering a `drivers/wireless/rtw88/usb` tag), so depth 2 is the
/// deepest sound split for this crate. `narf-frame`'s composition tests
/// (`frame`) still run on every narrowed run.
///
/// Surveyed and deliberately NOT allowlisted: `narf-drivers-net` needs
/// no narrowing (each vendor is already a nested crate, so a vendor-dir
/// change maps to that vendor's crate alone); `narf-drivers-gpu` and
/// `narf-drivers-usb` have flat `src/` layouts whose tags do not mirror
/// directories, so directory narrowing cannot split them — they need a
/// filename-prefix map or a crate split, not this mechanism.
const DIR_NARROW_CRATES: &[(&str, usize)] = &[("narf-drivers-wireless", 2)];

/// A changed crate or direct dependent in this list runs the dedicated GPU
/// kernel-test job: the GPU driver crate owns every `drivers/gpu` test registration,
/// and `narf-boot` parses the kernel cmdline keys (`test_subsystem=`,
/// `test_subsystem_exclude=`) the GPU split threads. The GPU crate's hub
/// dependencies (lib / arch / capabilities / kernel-test) force a full
/// run anyway, so they need no entry here.
const GPU_CRATES: &[&str] = &["narf-drivers-gpu", "narf-boot"];

/// The kernel-test subtree the primary groups exclude and the GPU job runs.
const GPU_TAG: &str = "drivers/gpu";

/// The final bootable binary. Its presence in the closure is the signal
/// that a real kernel crate changed (as opposed to cargo narf/docs), which is
/// what the boot-based gates (`boot-smoke`, `kernel-test`) key on.
const KERNEL_BIN: &str = "narf-frame";

/// The all-crates test aggregator; changed whenever any tested crate is.
const VERIFICATION: &str = "narf-verification";

/// The parts of CI that decide what to run and lint. This planner runs in
/// the `changes` job of the very PR that edits it, and the host tests and
/// host clippy judge the rest; no kernel image depends on them.
fn is_ci_selection_path(rel: &str) -> bool {
    matches!(
        rel,
        "build/cargo-narf/src/dev/affected.rs"
            | CI_CLIPPY_SOURCE
            | "build/cargo-narf/driver-test-map.toml"
    )
}

/// The kernel clippy driver: a change to it lints the kernel binary's crate,
/// so the driver itself is exercised.
const CI_CLIPPY_SOURCE: &str = "build/cargo-narf/src/dev/ci_clippy.rs";

/// Host tooling and build tables whose whole effect is on how the kernel is
/// built and checked, not on what any smoke does: the stack-frame ratchet
/// and the driver-set configs. They run the
/// build gates on both arches (kernel-test image with its frame ratchet,
/// plain and release-config boots, every `.ko`) and the `frame` tests
/// instead of the whole matrix. The rest of `build/cargo-narf/` drives the
/// QEMU and smoke harnesses and stays a full run.
fn is_build_tool_path(rel: &str) -> bool {
    matches!(
        rel,
        "build/cargo-narf/src/dev/configs.rs"
            | "build/cargo-narf/src/dev/frame_budget.rs"
            | "build/frame-budget.txt"
            | "build/frame-recursion.txt"
            | "build/frame-worst-path.txt"
    ) || (rel.starts_with("configs/") && rel.ends_with(".toml"))
}

/// Workflows and templates that `ci.yml` neither calls nor reads, and the
/// files that only such a workflow uses. They run on their own triggers, so
/// no job here can judge them; the host tests that parse `release.yml`
/// always run.
fn is_other_workflow_path(rel: &str) -> bool {
    (rel.starts_with(".github/workflows/") && rel != ".github/workflows/ci.yml")
        || rel.starts_with(".github/ISSUE_TEMPLATE/")
        || rel.starts_with(RUST_ON_NARF_DIR)
}

/// The disk, the scripts and the crate of `rust-on-narf.yml`. The directory
/// lies in `narf-verification`'s, which does not read it, and the crate's
/// manifests belong to no crate of this workspace.
const RUST_ON_NARF_DIR: &str = "verification/data/rust-on-narf/";

/// Path prefixes/basenames that force a full run: touching the build
/// system or CI itself invalidates the whole affected computation.
fn is_infra_path(rel: &str) -> bool {
    if is_build_tool_path(rel) || is_ci_selection_path(rel) || is_other_workflow_path(rel) {
        return false;
    }
    rel == "Cargo.toml"
        || rel == "Cargo.lock"
        || rel == "rust-toolchain.toml"
        || rel == ".cargo/config.toml"
        || rel == ".cargo/config"
        || rel.starts_with(".github/")
        || rel.starts_with("build/cargo-narf/")
        || rel.starts_with("build/linker/")
        || rel == "run_ci_locally.sh"
}

/// Documentation / metadata files that affect no build output. These are
/// simply ignored (contribute no crate and no job beyond the always-on
/// ones) rather than tripping the conservative "unknown ⇒ full" default.
fn is_ignorable_path(rel: &str) -> bool {
    if rel.starts_with("docs/") || rel.starts_with("notes/") {
        return true;
    }
    let base = rel.rsplit('/').next().unwrap_or(rel);
    matches!(
        base,
        "LICENSE" | "README.md" | "ROADMAP.md" | "STATUS.md" | "AGENTS.md"
    ) || base.ends_with(".md")
}

/// Packaging scripts and image-layout inputs under `packaging/`. No
/// workspace crate owns them, so without this they fell into the
/// unmapped-path default and a one-line script tweak ran the full
/// matrix plus lint-all. Their consumers are the `packaging` job
/// (`test-packaging.sh`) and the packaging boot scripts the
/// `boot-smoke` job drives (`test-uefi-boot.sh`,
/// `test-aarch64-package-boot.sh`, `test-secure-boot.sh`, …), which is
/// exactly what a packaging-only plan keeps. A `Cargo.toml` under
/// `packaging/` is deliberately excluded: a new crate manifest there
/// must fall through to the removed/unknown-manifest full run rather
/// than be silently ignored.
fn is_packaging_path(rel: &str) -> bool {
    rel.starts_with("packaging/") && rel.rsplit('/').next() != Some("Cargo.toml")
}

/// One workspace crate: its cargo package name, its directory relative to
/// the workspace root, and the names of the *workspace-local* crates it
/// depends on (forward edges).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrateInfo {
    pub name: String,
    /// Directory relative to workspace root, e.g. `drivers/net`. Never has
    /// a trailing slash.
    pub dir: String,
    pub deps: Vec<String>,
}

/// The output format for [`AffectedArgs`].
#[derive(Clone, Copy, clap::ValueEnum, Default, Debug)]
pub enum OutputFormat {
    /// Pretty JSON to stdout (default; human + tooling readable).
    #[default]
    Json,
    /// `name=value` lines. With `--github`, appended to `$GITHUB_OUTPUT`.
    Github,
}

#[derive(Parser, Clone)]
pub struct AffectedArgs {
    /// Base git ref. PRs diff from its merge-base with --head; pushes diff
    /// the two refs directly so force-push removals are included.
    #[arg(long, default_value = "origin/main")]
    base: String,

    /// The current side of the diff.
    #[arg(long, default_value = "HEAD")]
    head: String,

    /// CI event name. Defaults to `$GITHUB_EVENT_NAME`, else
    /// `pull_request`. Nightly/manual runs force the complete matrix.
    /// For pushes, pass the event's before SHA as --base.
    #[arg(long)]
    event: Option<String>,

    /// Force a full run regardless of the diff (the `ci-full` PR-label
    /// escape hatch wires to this).
    #[arg(long)]
    force_full: bool,

    /// Emit to `$GITHUB_OUTPUT` (implies `--format github`). No-op locally
    /// if the variable is unset (falls back to stdout).
    #[arg(long)]
    github: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,

    /// Bypass git and treat these as the changed files (testing / manual).
    /// Repeatable.
    #[arg(long = "changed-file")]
    changed_files: Vec<String>,
}

/// The computed decision. Pure output of [`plan`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub full: bool,
    /// Every changed file is documentation/metadata (`is_ignorable_path`)
    /// and the run is not forced full: no test job needs to run, only
    /// `changes` / `fmt` / the lint aggregator. Never true on
    /// nightly/manual/push runs (those force `full`), so the safety net
    /// and the main oracle always run the whole matrix.
    pub docs_only: bool,
    /// Every non-doc changed file is compiled only into a dual-build
    /// crate's loadable `.ko` (see [`ModuleOnlyMap`]) and the run is not
    /// forced full: only the touched modules' tests run — `build-module`
    /// for the changed crates ([`Plan::module_crates`]), and the changed
    /// fixture crates' own `modules/e2e/<name>` kernel tests. Host tests,
    /// packaging, kernel-target clippy, boot-smoke, the smokes and the
    /// feature matrix skip.
    /// Never true on nightly/manual/push runs (those force `full`).
    pub module_only: bool,
    /// The crates whose `.ko` the `build-module` job builds: those whose
    /// module build compiles a changed crate. Empty with
    /// `run_build_module` set means every `.ko` the job lists.
    pub module_crates: BTreeSet<String>,
    /// Every non-doc changed file is under `packaging/`
    /// ([`is_packaging_path`]) and the run is not forced full: only the
    /// `packaging` job and `boot-smoke` (image layout / packaging boot
    /// scripts) run. Kernel-test, the smokes, the GPU job, the feature
    /// matrix and kernel-target clippy skip — no crate changed, so
    /// their results cannot differ from main's. Emitted as the
    /// `packaging_only` output so `ci.yml` can also skip `host-tests`,
    /// which has no `run_*` gate; until that wiring lands it still runs
    /// on a packaging-only diff. Never true on
    /// nightly/manual/push runs (those force `full`), and a mixed
    /// packaging + kernel diff is not packaging-only: the kernel files
    /// drive the normal closure gates.
    pub packaging_only: bool,
    /// Architectures the QEMU jobs boot. `clippy_arches` always lists both,
    /// so generic code still compiles for each; a PR boots aarch64 only for
    /// code that can behave differently there ([`test_arches`]).
    pub test_arches: Vec<String>,
    /// `boot-smoke`'s firmware, board, debug-link and packaging legs.
    pub run_firmware_boot: bool,
    /// `boot-smoke`'s Raspberry Pi 4 board leg (aarch64).
    pub run_raspi4b: bool,
    /// `boot-smoke`'s Devicetree leg (#1048): QEMU `virt` with
    /// `acpi=off` (DT enumeration end-to-end, ACPI absent) plus the
    /// embedded-config exact census.
    pub run_dt_boot_smoke: bool,
    /// `boot-smoke`'s LUKS leg, against images made by real cryptsetup.
    pub run_encrypted_root: bool,
    /// `boot-smoke`'s boot without an NVMe controller.
    pub run_absent_nvme: bool,
    /// The release-composition boot (drivers as autoloaded `.ko`s).
    pub run_release_smoke: bool,
    /// The `.ko` builds; which ones is `module_crates`.
    pub run_build_module: bool,
    pub run_native_ring: bool,
    pub run_btrfs_host: bool,
    pub run_packaging: bool,
    pub reasons: Vec<String>,
    pub crates: BTreeSet<String>,
    pub changed_crates: BTreeSet<String>,
    pub clippy_crates: BTreeSet<String>,
    pub host_clippy_crates: BTreeSet<String>,
    /// Host-test packages a diff can affect: suite packages in the
    /// reverse-dependency closure of the change, plus `cargo-narf`
    /// on any non-doc change (its guards scan the whole tree).
    /// Empty with `run_host_tests` set means the whole suite.
    pub host_test_packages: BTreeSet<String>,
    pub run_host_tests: bool,
    pub run_uefi: bool,
    pub run_large_memory: bool,
    pub run_xapic: bool,
    pub run_virtio_mmio: bool,
    pub run_second_nic: bool,
    pub run_user_mode: bool,
    pub run_gpu_tests: bool,
    pub subsystems: BTreeSet<String>,
    pub run_clippy: bool,
    pub clippy_arches: Vec<String>,
    pub run_boot_smoke: bool,
    pub run_kernel_test: bool,
    pub run_musl_demo: bool,
    pub run_net_smoke: bool,
    pub run_feature_matrix: bool,
}

impl Plan {
    /// The set of gate job names to run, always including the cheap
    /// always-on ones.
    pub fn jobs(&self) -> Vec<String> {
        let mut jobs = vec!["fmt".to_string()];
        if self.run_host_tests {
            jobs.push("host-tests".to_string());
        }
        let mut push = |cond: bool, name: &str| {
            if cond {
                jobs.push(name.to_string());
            }
        };
        push(self.run_clippy, "clippy-kernel");
        push(!self.host_clippy_crates.is_empty(), "clippy-host");
        push(self.run_uefi, "uefi-loader");
        push(self.run_packaging, "packaging");
        push(self.run_btrfs_host, "btrfs-host");
        push(self.run_build_module, "build-module");
        push(self.run_boot_smoke, "boot-smoke");
        push(self.run_release_smoke, "release-smoke");
        push(self.run_kernel_test, "kernel-test");
        push(self.run_gpu_tests, "kernel-test-gpu");
        push(self.run_musl_demo, "musl-demo");
        push(self.run_net_smoke, "net-smoke");
        push(self.run_feature_matrix, "feature-matrix");
        jobs
    }
}

/// Map a changed file (relative to workspace root) to the name of the
/// owning crate, by longest directory-prefix match on crate dirs. Returns
/// `None` for files not under any crate.
pub fn file_to_crate<'a>(rel: &str, crates: &'a [CrateInfo]) -> Option<&'a str> {
    let mut best: Option<&CrateInfo> = None;
    for c in crates {
        let under = c.dir.is_empty() || rel == c.dir || rel.starts_with(&format!("{}/", c.dir));
        if !under {
            continue;
        }
        match best {
            Some(b) if b.dir.len() >= c.dir.len() => {}
            _ => best = Some(c),
        }
    }
    best.map(|c| c.name.as_str())
}

/// Reverse-transitive closure: every crate that transitively depends on
/// any seed, plus the seeds themselves.
pub fn reverse_closure(seeds: &BTreeSet<String>, crates: &[CrateInfo]) -> BTreeSet<String> {
    // Build reverse adjacency: dep -> [crates that declare it].
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for c in crates {
        for d in &c.deps {
            rev.entry(d.as_str()).or_default().push(c.name.as_str());
        }
    }
    let mut out: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = seeds.iter().cloned().collect();
    while let Some(n) = stack.pop() {
        if !out.insert(n.clone()) {
            continue;
        }
        if let Some(dependents) = rev.get(n.as_str()) {
            for &r in dependents {
                if !out.contains(r) {
                    stack.push(r.to_string());
                }
            }
        }
    }
    out
}

/// The seeds plus every crate that names one of them as a dependency. A PR
/// tests this far: the changed code and its direct callers. The rest of the
/// reverse closure is tested on `main`.
fn direct_dependents(seeds: &BTreeSet<String>, crates: &[CrateInfo]) -> BTreeSet<String> {
    let mut out = seeds.clone();
    out.extend(
        crates
            .iter()
            .filter(|c| c.deps.iter().any(|d| seeds.contains(d)))
            .map(|c| c.name.clone()),
    );
    out
}

/// What a diff says beyond its file names. Computed from git by
/// [`diff_facts`]; `Default` claims nothing, which widens the lockfile rule
/// to a full run and leaves architecture selection to paths and crates.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiffFacts {
    /// Files whose changed lines are in an item that names one of
    /// [`ARCH_WORDS`], or names such an item of the same file, and is not for
    /// x86_64 only (the edges of such an item count, and so does code taken
    /// out of it); or whose own `mod` declaration has a `target_arch`
    /// condition that lets them build on aarch64.
    pub arch_conditional_files: BTreeSet<String>,
    /// Crates that compile a changed file they do not own, through
    /// `#[path]` or `include*!`. No Cargo dependency shows this.
    pub including_crates: BTreeSet<String>,
    /// Files whose changed lines are in an item that names the `native-ring`
    /// feature, or whose own `mod` declaration does.
    pub native_ring_files: BTreeSet<String>,
    /// `Cargo.lock` changed only in workspace members' own entries: no
    /// external package was added, removed or moved to another version, so
    /// the changed manifests already name every affected crate.
    pub lock_is_workspace_only: bool,
}

/// The one architecture a path belongs to, when a directory or file name in
/// it says so.
fn path_arch(rel: &str) -> Option<&'static str> {
    rel.split('/')
        .find_map(|part| match part.strip_suffix(".rs").unwrap_or(part) {
            "x86_64" => Some("x86_64"),
            "aarch64" => Some("aarch64"),
            _ => None,
        })
}

/// Which architectures a non-full run boots. A diff that lives entirely in
/// one architecture's directories boots that one. Otherwise x86_64 always
/// boots, and aarch64 joins it when the diff touches architecture-specific
/// code or one of [`BOTH_ARCH_CRATES`], or when `both` says a selected job
/// has legs that only aarch64 runs.
fn test_arches(
    files: &[&String],
    changed: &BTreeSet<String>,
    facts: &DiffFacts,
    both: bool,
) -> Vec<String> {
    let by_path: Vec<Option<&str>> = files.iter().map(|f| path_arch(f)).collect();
    if let Some(Some(only)) = by_path.first() {
        if by_path.iter().all(|a| *a == Some(*only)) {
            return vec![only.to_string()];
        }
    }
    let aarch64 = both
        || files
            .iter()
            .any(|f| names_any(f, ARM_PATH_WORDS) || facts.arch_conditional_files.contains(*f))
        || changed
            .iter()
            .any(|c| BOTH_ARCH_CRATES.contains(&c.as_str()));
    let mut arches = vec!["x86_64".to_string()];
    if aarch64 {
        arches.push("aarch64".to_string());
    }
    arches
}

/// Collapse a tag set so that a tag is dropped when a strict prefix of it
/// (on a `/` boundary) is also present — `filesystem` subsumes
/// `filesystem/page_cache` under the kernel-test prefix filter.
fn collapse_tags(tags: BTreeSet<String>) -> BTreeSet<String> {
    let all: Vec<String> = tags.iter().cloned().collect();
    all.iter()
        .filter(|t| {
            !all.iter()
                .any(|p| *p != **t && t.starts_with(&format!("{p}/")))
        })
        .cloned()
        .collect()
}

/// Directory-partition narrowing for allowlisted crates (see
/// `DIR_NARROW_CRATES`). Returns the narrowed tag set for `crate_name`
/// when every changed file in that crate falls in a single partition
/// cell, else `None` (caller falls back to the crate's full tag set).
/// A file at the crate root or above the cell depth, files in different
/// cells, and a missing/empty cell entry all fall back to the full set.
fn narrowed_tags(
    crate_name: &str,
    changed_files: &[String],
    crates: &[CrateInfo],
    dir_tag_map: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
) -> Option<BTreeSet<String>> {
    let (_, depth) = DIR_NARROW_CRATES.iter().find(|(n, _)| *n == crate_name)?;
    let crate_dir = crates.iter().find(|c| c.name == crate_name)?.dir.clone();
    let mut cell: Option<String> = None;
    for f in changed_files {
        if file_to_crate(f, crates) != Some(crate_name) {
            continue;
        }
        let rel = f.strip_prefix(&format!("{crate_dir}/"))?;
        let dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let segments: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
        if segments.len() < *depth {
            return None;
        }
        let this_cell = segments[..*depth].join("/");
        match &cell {
            None => cell = Some(this_cell),
            Some(c) if *c == this_cell => {}
            Some(_) => return None,
        }
    }
    let cell = cell?;
    let tags = dir_tag_map.get(crate_name)?.get(&cell)?;
    if tags.is_empty() {
        None
    } else {
        Some(tags.clone())
    }
}

/// One entry of `driver-test-map.toml`: a repo-relative directory prefix
/// and the kernel-test subsystem tags that name the driver living there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafDriverEntry {
    pub path: String,
    pub tags: BTreeSet<String>,
}

/// The parsed `driver-test-map.toml`. `Default` is the empty map (no leaf
/// narrowing); the real map is loaded by `affected_cmd` and passed to
/// `plan()`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LeafDriverMap {
    pub entries: Vec<LeafDriverEntry>,
}

impl LeafDriverMap {
    /// Longest-prefix match: the entry whose `path` is the longest
    /// repo-relative directory prefix of `rel`, or `None`.
    fn entry_for(&self, rel: &str) -> Option<&LeafDriverEntry> {
        let mut best: Option<&LeafDriverEntry> = None;
        for e in &self.entries {
            let under = rel == e.path || rel.starts_with(&format!("{}/", e.path));
            if !under {
                continue;
            }
            match best {
                Some(b) if b.path.len() >= e.path.len() => {}
                _ => best = Some(e),
            }
        }
        best
    }
}

/// Validate one subsystem tag the same way the kernel-test CLI does
/// (see `validate_test_subsystems` in main.rs): letters, digits, `/`,
/// `_`, `-`, `.` only, and non-empty.
fn valid_subsystem_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
}

/// Parse `driver-test-map.toml` contents. Rejects duplicate paths,
/// malformed paths (empty, absolute, `..`, trailing slash), and
/// malformed/empty tag lists, so a bad map fails loudly at load time
/// instead of silently narrowing (or widening) a run.
fn parse_leaf_driver_map(text: &str) -> Result<LeafDriverMap> {
    #[derive(serde::Deserialize)]
    struct Raw {
        leaf: Option<Vec<RawLeaf>>,
    }
    #[derive(serde::Deserialize)]
    struct RawLeaf {
        path: String,
        tags: Vec<String>,
    }
    let raw: Raw = toml::from_str(text).context("parsing driver-test-map.toml")?;
    let mut map = LeafDriverMap::default();
    for leaf in raw.leaf.unwrap_or_default() {
        let path = leaf.path.trim().to_string();
        if path.is_empty()
            || path.starts_with('/')
            || path.ends_with('/')
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            bail!("driver-test-map.toml: invalid leaf path {:?}", leaf.path);
        }
        if leaf.tags.is_empty() || leaf.tags.iter().any(|t| !valid_subsystem_tag(t)) {
            bail!(
                "driver-test-map.toml: leaf {:?} has an empty or malformed tag list",
                path
            );
        }
        if map.entries.iter().any(|e| e.path == path) {
            bail!("driver-test-map.toml: duplicate leaf path {:?}", path);
        }
        map.entries.push(LeafDriverEntry {
            path,
            tags: leaf.tags.into_iter().collect(),
        });
    }
    Ok(map)
}

/// Load `build/cargo-narf/driver-test-map.toml` under the workspace `root`.
pub fn load_leaf_driver_map(root: &Path) -> Result<LeafDriverMap> {
    let path = root.join("build/cargo-narf/driver-test-map.toml");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    parse_leaf_driver_map(&text)
}

/// True when subsystem tag `tag` selects at least one real test in
/// `universe` — exact match or a `/`-boundary prefix. Shared by
/// `leaf_driver_tags` and the shipped-map staleness test so the test
/// guards the predicate the runtime actually applies.
fn tag_selects_tests(tag: &str, universe: &BTreeSet<String>) -> bool {
    universe
        .iter()
        .any(|u| u == tag || u.starts_with(&format!("{tag}/")))
}

/// Leaf-driver narrowing for the kernel-test filter. Returns `Some(tags)`
/// when every non-ignorable changed file falls under a mapped leaf path:
/// the union of the matched entries' tags plus `frame` (the composition
/// tests that ride along on every narrowed run, as today). Returns `None`
/// — fall through to the closure logic — when any non-ignorable file is
/// not leaf-covered, or when a matched entry's tags match nothing in the
/// scanned `universe` (a stale map entry must never under-select).
/// `frame` is added only when the universe has `frame`-prefixed tags.
fn leaf_driver_tags(
    changed_files: &[String],
    leaf_map: &LeafDriverMap,
    universe: &BTreeSet<String>,
) -> Option<BTreeSet<String>> {
    let mut tags: BTreeSet<String> = BTreeSet::new();
    for f in changed_files {
        if is_ignorable_path(f) {
            continue;
        }
        let entry = leaf_map.entry_for(f)?;
        // Every mapped tag must select at least one real test; a tag
        // that matches nothing means the map drifted from the tree.
        let entry_tags: BTreeSet<String> = entry
            .tags
            .iter()
            .filter(|t| tag_selects_tests(t, universe))
            .cloned()
            .collect();
        if entry_tags.len() != entry.tags.len() {
            return None;
        }
        tags.extend(entry_tags);
    }
    if tags.is_empty() {
        return None;
    }
    if universe
        .iter()
        .any(|u| u == "frame" || u.starts_with("frame/"))
    {
        tags.insert("frame".to_string());
    }
    Some(tags)
}

/// The kernel-test subtree that loads real driver `.ko` fixtures. A
/// module-only change to a fixture crate runs that crate's own subsystems
/// under it ([`ModuleOnlyMap::fixture_tests`]), or the whole subtree when
/// a mapped subsystem selects no test.
const MODULE_E2E_TAG: &str = crate::dev::MODULE_E2E_SUBSYSTEM;

/// Source paths that only a loadable-module (`.ko`) build compiles, plus
/// the dual-build crates the kernel-test image stages as `.ko` fixtures
/// and the kernel-test subsystems that load each one.
///
/// A dual-build driver crate (`builtin` + `module` features) links into the
/// kernel with `builtin`; its `#[cfg(feature = "module")] mod …;` files
/// (`module_probe.rs`, `iface_module.rs`, `platform/kabi.rs`, …) only exist
/// in the `.ko`. A change confined to those files cannot alter the kernel
/// image, so it needs only the module tests: the changed crates' `.ko`
/// builds, and the changed fixture crates' own `modules/e2e/<name>`
/// kernel tests — none of the boot / smoke jobs, and no kernel-target
/// clippy (its `builtin` contexts never compile the changed files). Built by
/// [`scan_module_only`]; `Default` is the empty map, which turns the
/// module-only short-circuit off.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModuleOnlyMap {
    /// Repo-relative `.rs` files compiled only under `module`.
    pub files: BTreeSet<String>,
    /// Repo-relative directories (no trailing slash) whose `.rs` files are
    /// all submodules of a module-only module.
    pub dirs: BTreeSet<String>,
    /// Crates whose `.ko` the kernel-test image stages for `modules/e2e`,
    /// each with the kernel-test subsystems whose smokes load it.
    pub fixture_tests: BTreeMap<String, BTreeSet<String>>,
    /// Every crate with a loadable-module build, each with the workspace
    /// crates that build compiles (itself included). See
    /// [`module_build_inputs`].
    pub module_builds: BTreeMap<String, BTreeSet<String>>,
}

impl ModuleOnlyMap {
    /// True when `rel` is a Rust source file only a `.ko` build compiles.
    /// Non-`.rs` files (data, manifests, build scripts' inputs) never are.
    fn covers(&self, rel: &str) -> bool {
        rel.ends_with(".rs")
            && (self.files.contains(rel)
                || self.dirs.iter().any(|d| rel.starts_with(&format!("{d}/"))))
    }
}

/// The workspace crates each loadable-module build
/// (`--no-default-features --features module`) compiles.
///
/// The module crate's own optional dependencies count only when `module`
/// reaches them, which is what keeps the built-in driver's kernel crates
/// out. Dependencies further down count every edge, optional ones included,
/// so the set can only be too large.
fn module_build_inputs(json: &serde_json::Value) -> BTreeMap<String, BTreeSet<String>> {
    struct Dep {
        key: String,
        name: String,
        optional: bool,
    }
    let text = |v: &serde_json::Value, k: &str| v.get(k).and_then(|v| v.as_str()).map(String::from);
    let mut deps: BTreeMap<String, Vec<Dep>> = BTreeMap::new();
    let mut features: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for p in json
        .get("packages")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let Some(name) = text(p, "name") else {
            continue;
        };
        let list = p
            .get("dependencies")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter(|d| text(d, "path").is_some() && text(d, "kind").as_deref() != Some("dev"))
            .filter_map(|d| {
                let name = text(d, "name")?;
                Some(Dep {
                    key: text(d, "rename").unwrap_or_else(|| name.clone()),
                    name,
                    optional: d.get("optional").and_then(|o| o.as_bool()).unwrap_or(true),
                })
            })
            .collect();
        deps.insert(name.clone(), list);
        let table = p.get("features").and_then(|f| f.as_object());
        features.insert(
            name,
            table
                .into_iter()
                .flatten()
                .map(|(k, v)| {
                    let values = v.as_array().into_iter().flatten();
                    let values = values.filter_map(|x| x.as_str().map(String::from));
                    (k.clone(), values.collect())
                })
                .collect(),
        );
    }
    let mut out = BTreeMap::new();
    for (name, table) in &features {
        if !table.contains_key("module") {
            continue;
        }
        // Features and optional dependencies `module` switches on.
        let mut enabled: BTreeSet<&str> = BTreeSet::new();
        let mut stack = vec!["module"];
        while let Some(feature) = stack.pop() {
            if enabled.insert(feature) {
                for value in table.get(feature).into_iter().flatten() {
                    let value = value.strip_prefix("dep:").unwrap_or(value);
                    stack.push(value.split(['/', '?']).next().unwrap_or(value));
                }
            }
        }
        let mut inputs = BTreeSet::from([name.clone()]);
        let mut stack: Vec<&str> = deps[name]
            .iter()
            .filter(|d| !d.optional || enabled.contains(d.key.as_str()))
            .map(|d| d.name.as_str())
            .collect();
        while let Some(dep) = stack.pop() {
            if inputs.insert(dep.to_string()) {
                stack.extend(deps.get(dep).into_iter().flatten().map(|d| d.name.as_str()));
            }
        }
        out.insert(name.clone(), inputs);
    }
    out
}

/// Dual-build crates whose `module` feature no workspace build of the
/// kernel can switch on: the crate declares a `module` feature, is not a
/// proc-macro crate, its own
/// `default` does not reach it, and no workspace package enables it (or a
/// feature of the crate that reaches it) through a dependency's
/// `features = [...]` or a `dep/feature` feature entry. Anything else is
/// left out, so its `module`-gated files are treated as shared code.
fn dual_build_crates(json: &serde_json::Value) -> BTreeSet<String> {
    let members: BTreeSet<&str> = json
        .get("workspace_members")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let packages: Vec<&serde_json::Value> = json
        .get("packages")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|p| {
                    let id = p.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                    members.is_empty() || members.contains(id)
                })
                .collect()
        })
        .unwrap_or_default();
    let str_of = |v: &serde_json::Value, k: &str| -> String {
        v.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let features_of = |p: &serde_json::Value| -> BTreeMap<String, Vec<String>> {
        p.get("features")
            .and_then(|f| f.as_object())
            .map(|o| {
                o.iter()
                    .map(|(k, v)| {
                        let vals = v
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        (k.clone(), vals)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    // Per candidate: the crate's own features that (transitively) enable
    // `module`, `module` included.
    let mut candidates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in &packages {
        let feats = features_of(p);
        if !feats.contains_key("module") {
            continue;
        }
        // A proc-macro crate's `module` feature selects host-side macro
        // expansion that `cargo narf test host-test` exercises, not a `.ko`.
        let proc_macro = p
            .get("targets")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
            .flat_map(|t| {
                t.get("kind")
                    .and_then(|k| k.as_array())
                    .into_iter()
                    .flatten()
            })
            .any(|k| k.as_str() == Some("proc-macro"));
        if proc_macro {
            continue;
        }
        let reaches_module = |start: &str| {
            let mut seen = BTreeSet::new();
            let mut stack = vec![start.to_string()];
            while let Some(f) = stack.pop() {
                if f == "module" {
                    return true;
                }
                if !seen.insert(f.clone()) {
                    continue;
                }
                for v in feats.get(&f).into_iter().flatten() {
                    if !v.contains('/') && !v.starts_with("dep:") {
                        stack.push(v.clone());
                    }
                }
            }
            false
        };
        let enabling: BTreeSet<String> = feats
            .keys()
            .filter(|f| reaches_module(f))
            .cloned()
            .collect();
        if enabling.contains("default") {
            continue;
        }
        candidates.insert(str_of(p, "name"), enabling);
    }

    // Drop any candidate another workspace package switches `module` on for.
    let mut excluded: BTreeSet<String> = BTreeSet::new();
    for p in &packages {
        let mut key_to_pkg: BTreeMap<String, String> = BTreeMap::new();
        for d in p
            .get("dependencies")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let name = str_of(d, "name");
            let Some(enabling) = candidates.get(&name) else {
                continue;
            };
            let key = d
                .get("rename")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| name.clone());
            key_to_pkg.insert(key, name.clone());
            let dep_feats = d.get("features").and_then(|v| v.as_array());
            if dep_feats
                .into_iter()
                .flatten()
                .filter_map(|f| f.as_str())
                .any(|f| enabling.contains(f))
            {
                excluded.insert(name);
            }
        }
        for vals in features_of(p).values() {
            for v in vals {
                let Some((dep, feat)) = v.split_once('/') else {
                    continue;
                };
                let dep = dep.trim_end_matches('?');
                if let Some(name) = key_to_pkg.get(dep) {
                    if candidates[name].contains(feat) {
                        excluded.insert(name.clone());
                    }
                }
            }
        }
    }
    candidates
        .into_keys()
        .filter(|c| !excluded.contains(c))
        .collect()
}

/// True when the `cfg` predicate `pred` (the tokens inside `cfg(...)`) can
/// only hold with `key = "value"`: that very option, or an `all(...)` with
/// such a conjunct. `any`, `not` and everything else are treated as possibly
/// holding without it.
fn cfg_implies(pred: &[proc_macro2::TokenTree], key: &str, value: &str) -> bool {
    use proc_macro2::{Delimiter, TokenTree};
    match pred {
        [TokenTree::Ident(f), TokenTree::Punct(eq), TokenTree::Literal(lit)] => {
            f == key && eq.as_char() == '=' && lit.to_string().trim_matches('"') == value
        }
        [TokenTree::Ident(all), TokenTree::Group(g)]
            if all == "all" && g.delimiter() == Delimiter::Parenthesis =>
        {
            let tokens: Vec<TokenTree> = g.stream().into_iter().collect();
            tokens
                .split(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
                .any(|p| cfg_implies(p, key, value))
        }
        _ => false,
    }
}

/// One attribute (`#[...]` contents) gates its item on `key = "value"`.
fn attr_implies(attr: &proc_macro2::Group, key: &str, value: &str) -> bool {
    use proc_macro2::{Delimiter, TokenTree};
    let tokens: Vec<TokenTree> = attr.stream().into_iter().collect();
    match tokens.as_slice() {
        [TokenTree::Ident(cfg), TokenTree::Group(g)]
            if cfg == "cfg" && g.delimiter() == Delimiter::Parenthesis =>
        {
            let pred: Vec<TokenTree> = g.stream().into_iter().collect();
            cfg_implies(&pred, key, value)
        }
        _ => false,
    }
}

/// An attribute that can relocate a `mod` declaration's file (`path = …`,
/// also inside `cfg_attr`). Such declarations are never trusted.
fn attr_mentions_path(attr: &proc_macro2::Group) -> bool {
    fn visit(stream: proc_macro2::TokenStream) -> bool {
        stream.into_iter().any(|t| match t {
            proc_macro2::TokenTree::Ident(i) => i == "path",
            proc_macro2::TokenTree::Group(g) => visit(g.stream()),
            _ => false,
        })
    }
    visit(attr.stream())
}

/// What one source file's `mod` declarations say about its submodules.
#[derive(Default)]
struct ModDecls {
    /// (module dir, name, gated on `module`) for file-backed declarations
    /// at item level in the file or in its inline `mod { }` blocks.
    items: Vec<(String, String, bool)>,
    /// (module dir, name) for declarations seen anywhere else (inside a
    /// macro or fn body, or carrying a `path` attribute): their files are
    /// treated as shared, never as module-only.
    other: Vec<(String, String)>,
}

/// Collect the `mod` declarations of one file. `mod_dir` is the directory
/// that holds this module's file-backed submodules; `gated` is true inside
/// a `module`-gated inline `mod { }`.
fn collect_mod_decls(
    tokens: proc_macro2::TokenStream,
    mod_dir: &str,
    gated: bool,
    item_level: bool,
    out: &mut ModDecls,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut attrs: Vec<proc_macro2::Group> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                // `#[...]` outer attribute, or `#![...]` inner attribute.
                match (tokens.get(i + 1), tokens.get(i + 2)) {
                    (Some(TokenTree::Group(g)), _) if g.delimiter() == Delimiter::Bracket => {
                        attrs.push(g.clone());
                        i += 2;
                        continue;
                    }
                    (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(g)))
                        if bang.as_char() == '!' && g.delimiter() == Delimiter::Bracket =>
                    {
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            TokenTree::Ident(id) if id == "pub" => {
                // Visibility keeps the pending attributes; skip `(crate)`.
                if let Some(TokenTree::Group(g)) = tokens.get(i + 1) {
                    if g.delimiter() == Delimiter::Parenthesis {
                        i += 2;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            TokenTree::Ident(id) if id == "mod" => {
                if let Some(TokenTree::Ident(name)) = tokens.get(i + 1) {
                    let name = name.to_string();
                    let name = name.strip_prefix("r#").unwrap_or(&name).to_string();
                    let child_gated =
                        gated || attrs.iter().any(|a| attr_implies(a, "feature", "module"));
                    let relocated = attrs.iter().any(attr_mentions_path);
                    let child_dir = format!("{mod_dir}/{name}");
                    match tokens.get(i + 2) {
                        Some(TokenTree::Punct(semi)) if semi.as_char() == ';' => {
                            if item_level && !relocated {
                                out.items.push((mod_dir.to_string(), name, child_gated));
                            } else {
                                out.other.push((mod_dir.to_string(), name));
                            }
                            attrs.clear();
                            i += 3;
                            continue;
                        }
                        Some(TokenTree::Group(body)) if body.delimiter() == Delimiter::Brace => {
                            collect_mod_decls(
                                body.stream(),
                                &child_dir,
                                child_gated,
                                item_level && !relocated,
                                out,
                            );
                            attrs.clear();
                            i += 3;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            TokenTree::Group(g) => {
                // Any other group (fn / impl bodies, macro invocations): a
                // `mod` in there is not a plain item of this module.
                collect_mod_decls(g.stream(), mod_dir, gated, false, out);
            }
            _ => {}
        }
        attrs.clear();
        i += 1;
    }
}

/// Lexically normalize a repo-relative path (`a/./b/../c` → `a/c`).
/// `None` if it climbs above the repository root.
fn normalize_rel(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

/// String literals a source file uses to name another source file: `path =
/// "…"` (in any attribute) and the first argument of `include!` /
/// `include_str!` / `include_bytes!`.
fn source_file_refs(tokens: proc_macro2::TokenStream, out: &mut Vec<String>) {
    use proc_macro2::TokenTree;
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, t) in tokens.iter().enumerate() {
        match t {
            TokenTree::Ident(id) if id == "path" => {
                if let (Some(TokenTree::Punct(eq)), Some(TokenTree::Literal(lit))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                {
                    if eq.as_char() == '=' {
                        if let Ok(s) = serde_json::from_str::<String>(&lit.to_string()) {
                            out.push(s);
                        }
                    }
                }
            }
            TokenTree::Ident(id)
                if id == "include" || id == "include_str" || id == "include_bytes" =>
            {
                if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(g))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                {
                    if bang.as_char() == '!' {
                        if let Some(TokenTree::Literal(lit)) = g.stream().into_iter().next() {
                            if let Ok(s) = serde_json::from_str::<String>(&lit.to_string()) {
                                out.push(s);
                            }
                        }
                    }
                }
            }
            TokenTree::Group(g) => source_file_refs(g.stream(), out),
            _ => {}
        }
    }
}

/// Every tracked `.rs` file under `root` (skipping `target/` and dot dirs),
/// repo-relative.
fn workspace_rs_files(root: &Path) -> Result<Vec<String>> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
        for entry in std::fs::read_dir(dir).with_context(|| format!("scan {}", dir.display()))? {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_dir() {
                if name == "target" || name.starts_with('.') {
                    continue;
                }
                walk(root, &path, out)?;
            } else if name.ends_with(".rs") {
                let rel = path
                    .strip_prefix(root)
                    .ok()
                    .and_then(|p| p.to_str())
                    .context("non-UTF-8 source path")?;
                out.push(rel.to_string());
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

/// Build the [`ModuleOnlyMap`]: walk each dual-build crate's module tree
/// from `src/lib.rs` and record the files and directories reachable only
/// through a `module`-gated `mod` declaration.
///
/// Every doubt resolves to "shared" (the full closure runs): a file that
/// is also declared without the gate (`#[cfg(feature = "builtin")] mod
/// x;` beside `#[cfg(feature = "module")] mod x;`), declared inside a
/// macro or function body, relocated with `#[path]`, or named by any
/// `#[path]` / `include*!` anywhere in the tree is never module-only.
pub fn scan_module_only(
    root: &Path,
    crates: &[CrateInfo],
    dual_build: &BTreeSet<String>,
    fixture_tests: &BTreeMap<String, BTreeSet<String>>,
) -> Result<ModuleOnlyMap> {
    let exists = |rel: &str| root.join(rel).is_file();
    let mut gated_files: BTreeSet<String> = BTreeSet::new();
    let mut gated_dirs: BTreeSet<String> = BTreeSet::new();
    let mut shared: BTreeSet<String> = BTreeSet::new();
    let mut shared_dirs: BTreeSet<String> = BTreeSet::new();

    for c in crates.iter().filter(|c| dual_build.contains(&c.name)) {
        let lib = format!("{}/src/lib.rs", c.dir);
        if !exists(&lib) {
            continue;
        }
        // (file, dir holding its file-backed submodules)
        let mut queue = vec![(lib, format!("{}/src", c.dir))];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some((file, mod_dir)) = queue.pop() {
            if !seen.insert(file.clone()) {
                continue;
            }
            shared.insert(file.clone());
            let text = std::fs::read_to_string(root.join(&file))
                .with_context(|| format!("read {file}"))?;
            let tokens: proc_macro2::TokenStream = text
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid Rust source {file}: {e}"))?;
            let mut decls = ModDecls::default();
            collect_mod_decls(tokens, &mod_dir, false, true, &mut decls);
            for (dir, name, gated) in decls.items {
                let flat = format!("{dir}/{name}.rs");
                let nested = format!("{dir}/{name}/mod.rs");
                let child_dir = format!("{dir}/{name}");
                if gated {
                    gated_files.insert(flat);
                    gated_files.insert(nested);
                    gated_dirs.insert(child_dir);
                } else {
                    shared_dirs.insert(child_dir.clone());
                    for f in [flat, nested] {
                        if exists(&f) {
                            queue.push((f, child_dir.clone()));
                        }
                    }
                }
            }
            for (dir, name) in decls.other {
                shared.insert(format!("{dir}/{name}.rs"));
                shared.insert(format!("{dir}/{name}/mod.rs"));
                shared_dirs.insert(format!("{dir}/{name}"));
            }
        }
    }

    // Anything named by `#[path]` / `include*!` anywhere is shared. Resolve
    // against the file's directory and, for `#[path]` in a non-`mod.rs`
    // file's inline module, against `<dir>/<stem>` as well.
    for file in workspace_rs_files(root)? {
        let text =
            std::fs::read_to_string(root.join(&file)).with_context(|| format!("read {file}"))?;
        if !text.contains("path") && !text.contains("include") {
            continue;
        }
        let Ok(tokens) = text.parse::<proc_macro2::TokenStream>() else {
            continue;
        };
        let mut refs = Vec::new();
        source_file_refs(tokens, &mut refs);
        let dir = file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let stem_dir = file.strip_suffix(".rs").unwrap_or(&file);
        for r in refs {
            for base in [dir, stem_dir] {
                if let Some(p) = normalize_rel(&format!("{base}/{r}")) {
                    shared.insert(p);
                }
            }
        }
    }

    let mut map = ModuleOnlyMap {
        fixture_tests: fixture_tests.clone(),
        ..Default::default()
    };
    // A gated directory that is also a shared module's directory (the
    // same `mod x` declared with and without the gate) is not module-only.
    map.dirs = gated_dirs
        .into_iter()
        .filter(|d| !shared_dirs.contains(d))
        .collect();
    map.files = gated_files
        .into_iter()
        .filter(|f| exists(f) && !shared.contains(f))
        .collect();
    // Drop directories holding any shared file: the subtree is not purely
    // module-only. (A gated file *under* a shared module's directory, like
    // `src/rtw88/usb_kabi.rs` below an ungated `rtw88`, is the normal case
    // and stays.)
    map.dirs
        .retain(|d| !shared.iter().any(|f| f.starts_with(&format!("{d}/"))));
    Ok(map)
}

/// The pure decision function. `tag_map` maps crate name → the kernel-test
/// subsystem tags registered in that crate; `dir_tag_map` maps crate name
/// → directory (relative to the crate dir) → the tags registered in that
/// directory's subtree, used only for `DIR_NARROW_CRATES` narrowing.
/// `leaf_map` is the parsed `driver-test-map.toml` (`Default` is the
/// empty map, which disables leaf narrowing — that is what most tests
/// pass); the real map is loaded by `affected_cmd`. This form passes the
/// empty [`ModuleOnlyMap`] (no module-only short-circuit) and is what most
/// tests call; `affected_cmd` calls [`plan_with_modules`].
#[cfg(test)]
pub fn plan(
    changed_files: &[String],
    crates: &[CrateInfo],
    tag_map: &BTreeMap<String, BTreeSet<String>>,
    dir_tag_map: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    leaf_map: &LeafDriverMap,
    event: &str,
    force_full: bool,
) -> Plan {
    plan_with_modules(
        changed_files,
        crates,
        tag_map,
        dir_tag_map,
        leaf_map,
        &ModuleOnlyMap::default(),
        &DiffFacts::default(),
        event,
        force_full,
    )
}

/// [`plan`] with the module-only map `affected_cmd` scans
/// ([`scan_module_only`]). A diff confined to module-only files (plus
/// docs) short-circuits to the module tests; see [`Plan::module_only`].
#[allow(clippy::too_many_arguments)]
pub fn plan_with_modules(
    changed_files: &[String],
    crates: &[CrateInfo],
    tag_map: &BTreeMap<String, BTreeSet<String>>,
    dir_tag_map: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    leaf_map: &LeafDriverMap,
    module_map: &ModuleOnlyMap,
    facts: &DiffFacts,
    event: &str,
    force_full: bool,
) -> Plan {
    let mut p = Plan::default();

    // Global full-run triggers.
    if force_full {
        p.full = true;
        p.reasons
            .push("forced (--force-full / ci-full label)".into());
    }
    // Pushes only happen on `main`, and the main oracle must always run
    // the whole matrix — a push used to be diffed like a PR, so a
    // driver-only merge ran a filtered suite and never proved the rest
    // of the tree still passes on the tip.
    if matches!(event, "schedule" | "workflow_dispatch" | "push") {
        p.full = true;
        p.reasons
            .push(format!("event `{event}` always runs the full matrix"));
    }
    if changed_files.is_empty() && !p.full {
        // Nothing to diff: conservatively run everything rather than
        // silently gate on an empty change set (e.g. a broken base ref).
        p.full = true;
        p.reasons
            .push("empty changed-file set — running full as a safe default".into());
    }

    // Classify each changed file.
    let mut seeds: BTreeSet<String> = BTreeSet::new();
    let mut embedded = false;
    let mut build_tools = false;
    let mut lint_kernel = false;
    // Crates whose own manifest changed.
    let mut manifests: BTreeSet<String> = BTreeSet::new();
    // `push` is deliberately absent here: a push runs the full *test*
    // matrix (see the event trigger above), but clippy still lints only
    // the changed crates — linting all ~170 crates × 2 arches × 4
    // feature contexts on every merge would stall the oracle.
    let mut lint_all =
        force_full || matches!(event, "schedule" | "workflow_dispatch") || changed_files.is_empty();
    for f in changed_files {
        if f == "Cargo.lock" && facts.lock_is_workspace_only {
            continue;
        }
        if is_other_workflow_path(f) {
            continue;
        }
        if is_build_tool_path(f) || is_ci_selection_path(f) {
            build_tools |= is_build_tool_path(f);
            lint_kernel |= f == CI_CLIPPY_SOURCE;
            // The sources belong to cargo-narf, which its clippy and the
            // host tests cover.
            if let Some(name) = file_to_crate(f, crates) {
                seeds.insert(name.to_string());
            }
            continue;
        }
        if is_infra_path(f) {
            p.full = true;
            p.reasons.push(format!("infra path `{f}`"));
            lint_all |= !f.starts_with("build/cargo-narf/");
        }
        if is_ignorable_path(f) {
            continue;
        }
        if is_packaging_path(f) {
            // No owning crate and no kernel-image input: contributes
            // no seed. A packaging-only diff short-circuits below; in
            // a mixed diff the other files drive the gates and the
            // packaging job still runs on its `!docs_only` gate.
            continue;
        }
        // These separately built images are embedded by verification/build.rs;
        // Cargo's workspace graph cannot describe those build-script edges.
        if embedded_input(f) {
            embedded = true;
            // Isolated images are not members of their enclosing userspace
            // crate. Their consumer is recorded below as a build dependency.
            if !f.starts_with("user-runtime/") {
                continue;
            }
        }
        if f.starts_with("build/uefi-loader/") {
            p.run_uefi = true;
            continue;
        }
        if f.starts_with("boot/protocol/") {
            p.run_uefi = true;
        }
        if f.ends_with("/Cargo.toml")
            && !crates.iter().any(|c| f == &format!("{}/Cargo.toml", c.dir))
            && !embedded_input(f)
        {
            p.full = true;
            lint_all = true;
            p.reasons.push(format!("removed or unknown manifest `{f}`"));
        }
        match file_to_crate(f, crates) {
            Some(name) => {
                seeds.insert(name.to_string());
                if f.ends_with("/Cargo.toml") {
                    manifests.insert(name.to_string());
                }
            }
            None if embedded_input(f) => {}
            None => {
                // Unrecognized, non-doc path: be safe.
                p.full = true;
                p.reasons.push(format!("unmapped path `{f}` ⇒ full"));
                lint_all = true;
            }
        }
    }

    // Hub crate directly touched ⇒ full.
    for s in &seeds {
        if HUB_CRATES.contains(&s.as_str()) {
            p.full = true;
            p.reasons.push(format!("hub crate `{s}` changed ⇒ full"));
        }
    }

    p.changed_crates = seeds.clone();
    if embedded {
        seeds.insert(VERIFICATION.into());
    }
    // A file compiled into another crate by `#[path]` changes that crate too.
    let mut reached = seeds.clone();
    reached.extend(facts.including_crates.iter().cloned());
    let closure = reverse_closure(&reached, crates);
    let has = |n: &str| closure.contains(n);
    // The changed crates and their direct dependents, and the changed
    // crates alone; see `direct_dependents` and the gate tables.
    let mut near = direct_dependents(&seeds, crates);
    near.extend(facts.including_crates.iter().cloned());
    let near_any = |set: &[&str]| set.iter().any(|n| near.contains(*n));
    let changed_any = |set: &[&str]| set.iter().any(|n| seeds.contains(*n));

    let mut lint = if lint_all {
        crates.iter().map(|c| c.name.clone()).collect()
    } else {
        p.changed_crates.clone()
    };
    if lint_kernel {
        lint.insert(KERNEL_BIN.into());
    }
    // A shared file can be clean in its own crate and warn in another that
    // compiles it.
    lint.extend(facts.including_crates.iter().cloned());
    // The boot protocol kit is consumed by host tools and the isolated EFI
    // loader, so it has no frame unit-graph entry. Lint its host-safe API here;
    // the dedicated EFI gates compile its target use. Unlinked driver/module
    // crates still need bare-metal linting when they change.
    // `narf-ext4-host` is likewise a std host binary (the ext4 write
    // harness under verification/, judged by e2fsck/debugfs) — it must
    // never be handed to the kernel-target clippy job, which has no `std`.
    p.host_clippy_crates = lint
        .iter()
        .filter(|c| {
            matches!(
                c.as_str(),
                "cargo-narf" | "narf-btrfs-host" | "narf-boot-protocol" | "narf-ext4-host"
            )
        })
        .cloned()
        .collect();
    p.clippy_crates = lint.difference(&p.host_clippy_crates).cloned().collect();
    p.run_clippy = !p.clippy_crates.is_empty();
    // Host-test package selection: a suite package runs when it is in
    // the change's reverse-dependency closure (it depends, directly
    // or not, on changed code). `cargo-narf` also runs on any non-doc
    // change: its source guards (dma-addr, lock-heads, census) scan
    // crates far outside its own dependency graph. The isolated
    // login-core workspace is not in the crate graph, so its path
    // selects it directly.
    p.host_test_packages = crate::dev::HOST_TEST_PACKAGES
        .iter()
        .filter(|package| closure.contains(**package))
        .map(|package| package.to_string())
        .collect();
    if changed_files.iter().any(|f| !is_ignorable_path(f)) {
        p.host_test_packages.insert("cargo-narf".to_string());
    }
    if changed_files
        .iter()
        .any(|f| f.starts_with("userspace/login-core/"))
    {
        p.host_test_packages.insert("narf-login-core".to_string());
    }
    p.run_host_tests = !p.host_test_packages.is_empty();
    // Any kernel crate can contain architecture-specific code. Lint both
    // targets; package selection, rather than path guesses, reduces lint work.
    p.clippy_arches = vec!["x86_64".into(), "aarch64".into()];
    let code_files: Vec<&String> = changed_files
        .iter()
        .filter(|f| !is_ignorable_path(f))
        .collect();
    p.run_uefi |= lint_all;
    let packaging = code_files.iter().any(|f| is_packaging_path(f));
    p.run_firmware_boot = p.full || p.run_uefi || packaging || changed_any(FIRMWARE_BOOT_CRATES);
    // The Pi's console and interrupt controller live in the aarch64 half of
    // shared crates.
    p.run_raspi4b = p.run_firmware_boot
        || code_files.iter().any(|f| {
            names_any(f, RASPI4B_PATH_WORDS)
                || (path_arch(f) == Some("aarch64")
                    && ["console/", "interrupts/"].iter().any(|d| f.starts_with(d)))
        });
    // #1048: DT enumeration / embedded composition changes get the
    // ACPI-absent virt boot + embedded census leg.
    p.run_dt_boot_smoke = p.full
        || p.run_firmware_boot
        || code_files.iter().any(|f| {
            f.starts_with("firmware/fdt/")
                || *f == "bus/src/dt_match.rs"
                || *f == "configs/embedded.toml"
                || *f == "build/cargo-narf/src/dev/embedded_census.rs"
                || *f == "build/cargo-narf/src/dev/embedded_budget.rs"
                || names_any(f, &["dt", "fdt"])
        });
    // Judged by the changed crates: `seeds` also names `narf-verification`
    // for the embedded userspace images, which this shard does not test.
    let virtio_mmio = VIRTIO_MMIO_CRATES
        .iter()
        .any(|c| p.changed_crates.contains(*c));
    p.test_arches = if p.full || build_tools {
        p.clippy_arches.clone()
    } else {
        // The firmware and board legs and the virtio-mmio shard have parts
        // that only run on aarch64.
        let both = p.run_firmware_boot || p.run_raspi4b || p.run_dt_boot_smoke || virtio_mmio;
        // Files that reach no kernel image say nothing about its arches.
        let image_files: Vec<&String> = code_files
            .iter()
            .filter(|f| {
                !is_ci_selection_path(f) && !is_other_workflow_path(f) && **f != "Cargo.lock"
            })
            .copied()
            .collect();
        test_arches(&image_files, &seeds, facts, both)
    };
    p.run_encrypted_root = p.run_firmware_boot
        || changed_any(ENCRYPTED_ROOT_CRATES)
        || code_files.iter().any(|f| touches_encrypted_root(f));
    p.run_absent_nvme = p.run_firmware_boot || seeds.contains("narf-drivers-nvme");
    p.run_large_memory = p.full || changed_any(LARGE_MEMORY_CRATES);
    p.run_xapic = p.full || changed_any(APIC_CRATES);
    p.run_virtio_mmio = p.full || (virtio_mmio && p.test_arches.iter().any(|a| a == "aarch64"));
    p.run_second_nic = p.full || changed_any(SECOND_NIC_CRATES);
    p.run_user_mode = p.full || changed_any(USER_MODE_CRATES);
    p.run_native_ring = p.full
        || changed_any(NATIVE_RING_CRATES)
        || code_files
            .iter()
            .any(|f| facts.native_ring_files.contains(*f) && !f.starts_with("build/"));
    p.run_packaging = p.run_firmware_boot || build_tools;
    p.run_btrfs_host = p.full || near.contains(BTRFS_HOST);
    // A `.ko` can only break when its own build compiles changed code, or
    // the KABI table or build tool it is checked with changed.
    let every_module = p.full || build_tools || seeds.contains(KABI_CRATE);
    let modules: BTreeSet<String> = module_map
        .module_builds
        .iter()
        .filter(|(_, inputs)| !inputs.is_disjoint(&reached))
        .map(|(name, _)| name.clone())
        .collect();
    // The modules that changed or use a changed crate directly.
    let near_modules: BTreeSet<String> = near.intersection(&modules).cloned().collect();
    p.run_build_module = every_module || !modules.is_empty();
    // The release composition loads drivers as `.ko`s, so besides the boot
    // path it follows those modules and the crates that own its features.
    p.run_release_smoke = p.run_firmware_boot
        || every_module
        || !near_modules.is_empty()
        || changed_any(RELEASE_COMPOSITION_CRATES);
    if !every_module {
        p.module_crates = modules;
    }
    // The GPU fixtures run in their own job (the primary kernel-test job
    // excludes `drivers/gpu` unconditionally), so this gate decides whether
    // they run at all. It boots the shared kernel-test image, so it follows
    // the same direct-dependent rule as the kernel-test filter; a
    // frame/verification change re-links the test harness itself.
    p.run_gpu_tests = p.full || near_any(GPU_CRATES) || changed_any(&[KERNEL_BIN, VERIFICATION]);

    // Docs-only: every changed file is documentation/metadata and nothing
    // forced a full run. The run_* outputs above are already all false
    // for such a diff (no crate seeds, empty closure); this flag exists
    // for the jobs with no run_* condition of their own (host-tests,
    // packaging, build-module) so they can skip too. `!p.full` is what
    // keeps nightly/manual/push runs and infra paths (a `.github/` or
    // `build/cargo-narf/` markdown file is infra first) out of the
    // short-circuit: those set `full` above.
    p.docs_only =
        !p.full && !changed_files.is_empty() && changed_files.iter().all(|f| is_ignorable_path(f));
    if p.docs_only {
        p.run_host_tests = false;
        p.host_test_packages.clear();
        p.reasons.push("docs-only change — no test jobs run".into());
    }

    // Module-only: every non-doc changed file is compiled only into a
    // dual-build crate's loadable `.ko` (`ModuleOnlyMap`), so the kernel
    // image is byte-for-byte unaffected and only the touched modules' tests
    // run: `build-module` for the changed crates (`module_crates`), and the
    // kernel tests that load a changed crate's `.ko` fixture — that
    // fixture's own `modules/e2e/<name>` subsystems. Kernel-target clippy
    // is dropped: it lints the `builtin` contexts, which never compile a
    // module-only file, so its result cannot differ from main's. Never on
    // a full run — `!p.full` keeps push/nightly/manual, `ci-full`, infra
    // and hub changes on the whole matrix.
    let module_files = &code_files;
    let universe: BTreeSet<String> = tag_map.values().flatten().cloned().collect();
    // The kernel-test subsystems that load these crates' `.ko` fixtures. A
    // subsystem that selects no scanned test (a stale row) widens to all of
    // `modules/e2e`, so a fixture is never left untested.
    let fixture_tests = |of: &BTreeSet<String>| -> BTreeSet<String> {
        of.iter()
            .filter_map(|c| module_map.fixture_tests.get(c))
            .flatten()
            .map(|t| {
                if tag_selects_tests(t, &universe) {
                    t.clone()
                } else {
                    MODULE_E2E_TAG.to_string()
                }
            })
            .collect()
    };
    let fixture_subsystems = fixture_tests(&p.changed_crates);
    let fixture_changed = p
        .changed_crates
        .iter()
        .any(|c| module_map.fixture_tests.contains_key(c));
    p.module_only = !p.full
        && !p.docs_only
        && !module_files.is_empty()
        && module_files.iter().all(|f| module_map.covers(f))
        // A fixture change needs its `modules/e2e` tests; if the scanned
        // universe has none, fall through to the normal closure.
        && (!fixture_changed || tag_selects_tests(MODULE_E2E_TAG, &universe));
    if p.module_only {
        // Collapse a subsystem whose parent is also selected: the guest
        // prefix-matches, so the parent already runs it.
        let subsystems: BTreeSet<String> = fixture_subsystems
            .iter()
            .filter(|t| {
                !fixture_subsystems
                    .iter()
                    .any(|parent| *t != parent && t.starts_with(&format!("{parent}/")))
            })
            .cloned()
            .collect();
        p.reasons.push(format!(
            "module-only change ({}) — module tests only{}",
            p.changed_crates
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
            if fixture_changed {
                format!(
                    ", kernel-test narrowed to {}",
                    subsystems.iter().cloned().collect::<Vec<_>>().join(", ")
                )
            } else {
                String::new()
            }
        ));
        p.crates = p.changed_crates.clone();
        p.module_crates = p.changed_crates.clone();
        p.run_build_module = true;
        p.run_release_smoke = false;
        p.run_native_ring = false;
        p.run_firmware_boot = false;
        p.run_raspi4b = false;
        p.run_dt_boot_smoke = false;
        p.run_encrypted_root = false;
        p.run_absent_nvme = false;
        p.run_packaging = false;
        p.run_btrfs_host = false;
        p.clippy_crates.clear();
        p.run_clippy = false;
        p.run_uefi = false;
        p.run_large_memory = false;
        p.run_xapic = false;
        p.run_virtio_mmio = false;
        p.run_second_nic = false;
        p.run_user_mode = false;
        p.run_gpu_tests = false;
        p.run_boot_smoke = false;
        p.run_musl_demo = false;
        p.run_net_smoke = false;
        p.run_feature_matrix = false;
        p.run_host_tests = false;
        p.host_test_packages.clear();
        p.run_kernel_test = fixture_changed;
        p.subsystems = if fixture_changed {
            subsystems
        } else {
            BTreeSet::new()
        };
        return p;
    }

    // Packaging-only: every non-doc changed file is under `packaging/`,
    // so no crate changed and the kernel image is unaffected. Keep the
    // two jobs that exercise packaging — the `packaging` job (its
    // `!docs_only && !module_only` gate already lets it run) and
    // `boot-smoke`, whose steps run the packaging boot scripts against
    // the built image layout — and turn every other gate off. The
    // `packaging_only` output exists for the `ci.yml` follow-up that
    // skips `host-tests` / `build-module` too; they have no `run_*`
    // gate to clear from here. Never on a full run — `!p.full` keeps
    // push/nightly/manual, `ci-full` and infra changes on the whole
    // matrix, and any non-packaging non-doc file (a mixed diff) keeps
    // the normal closure gates below.
    p.packaging_only = !p.full
        && !p.docs_only
        && !module_files.is_empty()
        && module_files.iter().all(|f| is_packaging_path(f));
    if p.packaging_only {
        p.reasons
            .push("packaging-only change — packaging job + boot-smoke only".into());
        p.crates.clear();
        p.test_arches = p.clippy_arches.clone();
        p.run_build_module = false;
        p.module_crates.clear();
        p.run_native_ring = false;
        p.run_btrfs_host = false;
        p.clippy_crates.clear();
        p.host_clippy_crates.clear();
        p.run_clippy = false;
        p.run_uefi = false;
        p.run_large_memory = false;
        p.run_xapic = false;
        p.run_virtio_mmio = false;
        p.run_second_nic = false;
        p.run_user_mode = false;
        p.run_gpu_tests = false;
        p.run_boot_smoke = true;
        p.run_dt_boot_smoke = false;
        p.run_kernel_test = false;
        p.run_musl_demo = false;
        p.run_net_smoke = false;
        p.run_feature_matrix = false;
        p.run_host_tests = false;
        p.host_test_packages.clear();
        p.subsystems.clear();
        return p;
    }

    if p.full {
        p.run_host_tests = true;
        p.host_test_packages.clear();
        p.crates = crates.iter().map(|c| c.name.clone()).collect();
        p.run_boot_smoke = true;
        p.run_kernel_test = true;
        p.run_musl_demo = true;
        p.run_net_smoke = true;
        p.run_feature_matrix = true;
        return p;
    }
    p.crates = closure.clone();

    // Boot-based gates: only when a real kernel crate is in the closure
    // (frame links ~everything, so frame ∈ closure ⟺ a kernel crate
    // changed; cargo narf/doc-only changes never pull it in), or when a
    // build tool changed how the image is made.
    p.run_boot_smoke = has(KERNEL_BIN) || p.run_uefi || packaging || build_tools;
    // A driver built both ways is tested both ways: its own kernel tests run
    // the built-in copy, its `modules/e2e` ones load the `.ko`.
    let mut module_tests = fixture_tests(&near_modules);
    if changed_any(MODULE_SUPPORT_CRATES) {
        module_tests.insert(MODULE_E2E_TAG.into());
    }
    p.run_kernel_test =
        has(KERNEL_BIN) || has(VERIFICATION) || build_tools || !module_tests.is_empty();
    // The shard needs a kernel-test run to belong to.
    p.run_native_ring &= p.run_kernel_test;
    if build_tools {
        p.reasons
            .push("build-tool change — build gates on both arches and the frame tests".into());
    }

    // musl-demo: linux-compat userspace execution path, plus the C libc
    // dir (not a cargo member, so keyed by path).
    let libc_touched = changed_files.iter().any(|f| f.starts_with("narf-libc/"));
    p.run_musl_demo = changed_any(MUSL_CRATES) || libc_touched || embedded;

    // net-smoke: off-box networking path.
    p.run_net_smoke = changed_any(NET_CRATES);

    // feature-matrix: it checks `narf-userspace`, so only a manifest that
    // build resolves (its own or a dependency's) can change the result.
    p.run_feature_matrix = reverse_closure(&manifests, crates).contains("narf-userspace");

    // Test the changed crates and their direct dependents, then compact
    // equivalent prefixes. Fall back to the whole suite only if the byte
    // budget is exceeded. `narf-frame` depends on nearly every crate, so as
    // a dependent it contributes its composition tests (`frame`), and its
    // own full tag set only when it changed itself. Seed crates on the directory-narrow allowlist contribute only
    // their partition cell's tags when the change is confined to one
    // cell; every other crate selected here (dependents included, so
    // `narf-frame` and its composition tests always ride along)
    // contributes its full tag set. Narrowing only ever removes tags
    // from the selected set, and prefix collapse still requires the
    // whole universe under a prefix to be selected, so a narrowed
    // filter can never silently broaden.
    if p.run_kernel_test {
        let universe: BTreeSet<String> = tag_map.values().flatten().cloned().collect();
        // Leaf-driver narrowing: a change confined to mapped driver
        // directories runs only that driver's tests (+ frame). This
        // replaces the closure expansion for the subsystem filter only;
        // every other gate (boot-smoke, clippy, musl/net-smoke) still
        // uses the closure, unchanged.
        let mut tags: BTreeSet<String> = BTreeSet::new();
        if let Some(leaf_tags) = leaf_driver_tags(changed_files, leaf_map, &universe) {
            p.reasons.push(format!(
                "leaf-driver change — kernel-test narrowed to {}",
                leaf_tags.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
            tags = leaf_tags;
            for c in &facts.including_crates {
                tags.extend(tag_map.get(c).into_iter().flatten().cloned());
            }
        } else {
            for c in &near {
                if c == KERNEL_BIN && !p.changed_crates.contains(c) {
                    continue;
                }
                if p.changed_crates.contains(c) {
                    if let Some(narrowed) = narrowed_tags(c, changed_files, crates, dir_tag_map) {
                        tags.extend(narrowed);
                        continue;
                    }
                }
                if let Some(t) = tag_map.get(c) {
                    tags.extend(t.iter().cloned());
                }
            }
            if tag_selects_tests("frame", &universe) {
                tags.insert("frame".into());
            }
        }
        tags.extend(module_tests);
        // Some `drivers/gpu` tests live outside the GPU crate. The primary
        // groups never run that subtree, so the GPU job has to.
        p.run_gpu_tests |= tags
            .iter()
            .any(|t| t == GPU_TAG || t.starts_with(&format!("{GPU_TAG}/")));
        let collapsed = compact_tags(tags, &universe);
        let filter_bytes = collapsed.iter().map(|t| t.len() + 1).sum::<usize>();
        // L4 budget fallback (#3794): before dropping to the full
        // suite, broaden the filter to ancestor prefixes until it
        // fits. Running a superset of the affected tags is still
        // far cheaper than the whole suite, and broadening only
        // ever adds tests — coverage cannot shrink.
        let collapsed = if filter_bytes > MAX_SUBSYSTEM_FILTER_BYTES {
            match fit_filter_budget(&collapsed, &universe, MAX_SUBSYSTEM_FILTER_BYTES) {
                Some(fitted) => {
                    p.reasons.push(format!(
                        "subsystem filter {filter_bytes} bytes > budget {} — broadened to ancestor prefixes ({} bytes) instead of the full suite",
                        MAX_SUBSYSTEM_FILTER_BYTES,
                        fitted.iter().map(|t| t.len() + 1).sum::<usize>()
                    ));
                    fitted
                }
                None => collapsed,
            }
        } else {
            collapsed
        };
        let filter_bytes = collapsed.iter().map(|t| t.len() + 1).sum::<usize>();
        if filter_bytes > MAX_SUBSYSTEM_FILTER_BYTES {
            p.reasons.push(format!(
                "subsystem filter needs {} bytes > budget {} — running the full kernel-test suite",
                filter_bytes, MAX_SUBSYSTEM_FILTER_BYTES
            ));
            // The primary job runs the whole suite minus the GPU
            // exclusion in this case, so the GPU job must run or the
            // GPU group would silently drop out of this change's
            // coverage entirely.
            p.run_gpu_tests = true;
        } else {
            p.subsystems = collapsed;
        }
    }

    p
}

// Leave room for the rest of the kernel command line on both boot paths.
const MAX_SUBSYSTEM_FILTER_BYTES: usize = 1024;

/// Collapse a common prefix only if it admits no test outside the selected
/// set. A crate with 40 USB tags becomes `drivers/usb`, even when there is
/// no test registered at that exact parent. Never invent a broad `drivers`
/// filter that would also run unrelated drivers.
fn compact_tags(tags: BTreeSet<String>, universe: &BTreeSet<String>) -> BTreeSet<String> {
    // Selected when the tag or one of its `/` ancestors is in `tags`. Looked
    // up by prefix: scanning every pair took most of the planner's minute.
    let selected = |tag: &str| {
        tags.contains(tag)
            || tag
                .match_indices('/')
                .any(|(i, _)| tags.contains(&tag[..i]))
    };
    let mut compacted = BTreeSet::new();
    for tag in &tags {
        let mut chosen = tag.as_str();
        for (i, _) in tag.match_indices('/') {
            let prefix = &tag[..i];
            let subtree = format!("{prefix}/");
            if (!universe.contains(prefix) || selected(prefix))
                && universe
                    .range(subtree.clone()..)
                    .take_while(|t| t.starts_with(&subtree))
                    .all(|t| selected(t))
            {
                chosen = prefix;
                break;
            }
        }
        compacted.insert(chosen.to_string());
    }
    collapse_tags(compacted)
}

/// Broaden `collapsed` to ancestor prefixes until its rendered
/// size fits `budget`, or `None` when even top-level prefixes do
/// not fit (caller falls back to the full suite). Each step
/// merges the sibling group whose parent saves the most bytes,
/// breaking ties toward the parent that admits the fewest extra
/// universe tags, so broadening stays as narrow as the budget
/// allows. The result is always a superset of the input's
/// selected tests.
fn fit_filter_budget(
    collapsed: &BTreeSet<String>,
    universe: &BTreeSet<String>,
    budget: usize,
) -> Option<BTreeSet<String>> {
    let bytes = |tags: &BTreeSet<String>| tags.iter().map(|t| t.len() + 1).sum::<usize>();
    let mut tags = collapsed.clone();
    while bytes(&tags) > budget {
        let parents: BTreeSet<&str> = tags
            .iter()
            .filter_map(|t| t.rfind('/').map(|i| &t[..i]))
            .collect();
        let mut best: Option<(&str, usize, usize)> = None; // (parent, saving, extra)
        for parent in parents {
            let group: Vec<&String> = tags
                .iter()
                .filter(|t| t.as_str() == parent || t.starts_with(&format!("{parent}/")))
                .collect();
            if group.len() < 2 && group.first().is_some_and(|t| t.as_str() == parent) {
                continue;
            }
            let saving = group
                .iter()
                .map(|t| t.len() + 1)
                .sum::<usize>()
                .saturating_sub(parent.len() + 1);
            if saving == 0 {
                continue;
            }
            let extra = universe
                .iter()
                .filter(|t| {
                    (t.as_str() == parent || t.starts_with(&format!("{parent}/")))
                        && !tags
                            .iter()
                            .any(|s| t.as_str() == s || t.starts_with(&format!("{s}/")))
                })
                .count();
            let better = match best {
                None => true,
                Some((_, best_saving, best_extra)) => {
                    saving > best_saving || (saving == best_saving && extra < best_extra)
                }
            };
            if better {
                best = Some((parent, saving, extra));
            }
        }
        let (parent, _, _) = best?;
        let parent = parent.to_string();
        tags.retain(|t| !(t == &parent || t.starts_with(&format!("{parent}/"))));
        tags.insert(parent);
        tags = collapse_tags(tags);
    }
    Some(tags)
}

fn embedded_input(path: &str) -> bool {
    [
        "user-runtime/",
        "narf-libc/",
        "userspace/init/",
        "userspace/shell/",
        "userspace/testbin/",
        "userspace/getty/",
        "userspace/login-core/",
        "userspace/coreutils/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

// ---------------------------------------------------------------------------
// I/O layer: git, cargo metadata, source scan, and output.
// ---------------------------------------------------------------------------

/// Load the workspace crate graph via `cargo metadata --no-deps`.
fn load_metadata(root: &Path) -> Result<serde_json::Value> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--format-version=1", "--no-deps"])
        .current_dir(root)
        .output()
        .context("failed to run `cargo metadata`")?;
    if !out.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    serde_json::from_slice(&out.stdout).context("parsing cargo metadata JSON")
}

fn workspace_crates(json: &serde_json::Value) -> Result<Vec<CrateInfo>> {
    let ws_root = json
        .get("workspace_root")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let members: BTreeSet<String> = json
        .get("workspace_members")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut crates = Vec::new();
    for pkg in json
        .get("packages")
        .and_then(|v| v.as_array())
        .context("cargo metadata: no packages array")?
    {
        let id = pkg.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        if !members.is_empty() && !members.contains(id) {
            continue;
        }
        let name = pkg
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let manifest = pkg
            .get("manifest_path")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        // Directory relative to the workspace root, no trailing slash.
        let dir = Path::new(manifest)
            .parent()
            .context("manifest parent")?
            .strip_prefix(&ws_root)
            .context("workspace member outside root")?
            .to_str()
            .context("non-UTF-8 crate directory")?
            .to_string();
        let deps = pkg
            .get("dependencies")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter(|d| d.get("path").and_then(|p| p.as_str()).is_some())
                    .filter_map(|d| d.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        crates.push(CrateInfo { name, dir, deps });
    }
    Ok(crates)
}

/// The commit a diff starts from: `base` itself for a push, else the
/// merge-base with `head`.
fn diff_base(root: &Path, base: &str, head: &str, event: &str) -> Result<String> {
    Ok(if event == "push" {
        base.to_string()
    } else {
        let mb = Command::new("git")
            .args(["merge-base", base, head])
            .current_dir(root)
            .output()
            .context("git merge-base")?;
        if !mb.status.success() {
            bail!(
                "git merge-base failed: {}",
                String::from_utf8_lossy(&mb.stderr)
            );
        }
        String::from_utf8_lossy(&mb.stdout).trim().to_string()
    })
}

/// Read what [`DiffFacts`] records from both sides of the diff. Any git or
/// parse failure is an error, and the caller then runs the full matrix.
fn diff_facts(root: &Path, from: &str, head: &str, files: &[String]) -> Result<DiffFacts> {
    let mut facts = DiffFacts::default();
    if files.is_empty() {
        return Ok(facts);
    }
    let mut mentions = |words: &[&str], out: fn(&mut DiffFacts) -> &mut BTreeSet<String>| {
        for (rev, new_side) in [(from, false), (head, true)] {
            let mut cmd = Command::new("git");
            cmd.args(["grep", "-l", "-a", "-z", "-F"]).current_dir(root);
            for word in words {
                cmd.args(["-e", word]);
            }
            let found = cmd.args([rev, "--"]).args(files).output()?;
            // Exit status 1 is "no match"; anything above is a failure.
            if found.status.code().is_none_or(|c| c > 1) {
                bail!("git grep: {}", String::from_utf8_lossy(&found.stderr));
            }
            let prefix = format!("{rev}:");
            for file in String::from_utf8_lossy(&found.stdout)
                .split('\0')
                .filter_map(|l| l.strip_prefix(&prefix))
            {
                if changes_item_naming(root, (from, head), file, new_side, words)? {
                    out(&mut facts).insert(file.to_string());
                }
            }
        }
        anyhow::Ok(())
    };
    mentions(ARCH_WORDS, |f| &mut f.arch_conditional_files)?;
    mentions(&["native-ring"], |f| &mut f.native_ring_files)?;
    if files.iter().any(|f| f == "Cargo.lock") {
        let external = |rev: &str| -> Result<BTreeSet<String>> {
            let out = Command::new("git")
                .args(["show", &format!("{rev}:Cargo.lock")])
                .current_dir(root)
                .output()?;
            if !out.status.success() {
                bail!("git show: {}", String::from_utf8_lossy(&out.stderr));
            }
            external_packages(&String::from_utf8_lossy(&out.stdout))
        };
        facts.lock_is_workspace_only = external(from)? == external(head)?;
    }
    Ok(facts)
}

/// Whether the diff changes a line of an item that names one of `words`, on the old
/// (`from`) or new (`head`) side. A big file has one such item for a hundred
/// that do not care, so the file alone says little. Anything but Rust source
/// that tokenizes counts as a whole.
fn changes_item_naming(
    root: &Path,
    (from, head): (&str, &str),
    file: &str,
    new_side: bool,
    words: &[&str],
) -> Result<bool> {
    if !file.ends_with(".rs") {
        return Ok(true);
    }
    let git = |args: &[&str]| -> Result<String> {
        let out = Command::new("git").args(args).current_dir(root).output()?;
        if !out.status.success() {
            bail!("git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let rev = if new_side { head } else { from };
    let Ok(tokens) = git(&["show", &format!("{rev}:{file}")])?.parse() else {
        return Ok(true);
    };
    let items = arch_items(tokens, words);
    let range = format!("{from}..{head}");
    let mut args = vec![
        "diff",
        "--text",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
    ];
    args.extend([
        "--no-renames",
        "--inter-hunk-context=0",
        "-U0",
        &range,
        "--",
    ]);
    args.push(file);
    let diff = git(&args)?;
    // The marks of a block comment belong to no item, but decide which items
    // there are.
    if diff
        .lines()
        .any(|l| l.starts_with(['+', '-']) && (l.contains("/*") || l.contains("*/")))
    {
        return Ok(true);
    }
    let (lines, uneven) = changed_lines(&diff, new_side)?;
    // Code that leaves an x86_64-only item may now build on aarch64, and
    // code that enters one no longer does. New code there says nothing, so
    // the second needs lines that went away somewhere.
    let moved = !new_side || !changed_lines(&diff, false)?.1.is_empty();
    let touches = |lines: &[Lines], items: &[Lines]| {
        lines
            .iter()
            .any(|(a, b)| items.iter().any(|(start, end)| a <= end && start <= b))
    };
    Ok(touches(&lines, &items.lines) || (moved && touches(&uneven, &items.x86_only)))
}

/// First and last line of something.
type Lines = (usize, usize);

/// The line ranges a `-U0` diff changes on one side, and those of them with
/// fewer lines on the other side: a move often leaves a comment behind.
fn changed_lines(diff: &str, new_side: bool) -> Result<(Vec<Lines>, Vec<Lines>)> {
    let mut out = (Vec::new(), Vec::new());
    for line in diff.lines().filter(|l| l.starts_with("@@ ")) {
        let side = |mark: char| -> Result<(usize, usize)> {
            let side = line
                .split(' ')
                .skip(1)
                .take(2)
                .find_map(|part| part.strip_prefix(mark))
                .with_context(|| format!("hunk header `{line}`"))?;
            let (start, count) = side.split_once(',').unwrap_or((side, "1"));
            Ok((start.parse()?, count.parse()?))
        };
        let (old, new) = (side('-')?, side('+')?);
        let ((start, count), (_, other)) = if new_side { (new, old) } else { (old, new) };
        if count > 0 {
            let lines = (start, start + count - 1);
            out.0.push(lines);
            if other < count {
                out.1.push(lines);
            }
        }
    }
    Ok(out)
}

/// What [`items_naming`] finds in a file.
#[derive(Default)]
struct NamingItems {
    /// The items that name one of the words.
    lines: Vec<Lines>,
    /// The names those items define or import.
    defined: BTreeSet<String>,
    /// The names in code behind an attribute that asks for one of the words
    /// (for [`ARCH_WORDS`]: that can hold on aarch64), beside a `DtMatch` or
    /// in a devicetree probe.
    used: BTreeSet<String>,
    /// The items that only x86_64 compiles.
    x86_only: Vec<Lines>,
}

/// [`items_naming`], and the items one step away in the same file. For
/// [`ARCH_WORDS`] those that name such an item: `if addr < USER_VA_LIMIT`
/// says nothing about an architecture, but means something else on each when
/// the constant has two definitions. And those that define what gated code
/// uses: no other boot may run a helper that only aarch64 code calls.
fn arch_items(tokens: proc_macro2::TokenStream, words: &[&str]) -> NamingItems {
    let arch = words.contains(&"target_arch");
    let mut items = NamingItems::default();
    items_naming(tokens.clone(), &Words::Part(words), &mut items);
    let mut near = NamingItems::default();
    if arch && !items.defined.is_empty() {
        items_naming(tokens.clone(), &Words::Whole(&items.defined), &mut near);
    }
    if !items.used.is_empty() {
        items_naming(tokens, &Words::Defined(&items.used, arch), &mut near);
    }
    items.lines.append(&mut near.lines);
    items.lines.sort_unstable();
    items.lines.dedup();
    items
}

/// The words [`items_naming`] looks for.
enum Words<'a> {
    /// Also inside longer names and literals.
    Part(&'a [&'a str]),
    /// As an identifier of its own.
    Whole(&'a BTreeSet<String>),
    /// As a name that the item defines, and whether this is about aarch64.
    Defined(&'a BTreeSet<String>, bool),
}

impl Words<'_> {
    fn named_by(&self, token: &proc_macro2::TokenTree) -> bool {
        use proc_macro2::TokenTree;
        match (token, self) {
            (TokenTree::Group(g), _) => g.stream().into_iter().any(|t| self.named_by(&t)),
            (TokenTree::Ident(_) | TokenTree::Literal(_), Words::Part(words)) => {
                let text = token.to_string();
                words.iter().any(|w| text.contains(w))
            }
            (TokenTree::Ident(id), Words::Whole(names)) => names.contains(&id.to_string()),
            _ => false,
        }
    }

    fn named_in(&self, item: &[proc_macro2::TokenTree]) -> bool {
        if let Words::Defined(names, _) = self {
            let mut defined = BTreeSet::new();
            defined_names(item, &mut defined);
            return !defined.is_disjoint(names);
        }
        item.iter().any(|t| self.named_by(t))
    }

    /// Whether the question is what an aarch64 boot could show.
    fn about_arch(&self) -> bool {
        match self {
            Words::Part(words) => words.contains(&"target_arch"),
            Words::Whole(_) => true,
            Words::Defined(_, arch) => *arch,
        }
    }
}

/// Whether the text of an attribute has a `target_arch` condition that can
/// hold on aarch64: it is named, or something is negated.
fn may_hold_on_aarch64(attr: &str) -> bool {
    attr.contains("target_arch") && (attr.contains("aarch64") || attr.contains("not"))
}

/// Every identifier in a token.
fn all_idents(token: &proc_macro2::TokenTree, out: &mut BTreeSet<String>) {
    use proc_macro2::TokenTree;
    match token {
        TokenTree::Group(g) => g.stream().into_iter().for_each(|t| all_idents(&t, out)),
        TokenTree::Ident(id) => {
            out.insert(id.to_string());
        }
        _ => {}
    }
}

/// The names in the statements, arms and values at any depth that have an
/// attribute which `gate` matches, or that a `cfg!` with one of `words`
/// decides about. For the latter both branches count.
fn names_under_gates(
    tokens: &[proc_macro2::TokenTree],
    words: &Words<'_>,
    gate: &dyn Fn(&proc_macro2::TokenTree) -> bool,
    out: &mut BTreeSet<String>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let punct =
        |t: Option<&TokenTree>, c: char| matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c);
    for (i, token) in tokens.iter().enumerate() {
        if let TokenTree::Group(g) = token {
            let inner: Vec<TokenTree> = g.stream().into_iter().collect();
            names_under_gates(&inner, words, gate, out);
            continue;
        }
        let start = match (tokens.get(i + 1), tokens.get(i + 2)) {
            (Some(attr @ TokenTree::Group(_)), _) if punct(Some(token), '#') && gate(attr) => i + 2,
            (bang, Some(cfg @ TokenTree::Group(_)))
                if punct(bang, '!')
                    && matches!(token, TokenTree::Ident(id) if id == "cfg")
                    && words.named_by(cfg) =>
            {
                i + 3
            }
            _ => continue,
        };
        // A `let` ends at its `;`, whatever commas its type has.
        let is_let = matches!(tokens.get(start), Some(TokenTree::Ident(id)) if id == "let");
        for (j, gated) in tokens.iter().enumerate().skip(start) {
            all_idents(gated, out);
            let next = tokens.get(j + 1);
            let goes_on = is_let
                || matches!(next, Some(TokenTree::Ident(id)) if id == "else")
                || ['.', '?'].iter().any(|c| punct(next, *c));
            let brace = matches!(gated, TokenTree::Group(g) if g.delimiter() == Delimiter::Brace);
            if punct(Some(gated), ';')
                || (punct(Some(gated), ',') && !is_let)
                || (brace && !goes_on)
            {
                break;
            }
        }
    }
}

/// Whether a `*` is among the tokens or inside their groups.
fn has_star(tokens: &[proc_macro2::TokenTree]) -> bool {
    use proc_macro2::TokenTree;
    tokens.iter().any(|t| match t {
        TokenTree::Punct(p) => p.as_char() == '*',
        TokenTree::Group(g) => has_star(&g.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

/// The name after the defining keyword at `i`, if there is one.
fn name_defined_at(tokens: &[proc_macro2::TokenTree], i: usize) -> Option<String> {
    use proc_macro2::TokenTree;
    const DEFINE: &[&str] = &[
        "fn", "const", "static", "type", "struct", "enum", "union", "trait", "mod",
    ];
    let Some(TokenTree::Ident(word)) = tokens.get(i) else {
        return None;
    };
    if !DEFINE.contains(&word.to_string().as_str()) {
        return None;
    }
    let name = match tokens.get(i + 1) {
        Some(TokenTree::Ident(id)) if id == "mut" => tokens.get(i + 2),
        other => other,
    };
    match name {
        // `const fn`, `const unsafe extern "C" fn`.
        Some(TokenTree::Ident(id))
            if ["fn", "unsafe", "extern", "async"].iter().any(|k| id == k) =>
        {
            None
        }
        Some(TokenTree::Ident(id)) => Some(id.to_string()),
        _ => None,
    }
}

/// The names an item defines, or imports under. An `impl`, an `extern` block
/// and a macro call have none of their own, so what is defined inside counts.
fn defined_names(item: &[proc_macro2::TokenTree], out: &mut BTreeSet<String>) {
    use proc_macro2::TokenTree;
    let mut item = item;
    while let [TokenTree::Punct(p), _, rest @ ..] = item {
        if p.as_char() != '#' {
            break;
        }
        item = rest;
    }
    for (i, token) in item.iter().enumerate() {
        if !matches!(token, TokenTree::Ident(_)) {
            continue;
        }
        match token.to_string().as_str() {
            "use" => {
                imported_names(&item[i + 1..], out);
                return;
            }
            "macro_rules" => {
                if let Some(TokenTree::Ident(id)) = item.get(i + 2) {
                    out.insert(id.to_string());
                }
                return;
            }
            "impl" => break,
            _ => {
                if let Some(name) = name_defined_at(item, i) {
                    // `const _: () = assert!(..)` defines nothing.
                    if name != "_" {
                        out.insert(name);
                    }
                    return;
                }
            }
        }
    }
    for token in item {
        if let TokenTree::Group(g) = token {
            names_defined_inside(&g.stream().into_iter().collect::<Vec<_>>(), out);
        }
    }
}

/// The names behind the defining keywords at any depth.
fn names_defined_inside(tokens: &[proc_macro2::TokenTree], out: &mut BTreeSet<String>) {
    for (i, token) in tokens.iter().enumerate() {
        if let proc_macro2::TokenTree::Group(g) = token {
            names_defined_inside(&g.stream().into_iter().collect::<Vec<_>>(), out);
        } else if let Some(name) = name_defined_at(tokens, i).filter(|n| n != "_") {
            out.insert(name);
        }
    }
}

/// The last segments of the paths in a `use`.
fn imported_names(tokens: &[proc_macro2::TokenTree], out: &mut BTreeSet<String>) {
    use proc_macro2::TokenTree;
    for (i, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Group(g) => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                imported_names(&inner, out);
                // `a::{self}` imports `a`; `self as b` was counted as `b`.
                let own = inner.iter().enumerate().any(|(j, t)| {
                    matches!(t, TokenTree::Ident(id) if id == "self")
                        && !matches!(inner.get(j + 1), Some(TokenTree::Ident(_)))
                });
                let parent = i.checked_sub(3).and_then(|j| tokens.get(j));
                if let (true, Some(TokenTree::Ident(id))) = (own, parent) {
                    out.insert(id.to_string());
                }
            }
            TokenTree::Ident(id) => {
                let last = matches!(tokens.get(i + 1), None | Some(TokenTree::Punct(_)))
                    && !matches!(tokens.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':');
                if last && !["self", "_"].iter().any(|k| id == k) {
                    out.insert(id.to_string());
                }
            }
            _ => {}
        }
    }
}

/// Whether an `=` in the item is part of its header, as in
/// `fn f() -> impl Future<Output = T> {`, and does not start a value.
fn eq_is_in_header(item: &[proc_macro2::TokenTree]) -> bool {
    use proc_macro2::TokenTree;
    item.iter()
        .enumerate()
        .find_map(|(i, token)| {
            let TokenTree::Ident(id) = token else {
                return None;
            };
            match id.to_string().as_str() {
                "fn" | "impl" | "trait" | "struct" | "enum" | "union" => Some(true),
                // `const fn`, `const unsafe extern "C" fn`.
                "const"
                    if matches!(item.get(i + 1), Some(TokenTree::Ident(next))
                    if ["fn", "unsafe", "extern", "async"].iter().any(|k| next == k)) =>
                {
                    None
                }
                "const" | "static" | "type" | "let" | "use" => Some(false),
                _ => None,
            }
        })
        .unwrap_or(false)
}

/// Collect the line ranges of the items that name one of `words`, attributes
/// included. A module, `impl` or `trait` whose own header does not name it is
/// judged member by member. Where an item's end is unclear the range runs on
/// into the next one, never short.
///
/// For [`ARCH_WORDS`] the question is what an aarch64 boot could show, so an
/// item that only x86_64 compiles contributes just its edges: the gate, down
/// to the line that says what is gated, and the last line. Moving either
/// changes what aarch64 compiles.
fn items_naming(tokens: proc_macro2::TokenStream, words: &Words<'_>, out: &mut NamingItems) {
    use proc_macro2::{Delimiter, TokenTree};
    let punct =
        |t: Option<&TokenTree>, c: char| matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c);
    let x86_only = |t: &TokenTree| {
        words.about_arch()
            && matches!(t, TokenTree::Group(g) if attr_implies(g, "target_arch", "x86_64"))
    };
    let lines = |a: &TokenTree, b: &TokenTree| (a.span().start().line, b.span().end().line);
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut start = 0;
    for (i, token) in tokens.iter().enumerate() {
        let item = &tokens[start..=i];
        // `#![cfg(..)]` holds for everything around it.
        if item.len() == 3 && punct(item.first(), '#') && punct(item.get(1), '!') {
            if x86_only(token) {
                out.lines.push(lines(token, token));
                return;
            }
            if words.named_by(token) {
                out.lines.push((1, usize::MAX));
            }
            start = i + 1;
            continue;
        }
        let body = match token {
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => Some(g),
            _ => None,
        };
        // A brace ends an item, except in a value (`static A: T = T { .. };`),
        // before an `else` and as a const generic argument.
        let goes_on = matches!(tokens.get(i + 1), Some(TokenTree::Ident(id)) if id == "else")
            || [',', '>', '.', '?']
                .iter()
                .any(|c| punct(tokens.get(i + 1), *c));
        let ends = i + 1 == tokens.len()
            || punct(Some(token), ';')
            || (body.is_some()
                && !goes_on
                && (eq_is_in_header(item) || !item.iter().any(|t| punct(Some(t), '='))));
        if !ends {
            continue;
        }
        start = i + 1;
        // Outer attributes come first, as `#` and `[..]` pairs. A brace before
        // the last token, or a match arm's arrow, may mean the range ran on
        // past what they gate.
        let gate = item
            .chunks(2)
            .take_while(|pair| punct(pair.first(), '#'))
            .find_map(|pair| pair.get(1).filter(|t| x86_only(t)));
        let one = !item[..item.len() - 1]
            .iter()
            .any(|t| matches!(t, TokenTree::Group(g) if g.delimiter() == Delimiter::Brace))
            && !item
                .windows(2)
                .any(|w| punct(w.first(), '=') && punct(w.get(1), '>'));
        if let (Some(gate), true) = (gate, one) {
            let gated = item
                .chunks(2)
                .find(|pair| !punct(pair.first(), '#'))
                .and_then(|pair| pair.first());
            let (first, header) = lines(gate, gated.unwrap_or(token));
            out.lines.push((first, header));
            let end = token.span().end().line;
            if end > header {
                out.lines.push((end, end));
            }
            out.x86_only.push(lines(gate, token));
            continue;
        }
        let keyword = |k: &str| {
            item.iter()
                .any(|t| matches!(t, TokenTree::Ident(id) if id == k))
        };
        let container = !keyword("fn")
            && !punct(item.get(item.len().wrapping_sub(2)), '!')
            && ["mod", "impl", "trait"].iter().any(|k| keyword(k));
        // Code that names a module uses something in it, and that counts.
        let judged_whole = words.named_in(&item[..item.len() - 1])
            && (keyword("trait") || !matches!(words, Words::Defined(..)));
        match body {
            Some(g) if container && !judged_whole => {
                items_naming(g.stream(), words, out);
            }
            _ if words.named_in(item) => {
                out.lines.push(lines(&item[0], token));
                let mut own = BTreeSet::new();
                defined_names(item, &mut own);
                if let Words::Part(parts) = words {
                    let gate = |t: &TokenTree| {
                        if words.about_arch() {
                            may_hold_on_aarch64(&t.to_string())
                        } else {
                            words.named_by(t)
                        }
                    };
                    let gated = item
                        .chunks(2)
                        .take_while(|pair| punct(pair.first(), '#'))
                        .filter_map(|pair| pair.get(1))
                        .any(gate);
                    let mut names = BTreeSet::new();
                    item.iter().for_each(|t| all_idents(t, &mut names));
                    if gated
                        || (words.about_arch() && names.contains("DtMatch"))
                        || own.iter().any(|n| parts.iter().any(|w| n.contains(w)))
                    {
                        out.used.append(&mut names);
                    } else {
                        names_under_gates(item, words, &gate, &mut out.used);
                    }
                }
                out.defined.append(&mut own);
                // Any name in the file may come from a glob import.
                if words.about_arch() && keyword("use") && has_star(item) {
                    out.lines.push((1, usize::MAX));
                }
            }
            _ => {}
        }
    }
}

/// Add what the source tree says about the changed files: which crates
/// compile them from outside ([`DiffFacts::including_crates`]), and which of
/// them are only declared for some architectures.
fn source_facts(
    root: &Path,
    crates: &[CrateInfo],
    files: &[String],
    facts: &mut DiffFacts,
) -> Result<()> {
    for file in workspace_rs_files(root)? {
        let text =
            std::fs::read_to_string(root.join(&file)).with_context(|| format!("read {file}"))?;
        let arch = text.contains("target_arch");
        let ring = text.contains("native-ring");
        if !arch && !ring && !text.contains("path") && !text.contains("include") {
            continue;
        }
        let Ok(tokens) = text.parse::<proc_macro2::TokenStream>() else {
            continue;
        };
        let (dir, name) = file.rsplit_once('/').unwrap_or(("", &file));
        let stem_dir = file.strip_suffix(".rs").unwrap_or(&file);
        let mod_dir = match name {
            "lib.rs" | "main.rs" | "mod.rs" => dir,
            _ => stem_dir,
        };
        // The changed files behind the `mod` lines whose attributes match.
        let behind = |gate: &dyn Fn(&str) -> bool| {
            let mut gated = Vec::new();
            gated_mods(tokens.clone(), gate, &mut gated);
            let mut out = BTreeSet::new();
            for target in gated {
                let paths = match target {
                    // An `include!`d file declares its modules beside itself.
                    GatedMod::Named(m) => vec![
                        format!("{mod_dir}/{m}.rs"),
                        format!("{mod_dir}/{m}/"),
                        format!("{dir}/{m}.rs"),
                        format!("{dir}/{m}/"),
                    ],
                    GatedMod::At(p) => normalize_rel(&format!("{dir}/{p}"))
                        .map(|p| vec![format!("{}/", p.trim_end_matches(".rs")), p])
                        .unwrap_or_default(),
                };
                out.extend(
                    files
                        .iter()
                        .filter(|f| {
                            paths
                                .iter()
                                .any(|p| *f == p || (p.ends_with('/') && f.starts_with(p.as_str())))
                        })
                        .cloned(),
                );
            }
            out
        };
        if arch {
            facts
                .arch_conditional_files
                .extend(behind(&may_hold_on_aarch64));
        }
        if ring {
            facts
                .native_ring_files
                .extend(behind(&|a| a.contains("native-ring")));
        }
        let mut refs = Vec::new();
        source_file_refs(tokens, &mut refs);
        let owner = file_to_crate(&file, crates);
        for r in refs {
            for base in [dir, stem_dir] {
                let Some(target) = normalize_rel(&format!("{base}/{r}")) else {
                    continue;
                };
                if !files.contains(&target) || file_to_crate(&target, crates) == owner {
                    continue;
                }
                facts.including_crates.extend(owner.map(String::from));
            }
        }
    }
    Ok(())
}

/// A file-backed `mod` with a condition on it.
enum GatedMod {
    Named(String),
    /// Relocated by `#[path]`.
    At(String),
}

/// Collect the `mod x;` declarations with an attribute that `gate` matches.
fn gated_mods(
    tokens: proc_macro2::TokenStream,
    gate: &dyn Fn(&str) -> bool,
    out: &mut Vec<GatedMod>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut attrs: Vec<proc_macro2::TokenStream> = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Punct(p) if p.as_char() == '#' => {}
            TokenTree::Group(g)
                if g.delimiter() == Delimiter::Bracket
                    && matches!(tokens.get(i.wrapping_sub(1)), Some(TokenTree::Punct(p)) if p.as_char() == '#') =>
            {
                attrs.push(g.stream());
            }
            // Visibility between the attributes and `mod`.
            TokenTree::Ident(id) if id == "pub" => {}
            TokenTree::Group(g) if g.delimiter() == Delimiter::Parenthesis => {
                gated_mods(g.stream(), gate, out);
            }
            TokenTree::Ident(id) if id == "mod" => {
                let (Some(TokenTree::Ident(name)), Some(TokenTree::Punct(end))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                else {
                    attrs.clear();
                    continue;
                };
                let gated = attrs.iter().any(|a| gate(&a.to_string()));
                if gated && end.as_char() == ';' {
                    let mut paths = Vec::new();
                    for a in &attrs {
                        let whole: proc_macro2::TokenStream = [
                            TokenTree::Punct(proc_macro2::Punct::new(
                                '#',
                                proc_macro2::Spacing::Alone,
                            )),
                            TokenTree::Group(proc_macro2::Group::new(
                                Delimiter::Bracket,
                                a.clone(),
                            )),
                        ]
                        .into_iter()
                        .collect();
                        source_file_refs(whole, &mut paths);
                    }
                    if paths.is_empty() {
                        let name = name.to_string();
                        let name = name.strip_prefix("r#").unwrap_or(&name);
                        out.push(GatedMod::Named(name.to_string()));
                    }
                    out.extend(paths.into_iter().map(GatedMod::At));
                }
                attrs.clear();
            }
            TokenTree::Group(g) => {
                gated_mods(g.stream(), gate, out);
                attrs.clear();
            }
            _ => attrs.clear(),
        }
    }
}

/// Every external package in a lockfile, as its full entry (version, source,
/// checksum and dependencies). Workspace members have no `source`.
fn external_packages(lock: &str) -> Result<BTreeSet<String>> {
    let lock: toml::Value = toml::from_str(lock).context("parsing Cargo.lock")?;
    Ok(lock
        .get("package")
        .and_then(|p| p.as_array())
        .context("Cargo.lock has no packages")?
        .iter()
        .filter(|p| p.get("source").is_some())
        .map(|p| p.to_string())
        .collect())
}

/// The files that differ between `from` and `head`.
fn git_changed_files(root: &Path, from: &str, head: &str) -> Result<Vec<String>> {
    let range = format!("{from}..{head}");
    let out = Command::new("git")
        .args(["diff", "--no-renames", "--name-only", "-z", &range])
        .current_dir(root)
        .output()
        .context("git diff --name-only")?;
    if !out.status.success() {
        bail!("git diff failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

/// Scan the tree for `kernel_test_in!("<tag>", …)` (and `kernel_test!` ⇒
/// `verification`) and attribute each tag to its owning crate. This is the
/// zero-maintenance crate→subsystem map: it reads the same call sites the
/// kernel test registry does. Also returns, per crate, the tags in each
/// subdirectory's subtree (keyed by the directory relative to the crate
/// dir, crate root excluded) for `DIR_NARROW_CRATES` narrowing.
fn scan_test_tags(
    root: &Path,
    crates: &[CrateInfo],
) -> Result<(
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
)> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut dir_map: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for c in crates {
        let dir = root.join(&c.dir);
        let mut crate_dirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let tags = collect_tags_in_dir(&dir, crates, &c.dir, "", &mut crate_dirs)?;
        if !tags.is_empty() {
            map.entry(c.name.clone()).or_default().extend(tags);
        }
        if !crate_dirs.is_empty() {
            dir_map.insert(c.name.clone(), crate_dirs);
        }
    }
    Ok((map, dir_map))
}

/// Walk `.rs` files under `dir`, but do not descend into a nested crate's
/// directory (those tags belong to the nested crate, matched separately).
/// Returns the tags in this directory's subtree and records every visited
/// subdirectory's subtree set in `dir_out` (keyed by the directory
/// relative to the crate dir).
fn collect_tags_in_dir(
    dir: &Path,
    crates: &[CrateInfo],
    owner_dir: &str,
    rel: &str,
    dir_out: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<BTreeSet<String>> {
    let mut local: BTreeSet<String> = BTreeSet::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("scan {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            // Do not descend into a nested crate's directory — its tags
            // belong to that crate and are collected on its own pass.
            if is_other_crate_dir(&path, crates, owner_dir) {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let sub_rel = if rel.is_empty() {
                name.to_string()
            } else {
                format!("{rel}/{name}")
            };
            let sub = collect_tags_in_dir(&path, crates, owner_dir, &sub_rel, dir_out)?;
            dir_out.insert(sub_rel, sub.clone());
            local.extend(sub);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = std::fs::read_to_string(&path)?;
            extract_tags(&text, &mut local).with_context(|| format!("scan {}", path.display()))?;
        }
    }
    Ok(local)
}

/// True if `path` is the root directory of a workspace crate other than the
/// one whose dir is `owner_dir` (so recursion stops at nested-crate roots).
fn is_other_crate_dir(path: &Path, crates: &[CrateInfo], owner_dir: &str) -> bool {
    crates
        .iter()
        .any(|c| c.dir != owner_dir && path.ends_with(&c.dir) && path.join("Cargo.toml").is_file())
}

/// Scan Rust tokens, including registrations nested in macro bodies. Comments
/// and string literals are opaque; raw strings and every macro delimiter work.
fn extract_tags(text: &str, out: &mut BTreeSet<String>) -> Result<()> {
    use proc_macro2::{TokenStream, TokenTree};
    fn visit(tokens: TokenStream, out: &mut BTreeSet<String>) -> Result<()> {
        let tokens: Vec<_> = tokens.into_iter().collect();
        for (i, token) in tokens.iter().enumerate() {
            if let TokenTree::Ident(name) = token {
                if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(args))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                {
                    if bang.as_char() == '!' {
                        if name == "kernel_test" {
                            out.insert("verification".into());
                        } else if name == "kernel_test_in" {
                            if let Some(TokenTree::Literal(literal)) =
                                args.stream().into_iter().next()
                            {
                                let literal = literal.to_string();
                                let tag: String = if literal.starts_with('r') {
                                    let start = literal.find('"').context("raw tag start")? + 1;
                                    let end = literal.rfind('"').context("raw tag end")?;
                                    literal[start..end].into()
                                } else {
                                    serde_json::from_str(&literal)
                                        .context("kernel-test tag literal")?
                                };
                                crate::dev::validate_test_subsystems(&tag)?;
                                out.insert(tag);
                            }
                        }
                    }
                }
            }
            if let TokenTree::Group(group) = token {
                visit(group.stream(), out)?;
            }
        }
        Ok(())
    }
    let tokens = text
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid Rust source: {e}"))?;
    visit(tokens, out)
}

/// One schema for human-readable JSON and Actions outputs.
fn plan_value(p: &Plan) -> serde_json::Value {
    serde_json::json!({
        "full": p.full, "docs_only": p.docs_only, "module_only": p.module_only,
        "packaging_only": p.packaging_only,
        "module_crates": p.module_crates,
        "reasons": p.reasons, "jobs": p.jobs(),
        "crates": p.crates, "changed_crates": p.changed_crates,
        "clippy_crates": p.clippy_crates, "host_clippy_crates": p.host_clippy_crates,
        "host_test_packages": p.host_test_packages, "run_host_tests": p.run_host_tests,
        "subsystems": p.subsystems, "clippy_arches": p.clippy_arches,
        "run_clippy": p.run_clippy, "run_boot_smoke": p.run_boot_smoke,
        "run_kernel_test": p.run_kernel_test, "run_musl_demo": p.run_musl_demo,
        "run_net_smoke": p.run_net_smoke, "run_feature_matrix": p.run_feature_matrix,
        "run_uefi": p.run_uefi, "run_large_memory": p.run_large_memory,
        "run_xapic": p.run_xapic, "run_virtio_mmio": p.run_virtio_mmio,
        "run_second_nic": p.run_second_nic,
        "run_user_mode": p.run_user_mode, "run_gpu_tests": p.run_gpu_tests,
        "test_arches": p.test_arches, "run_firmware_boot": p.run_firmware_boot,
        "run_raspi4b": p.run_raspi4b,
        "run_dt_boot_smoke": p.run_dt_boot_smoke,
        "run_encrypted_root": p.run_encrypted_root,
        "run_absent_nvme": p.run_absent_nvme,
        "run_release_smoke": p.run_release_smoke,
        "run_build_module": p.run_build_module,
        "run_native_ring": p.run_native_ring, "run_btrfs_host": p.run_btrfs_host,
        "run_packaging": p.run_packaging,
    })
}

fn plan_to_json(p: &Plan) -> String {
    serde_json::to_string_pretty(&plan_value(p)).expect("serializable plan")
}

fn plan_to_github(p: &Plan) -> String {
    let mut fields = plan_value(p);
    fields["subsystems"] = p
        .subsystems
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join(",")
        .into();
    fields["jobs"] = p.jobs().join(" ").into();
    fields["host_test_packages"] = p
        .host_test_packages
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join(",")
        .into();
    fields
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}={}\n",
                v.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string())
            )
        })
        .collect()
}

/// Every kernel-test `.ko` fixture crate with the subsystems whose smokes
/// load it (`crate::dev::driver_module_fixture_tests`).
fn shipped_fixture_tests() -> BTreeMap<String, BTreeSet<String>> {
    crate::dev::kernel_test_driver_module_fixtures()
        .map(|package| {
            let tests = crate::dev::driver_module_fixture_tests(package)
                .iter()
                .map(|t| t.to_string())
                .collect();
            (package.to_string(), tests)
        })
        .collect()
}

/// `cargo narf ci affected` entry point.
pub fn affected_cmd(args: &AffectedArgs, root: &Path) -> Result<()> {
    let metadata = load_metadata(root)?;
    let crates = workspace_crates(&metadata)?;
    let ((tag_map, dir_map), scan_failed) = match scan_test_tags(root, &crates) {
        Ok(maps) => (maps, false),
        Err(e) => {
            eprintln!("cargo narf ci affected: test inventory failed ({e:#}); using full matrix");
            ((BTreeMap::new(), BTreeMap::new()), true)
        }
    };

    let event = args
        .event
        .clone()
        .or_else(|| std::env::var("GITHUB_EVENT_NAME").ok())
        .unwrap_or_else(|| "pull_request".to_string());

    let (changed, facts, diff_failed) = if !args.changed_files.is_empty() {
        let mut facts = DiffFacts::default();
        source_facts(root, &crates, &args.changed_files, &mut facts)?;
        (args.changed_files.clone(), facts, false)
    } else {
        let read = || -> Result<_> {
            let from = diff_base(root, &args.base, &args.head, &event)?;
            let files = git_changed_files(root, &from, &args.head)?;
            let mut facts = diff_facts(root, &from, &args.head, &files)?;
            source_facts(root, &crates, &files, &mut facts)?;
            Ok((files, facts))
        };
        match read() {
            Ok((files, facts)) => (files, facts, false),
            Err(e) => {
                eprintln!(
                    "cargo narf ci affected: git diff failed ({e}); defaulting to a full run"
                );
                (Vec::new(), DiffFacts::default(), true)
            }
        }
    };

    // A map load failure is treated like a scan failure: force full
    // rather than silently running with an empty (or partial) map.
    let (leaf_map, map_failed) = match load_leaf_driver_map(root) {
        Ok(map) => (map, false),
        Err(e) => {
            eprintln!(
                "cargo narf ci affected: driver-test-map failed to load ({e:#}); using full matrix"
            );
            (LeafDriverMap::default(), true)
        }
    };

    // A module-only scan failure only loses the module-only short-circuit
    // (the empty map covers nothing), so it never under-selects.
    let mut module_map = match scan_module_only(
        root,
        &crates,
        &dual_build_crates(&metadata),
        &shipped_fixture_tests(),
    ) {
        Ok(map) => map,
        Err(e) => {
            eprintln!(
                "cargo narf ci affected: module-only scan failed ({e:#}); no module-only narrowing"
            );
            ModuleOnlyMap::default()
        }
    };
    module_map.module_builds = module_build_inputs(&metadata);

    let force_full = args.force_full || diff_failed || scan_failed || map_failed;
    let p = plan_with_modules(
        &changed,
        &crates,
        &tag_map,
        &dir_map,
        &leaf_map,
        &module_map,
        &facts,
        &event,
        force_full,
    );

    let github = args.github || matches!(args.format, OutputFormat::Github);
    if github {
        let text = plan_to_github(&p);
        if let Ok(path) = std::env::var("GITHUB_OUTPUT") {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .with_context(|| format!("opening GITHUB_OUTPUT at {path}"))?;
            f.write_all(text.as_bytes())?;
        }
        print!("{text}");
    } else {
        println!("{}", plan_to_json(&p));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ci(name: &str, dir: &str, deps: &[&str]) -> CrateInfo {
        CrateInfo {
            name: name.into(),
            dir: dir.into(),
            deps: deps.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// A small fixture graph:
    ///   lib  <- memory <- filesystem <- userspace <- frame
    ///   lib  <- net <- frame
    ///   frame, verification depend on ~everything.
    fn fixture() -> Vec<CrateInfo> {
        vec![
            ci("narf-lib", "lib", &[]),
            ci("narf-memory", "memory", &["narf-lib"]),
            ci(
                "narf-filesystem",
                "filesystem",
                &["narf-lib", "narf-memory"],
            ),
            ci("narf-userspace", "userspace", &["narf-filesystem"]),
            ci("narf-net", "net", &["narf-lib"]),
            ci("narf-drivers-net", "drivers/net", &["narf-net"]),
            ci("narf-drivers-gpu", "drivers/gpu", &["narf-lib"]),
            ci(
                "narf-frame",
                "frame",
                &[
                    "narf-userspace",
                    "narf-net",
                    "narf-drivers-gpu",
                    "narf-memory",
                ],
            ),
            ci(
                "narf-verification",
                "verification",
                &["narf-userspace", "narf-net", "narf-drivers-gpu"],
            ),
        ]
    }

    fn tags() -> BTreeMap<String, BTreeSet<String>> {
        let mut m = BTreeMap::new();
        let mut fs = BTreeSet::new();
        fs.insert("filesystem".to_string());
        fs.insert("filesystem/page_cache".to_string());
        m.insert("narf-filesystem".to_string(), fs);
        let mut us = BTreeSet::new();
        us.insert("syscall_abi".to_string());
        m.insert("narf-userspace".to_string(), us);
        let mut gpu = BTreeSet::new();
        gpu.insert("drivers/gpu".to_string());
        m.insert("narf-drivers-gpu".to_string(), gpu);
        m
    }

    #[test]
    fn file_maps_to_longest_prefix_crate() {
        let cr = fixture();
        assert_eq!(
            file_to_crate("drivers/net/src/lib.rs", &cr),
            Some("narf-drivers-net")
        );
        assert_eq!(
            file_to_crate("filesystem/src/page_cache.rs", &cr),
            Some("narf-filesystem")
        );
        assert_eq!(file_to_crate("README.md", &cr), None);
    }

    #[test]
    fn closure_pulls_in_reverse_dependents() {
        let cr = fixture();
        let mut seeds = BTreeSet::new();
        seeds.insert("narf-filesystem".to_string());
        let c = reverse_closure(&seeds, &cr);
        assert!(c.contains("narf-filesystem"));
        assert!(c.contains("narf-userspace"), "userspace depends on fs");
        assert!(c.contains("narf-frame"));
        assert!(c.contains("narf-verification"));
        assert!(!c.contains("narf-net"), "net does not depend on fs");
    }

    #[test]
    fn filesystem_change_runs_musl_not_net() {
        let cr = fixture();
        let p = plan(
            &["filesystem/src/page_cache.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_boot_smoke && p.run_kernel_test);
        assert!(p.run_musl_demo, "fs → userspace path → musl");
        assert!(!p.run_net_smoke, "fs change must skip net-smoke");
        assert!(!p.run_feature_matrix, "no Cargo.toml touched");
        // Subsystem filter carries fs + userspace tags; `filesystem`
        // subsumes `filesystem/page_cache`.
        assert!(p.subsystems.contains("filesystem"));
        assert!(!p.subsystems.contains("filesystem/page_cache"));
        assert!(p.subsystems.contains("syscall_abi"));
        // Kernel linting retains both architectures for every package.
        assert_eq!(
            p.clippy_arches,
            vec!["x86_64".to_string(), "aarch64".to_string()]
        );
    }

    #[test]
    fn gpu_change_skips_net_and_musl() {
        let cr = fixture();
        let p = plan(
            &["drivers/gpu/src/lib.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_boot_smoke && p.run_kernel_test);
        assert!(!p.run_musl_demo, "gpu change must skip musl-demo");
        assert!(!p.run_net_smoke, "gpu change must skip net-smoke");
        assert!(p.subsystems.contains("drivers"));
        // Both kernel architectures remain covered.
        assert_eq!(
            p.clippy_arches,
            vec!["x86_64".to_string(), "aarch64".to_string()]
        );
    }

    #[test]
    fn gpu_job_gate_follows_gpu_reachability() {
        let cr = fixture();
        // GPU code itself changed ⇒ the GPU job runs (the primary job
        // excludes the group unconditionally, so this gate is the only
        // thing that runs it).
        let p = plan(
            &["drivers/gpu/src/lib.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.run_gpu_tests, "gpu crate changed ⇒ GPU job");
        // An unrelated change must not pay for the GPU job.
        let p = plan(
            &["filesystem/src/page_cache.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.run_gpu_tests, "unrelated change skips the GPU job");
        // Forced full (the ci-full label; infra changes land here too via
        // `full`) always runs it, so a change to the split itself
        // (ci.yml / build/cargo-narf) exercises the GPU job.
        let p = plan(
            &["drivers/gpu/src/lib.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            true,
        );
        assert!(p.run_gpu_tests, "forced full ⇒ GPU job");
    }

    #[test]
    fn gpu_dependency_change_runs_gpu_job() {
        // A change to a non-hub crate the GPU driver depends on puts
        // narf-drivers-gpu in the reverse closure — the GPU fixtures can
        // be affected even though no GPU file changed.
        let mut crates = fixture();
        crates.push(ci("narf-graphics", "graphics", &["narf-lib"]));
        for c in &mut crates {
            if c.name == "narf-drivers-gpu" {
                c.deps.push("narf-graphics".to_string());
            }
        }
        let p = plan(
            &["graphics/src/lib.rs".to_string()],
            &crates,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_gpu_tests, "gpu depends on graphics ⇒ GPU job");
    }

    #[test]
    fn userspace_change_lints_both_kernel_arches() {
        let cr = fixture();
        let p = plan(
            &["userspace/src/syscall.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_clippy);
        assert_eq!(
            p.clippy_arches,
            vec!["x86_64".to_string(), "aarch64".to_string()]
        );
    }

    #[test]
    fn hub_crate_forces_full() {
        let cr = fixture();
        let p = plan(
            &["lib/src/x.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.full);
        assert!(p.run_musl_demo && p.run_net_smoke && p.run_feature_matrix);
        assert!(p.subsystems.is_empty(), "full run has no subsystem filter");
    }

    #[test]
    fn infra_path_forces_full() {
        let cr = fixture();
        for f in [
            "Cargo.lock",
            ".github/workflows/ci.yml",
            "build/cargo-narf/src/main.rs",
            "rust-toolchain.toml",
        ] {
            let p = plan(
                &[f.to_string()],
                &cr,
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(p.full, "{f} must force full");
        }
    }

    #[test]
    fn unmapped_path_forces_full_but_docs_do_not() {
        let cr = fixture();
        let p = plan(
            &["some_new_toplevel_thing/x.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.full, "unknown non-doc path is conservatively full");

        let docs = plan(
            &["docs/design.md".to_string(), "README.md".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!docs.full, "doc-only change is not full");
        assert!(!docs.run_boot_smoke && !docs.run_musl_demo && !docs.run_net_smoke);
        assert!(!docs.run_clippy, "doc-only change skips clippy");
    }

    #[test]
    fn host_test_packages_follow_the_closure_plus_cargo_narf_guards() {
        let cr = fixture();
        let plan_for = |files: &[&str]| {
            plan(
                &files.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
                &cr,
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            )
        };
        // narf-lib is a hub crate: the plan is full, and an empty
        // selection with run_host_tests set means the whole suite.
        let lib = plan_for(&["lib/src/lib.rs"]);
        assert!(lib.full && lib.run_host_tests);
        assert!(lib.host_test_packages.is_empty());
        // A crate no host suite depends on still runs cargo-narf: its
        // source guards scan the whole tree.
        let net = plan_for(&["drivers/net/src/lib.rs"]);
        assert_eq!(net.host_test_packages, strings(&["cargo-narf"]));
        // The isolated login-core workspace is outside the crate
        // graph, so its path selects it directly, plus cargo-narf.
        let login = plan_for(&["userspace/login-core/src/lib.rs"]);
        assert_eq!(
            login.host_test_packages,
            strings(&["cargo-narf", "narf-login-core"])
        );
        // Docs select nothing.
        let docs = plan_for(&["README.md"]);
        assert!(!docs.run_host_tests && docs.host_test_packages.is_empty());
    }

    #[test]
    fn docs_only_short_circuits_every_test_job() {
        let cr = fixture();
        let plan_for = |files: &[&str], event: &str| {
            plan(
                &files.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
                &cr,
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                event,
                false,
            )
        };

        // Pure documentation, including a crate specification file and a
        // top-level license: docs_only, and every run_* gate off.
        let docs = plan_for(
            &[
                "docs/design.md",
                "README.md",
                "userspace/specification/spec.md",
                "LICENSE",
            ],
            "pull_request",
        );
        assert!(docs.docs_only, "pure-docs diff is docs_only");
        assert!(!docs.full);
        assert!(
            !docs.run_clippy
                && docs.host_clippy_crates.is_empty()
                && !docs.run_uefi
                && !docs.run_boot_smoke
                && !docs.run_kernel_test
                && !docs.run_gpu_tests
                && !docs.run_musl_demo
                && !docs.run_net_smoke
                && !docs.run_feature_matrix,
            "docs-only diff turns every run_* gate off"
        );
        assert_eq!(
            docs.jobs(),
            vec!["fmt".to_string()],
            "only the always-on fmt job remains"
        );

        // Specification markdown alone is docs-only.
        let spec = plan_for(&["scheduler/specification/spec.md"], "pull_request");
        assert!(spec.docs_only, "spec-markdown-only diff is docs_only");

        // Mixed docs + code: the normal plan, not the short-circuit.
        let mixed = plan_for(
            &["README.md", "filesystem/src/page_cache.rs"],
            "pull_request",
        );
        assert!(!mixed.docs_only, "mixed diff is not docs_only");
        assert!(mixed.run_kernel_test);

        // A CI workflow change must run CI, never the short-circuit.
        let ci = plan_for(&[".github/workflows/ci.yml"], "pull_request");
        assert!(!ci.docs_only, "ci.yml-only diff is not docs_only");
        assert!(ci.full, "ci.yml is an infra path");

        // Markdown under an infra prefix is infra first (conservative).
        let infra_md = plan_for(&[".github/README.md"], "pull_request");
        assert!(!infra_md.docs_only, "infra markdown is not docs_only");
        assert!(infra_md.full);

        // The safety net: nightly/manual/push runs stay full even when
        // the diff itself is pure documentation.
        for event in ["schedule", "workflow_dispatch", "push"] {
            let p = plan_for(&["README.md"], event);
            assert!(p.full, "{event} always runs the full matrix");
            assert!(!p.docs_only, "{event} is never docs_only");
        }
    }

    #[test]
    fn packaging_only_change_runs_packaging_and_boot_smoke_only() {
        let cr = fixture();
        let plan_for = |files: &[&str], event: &str, force_full: bool| {
            plan(
                &files.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
                &cr,
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                event,
                force_full,
            )
        };

        // A packaging script tweak (plus docs) owns no crate: not full,
        // not docs/module-only, and only boot-smoke's run_* gate stays
        // on — the packaging job itself runs on its
        // `!docs_only && !module_only` gate. Kernel-test, the smokes,
        // GPU, feature-matrix and clippy all skip.
        let p = plan_for(
            &[
                "packaging/test-packaging.sh",
                "packaging/native-efi.py",
                "packaging/README.md",
                "README.md",
            ],
            "pull_request",
            false,
        );
        assert!(p.packaging_only, "{:?}", p.reasons);
        assert!(!p.full && !p.docs_only && !p.module_only);
        assert!(p.run_boot_smoke, "image layout is boot-smoke's to prove");
        assert!(
            !p.run_clippy
                && p.clippy_crates.is_empty()
                && p.host_clippy_crates.is_empty()
                && !p.run_uefi
                && !p.run_large_memory
                && !p.run_xapic
                && !p.run_virtio_mmio
                && !p.run_second_nic
                && !p.run_user_mode
                && !p.run_kernel_test
                && !p.run_gpu_tests
                && !p.run_musl_demo
                && !p.run_net_smoke
                && !p.run_feature_matrix,
            "packaging-only diff turns every other run_* gate off"
        );
        assert!(p.crates.is_empty() && p.subsystems.is_empty());
        assert_eq!(
            p.jobs(),
            ["fmt", "packaging", "boot-smoke", "release-smoke"],
            "no host-tests on a packaging-only diff"
        );
        assert!(
            p.run_firmware_boot,
            "the packaging boot scripts are its legs"
        );
        assert_eq!(p.test_arches, ["x86_64", "aarch64"]);
        // The GitHub outputs carry what the workflow gates on.
        let outputs = plan_to_github(&p);
        assert!(outputs.lines().any(|l| l == "packaging_only=true"));
        assert!(outputs.lines().any(|l| l == "run_boot_smoke=true"));
        assert!(outputs.lines().any(|l| l == "run_kernel_test=false"));
        assert!(outputs.lines().any(|l| l == "full=false"));

        // Mixed packaging + kernel: the kernel file drives the normal
        // closure gates, packaging narrowing does not apply.
        let mixed = plan_for(
            &[
                "packaging/test-uefi-boot.sh",
                "filesystem/src/page_cache.rs",
            ],
            "pull_request",
            false,
        );
        assert!(!mixed.packaging_only, "mixed diff is not packaging-only");
        assert!(!mixed.full);
        assert!(mixed.run_kernel_test && mixed.run_boot_smoke);
        assert!(mixed.run_musl_demo, "fs change keeps its musl gate");
        assert!(mixed.run_clippy && !mixed.clippy_crates.is_empty());

        // Packaging + infra, and the safety-net events, stay full.
        let infra = plan_for(
            &["packaging/test-packaging.sh", ".github/workflows/ci.yml"],
            "pull_request",
            false,
        );
        assert!(infra.full && !infra.packaging_only);
        for event in ["schedule", "workflow_dispatch", "push"] {
            let p = plan_for(&["packaging/test-packaging.sh"], event, false);
            assert!(p.full, "{event} always runs the full matrix");
            assert!(!p.packaging_only, "{event} is never packaging_only");
        }
        let forced = plan_for(&["packaging/test-packaging.sh"], "pull_request", true);
        assert!(forced.full && !forced.packaging_only, "ci-full stays full");

        // A manifest under packaging/ is a new crate, not a script:
        // the unknown-manifest default still forces full. A merely
        // packaging-prefixed top-level dir is unmapped, also full.
        let manifest = plan_for(&["packaging/new-tool/Cargo.toml"], "pull_request", false);
        assert!(manifest.full && !manifest.packaging_only);
        let prefixed = plan_for(&["packaging-tools/build.sh"], "pull_request", false);
        assert!(prefixed.full && !prefixed.packaging_only);
    }

    #[test]
    fn push_event_runs_full_matrix() {
        // Pushes only happen on `main`, and the main oracle must always
        // run the whole matrix (a push used to be diffed like a PR).
        let cr = fixture();
        let p = plan(
            &["filesystem/src/page_cache.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "push",
            false,
        );
        assert!(p.full, "push-to-main always runs the full matrix");
        assert_eq!(
            p.clippy_crates,
            BTreeSet::from(["narf-filesystem".to_string()]),
            "push keeps changed-crates clippy — only the test matrix is full"
        );
    }

    /// Fixture for leaf-driver tests, mirroring the real tree shape:
    /// the family aggregator `narf-drivers-net` depends on the vendor
    /// crates and registers the broad family tag set in its own `src/`,
    /// so without leaf narrowing a one-file vendor change runs every
    /// vendor's tags via the closure.
    fn leaf_fixture() -> Vec<CrateInfo> {
        vec![
            ci("narf-lib", "lib", &[]),
            ci("narf-net", "net", &["narf-lib"]),
            ci("narf-drivers-net-igb", "drivers/net/igb", &["narf-net"]),
            ci("narf-drivers-net-igc", "drivers/net/igc", &["narf-net"]),
            ci(
                "narf-drivers-net",
                "drivers/net",
                &["narf-net", "narf-drivers-net-igb", "narf-drivers-net-igc"],
            ),
            ci("narf-frame", "frame", &["narf-drivers-net"]),
            ci("narf-verification", "verification", &["narf-drivers-net"]),
        ]
    }

    fn leaf_tags() -> BTreeMap<String, BTreeSet<String>> {
        let mut m = BTreeMap::new();
        let mut igb = BTreeSet::new();
        igb.insert("drivers/net/igb".to_string());
        m.insert("narf-drivers-net-igb".to_string(), igb);
        let mut igc = BTreeSet::new();
        igc.insert("drivers/net/igc".to_string());
        m.insert("narf-drivers-net-igc".to_string(), igc);
        let mut family = BTreeSet::new();
        family.insert("drivers/net/igb".to_string());
        family.insert("drivers/net/igc".to_string());
        family.insert("drivers/net/core".to_string());
        m.insert("narf-drivers-net".to_string(), family);
        let mut frame = BTreeSet::new();
        frame.insert("frame".to_string());
        frame.insert("frame/canary".to_string());
        m.insert("narf-frame".to_string(), frame);
        m
    }

    fn leaf_map() -> LeafDriverMap {
        parse_leaf_driver_map(
            "[[leaf]]\npath = \"drivers/net/igb\"\ntags = [\"drivers/net/igb\"]\n\
             [[leaf]]\npath = \"drivers/net/igc\"\ntags = [\"drivers/net/igc\"]\n",
        )
        .expect("test map parses")
    }

    #[test]
    fn leaf_single_driver_narrows_to_driver_plus_frame() {
        let cr = leaf_fixture();
        let changed = vec!["drivers/net/igb/src/igb.rs".to_string()];
        // Without the map, the closure pulls in the family aggregator's
        // broad tag set; `compact_tags` then collapses every selected
        // `drivers/net/*` tag to `drivers` (the fixture universe holds
        // nothing else under `drivers/`; in the real tree the collapse
        // stops at the individual vendor tags).
        let broad = plan(
            &changed,
            &cr,
            &leaf_tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert_eq!(
            broad.subsystems,
            BTreeSet::from(["drivers".to_string(), "frame".to_string()])
        );
        // With the map, only the driver's tests (+ frame) run.
        let p = plan(
            &changed,
            &cr,
            &leaf_tags(),
            &BTreeMap::new(),
            &leaf_map(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_kernel_test && p.run_boot_smoke);
        assert_eq!(
            p.subsystems,
            BTreeSet::from(["drivers/net/igb".to_string(), "frame".to_string()]),
            "leaf change runs only the driver's tests plus frame"
        );
    }

    #[test]
    fn leaf_multi_driver_unions_tags() {
        let cr = leaf_fixture();
        let p = plan(
            &[
                "drivers/net/igb/src/igb.rs".to_string(),
                "drivers/net/igc/src/igc.rs".to_string(),
            ],
            &cr,
            &leaf_tags(),
            &BTreeMap::new(),
            &leaf_map(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert_eq!(
            p.subsystems,
            BTreeSet::from([
                "drivers/net/igb".to_string(),
                "drivers/net/igc".to_string(),
                "frame".to_string(),
            ])
        );
    }

    #[test]
    fn leaf_plus_shared_falls_through_to_closure() {
        let cr = leaf_fixture();
        let p = plan(
            &[
                "drivers/net/igb/src/igb.rs".to_string(),
                "drivers/net/src/rx.rs".to_string(),
            ],
            &cr,
            &leaf_tags(),
            &BTreeMap::new(),
            &leaf_map(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(
            p.subsystems.contains("drivers"),
            "unmapped shared file disables leaf narrowing"
        );
    }

    #[test]
    fn leaf_plus_infra_is_full() {
        let cr = leaf_fixture();
        let p = plan(
            &[
                "drivers/net/igb/src/igb.rs".to_string(),
                ".github/workflows/ci.yml".to_string(),
            ],
            &cr,
            &leaf_tags(),
            &BTreeMap::new(),
            &leaf_map(),
            "pull_request",
            false,
        );
        assert!(p.full, "infra path forces full even on a leaf change");
    }

    #[test]
    fn leaf_stale_entry_falls_through_to_closure() {
        let cr = leaf_fixture();
        let stale = parse_leaf_driver_map(
            "[[leaf]]\npath = \"drivers/net/igb\"\n\
             tags = [\"drivers/net/igb\", \"drivers/net/nonexistent\"]\n",
        )
        .expect("stale map still parses");
        let p = plan(
            &["drivers/net/igb/src/igb.rs".to_string()],
            &cr,
            &leaf_tags(),
            &BTreeMap::new(),
            &stale,
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(
            p.subsystems.contains("drivers"),
            "a tag matching no real test must never under-select"
        );
    }

    #[test]
    fn leaf_map_parse_rejects_bad_entries() {
        assert!(parse_leaf_driver_map(
            "[[leaf]]\npath = \"drivers/net/igb\"\ntags = [\"drivers/net/igb\"]\n\
             [[leaf]]\npath = \"drivers/net/igb\"\ntags = [\"drivers/net/igb\"]\n"
        )
        .is_err());
        assert!(parse_leaf_driver_map(
            "[[leaf]]\npath = \"../net/igb\"\ntags = [\"drivers/net/igb\"]\n"
        )
        .is_err());
        assert!(
            parse_leaf_driver_map("[[leaf]]\npath = \"drivers/net/igb\"\ntags = []\n").is_err()
        );
        assert!(parse_leaf_driver_map(
            "[[leaf]]\npath = \"drivers/net/igb\"\ntags = [\"drivers/net/igb!\"]\n"
        )
        .is_err());
    }

    #[test]
    fn shipped_driver_test_map_loads_and_matches_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let map = load_leaf_driver_map(&root).expect("driver-test-map.toml loads");
        // Update this count when extending the map.
        assert_eq!(map.entries.len(), 39);
        let igb = map
            .entries
            .iter()
            .find(|e| e.path == "drivers/net/igb")
            .expect("igb entry present");
        assert_eq!(igb.tags, BTreeSet::from(["drivers/net/igb".to_string()]));
        let mt76 = map
            .entries
            .iter()
            .find(|e| e.path == "drivers/wireless/mt76")
            .expect("mt76 entry present");
        assert_eq!(
            mt76.tags,
            BTreeSet::from(["drivers/wireless/mt7921".to_string()])
        );
        for e in &map.entries {
            assert!(
                root.join(&e.path).is_dir(),
                "leaf path {} must exist in the tree",
                e.path
            );
        }
    }

    /// The map header claims `cargo narf test host-test` fails if any
    /// entry is stale. This is that check: every mapped tag must select
    /// at least one real test in the scanned universe, using the same
    /// predicate `leaf_driver_tags` applies at runtime. A stale tag
    /// voids the whole leaf rule for its driver — one stale tag made
    /// a one-file iwlwifi PR run 2,707 tests instead of narrowing —
    /// so a stale entry must fail loudly here rather than fall
    /// through silently in CI.
    #[test]
    fn shipped_driver_test_map_tags_match_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let map = load_leaf_driver_map(&root).expect("driver-test-map.toml loads");
        let crates = workspace_crates(&load_metadata(&root).expect("metadata loads"))
            .expect("workspace loads");
        let (tag_map, _dir_map) = scan_test_tags(&root, &crates).expect("tag scan succeeds");
        let universe: BTreeSet<String> = tag_map.values().flatten().cloned().collect();
        let mut stale: Vec<String> = Vec::new();
        for e in &map.entries {
            for t in &e.tags {
                if !tag_selects_tests(t, &universe) {
                    stale.push(format!("{}: tag {t} matches no test", e.path));
                }
            }
        }
        assert!(
            stale.is_empty(),
            "stale driver-test-map entries (tags matching no test):\n{}",
            stale.join("\n")
        );
    }

    #[test]
    fn cargo_toml_change_runs_feature_matrix() {
        let cr = fixture();
        let p = plan(
            &["userspace/Cargo.toml".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_feature_matrix, "member Cargo.toml ⇒ feature-matrix");
    }

    #[test]
    fn net_change_runs_net_smoke() {
        let cr = fixture();
        let p = plan(
            &["drivers/net/src/rx.rs".to_string()],
            &cr,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_net_smoke);
        assert!(!p.run_musl_demo, "net driver change need not run musl");
    }

    #[test]
    fn oversized_subsystem_filter_falls_back_to_full_suite() {
        let cr = fixture();
        // Give filesystem more tags than the cap so the filter is dropped.
        let mut tm = tags();
        let mut many = BTreeSet::new();
        for i in 0..MAX_SUBSYSTEM_FILTER_BYTES / 10 {
            many.insert(format!("subsystem{i}"));
        }
        tm.insert("narf-filesystem".to_string(), many);
        let p = plan(
            &["filesystem/src/x.rs".to_string()],
            &cr,
            &tm,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full, "still a scoped run, just no subsystem filter");
        assert!(p.run_kernel_test);
        assert!(
            p.subsystems.is_empty(),
            "oversized filter dropped ⇒ run the whole suite"
        );
    }

    #[test]
    fn oversized_filter_broadens_to_prefixes_before_full_suite() {
        // Many sibling tags under one parent: exact collapse cannot
        // shrink them (universe has unselected siblings), but the
        // budget fallback broadens to the parent instead of
        // dropping to the full suite.
        let mut universe = BTreeSet::new();
        let mut selected = BTreeSet::new();
        for i in 0..80 {
            universe.insert(format!("drivers/usb/class{i}"));
            if i % 2 == 0 {
                selected.insert(format!("drivers/usb/class{i}"));
            }
        }
        universe.insert("memory".to_string());
        let collapsed = compact_tags(selected, &universe);
        assert!(
            collapsed.iter().map(|t| t.len() + 1).sum::<usize>() > 64,
            "fixture must start over the small budget"
        );
        let fitted =
            fit_filter_budget(&collapsed, &universe, 64).expect("broadening to drivers/usb fits");
        assert!(
            fitted.contains("drivers/usb"),
            "broadened to parent: {fitted:?}"
        );
        assert!(!fitted.contains("memory"), "unrelated tag not admitted");
        // Top-level tags with no parent cannot broaden: no fit.
        let flat: BTreeSet<String> = (0..80).map(|i| format!("subsystem{i}")).collect();
        assert!(fit_filter_budget(&flat, &flat, 64).is_none());
    }

    #[test]
    fn extract_tags_handles_multiline_and_bare() {
        let src = r#"
            kernel_test_in!(
                "filesystem/page_cache",
                smoke_x
            );
            kernel_test_in!("memory", smoke_y);
            kernel_test!(smoke_z);
        "#;
        let mut out = BTreeSet::new();
        extract_tags(src, &mut out).unwrap();
        assert!(out.contains("filesystem/page_cache"));
        assert!(out.contains("memory"));
        assert!(out.contains("verification"));
    }
    fn strings(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn lint_only_direct_changes_even_when_tests_are_full() {
        for (file, package) in [
            ("filesystem/src/lib.rs", "narf-filesystem"),
            ("lib/src/lib.rs", "narf-lib"),
        ] {
            let p = plan(
                &[file.into()],
                &fixture(),
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert_eq!(p.clippy_crates, strings(&[package]));
            assert_eq!(p.changed_crates, strings(&[package]));
            assert!(p.crates.contains("narf-frame"));
        }
    }

    #[test]
    fn scoped_shards_follow_dependencies_not_kernel_linkage() {
        let p = plan(
            &["drivers/gpu/src/lib.rs".into()],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.run_kernel_test);
        assert!(!p.run_large_memory && !p.run_xapic && !p.run_virtio_mmio && !p.run_user_mode);
        assert!(!p.run_second_nic);
        let p = plan(
            &["filesystem/src/lib.rs".into()],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        // `narf-userspace` depends on the filesystem, but the shard builds
        // its own image, so only a change to the crate itself selects it.
        assert!(!p.run_user_mode && !p.run_native_ring);
        assert!(!p.run_large_memory && !p.run_xapic && !p.run_virtio_mmio);
        assert!(!p.run_second_nic);
        let p = plan(
            &["userspace/src/lib.rs".into()],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.run_user_mode && !p.run_native_ring);
    }

    fn facts_plan(files: &[&str], facts: &DiffFacts, map: &ModuleOnlyMap) -> Plan {
        let files: Vec<String> = files.iter().map(|f| f.to_string()).collect();
        plan_with_modules(
            &files,
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            map,
            facts,
            "pull_request",
            false,
        )
    }

    #[test]
    fn kernel_tests_reach_direct_dependents_only() {
        // memory <- filesystem <- userspace: hub crates run everything, so
        // use net, whose dependents are drivers/net, frame and verification.
        let mut crates = fixture();
        crates.push(ci("narf-far", "far", &["narf-drivers-net"]));
        for c in &mut crates {
            if c.name == "narf-frame" {
                c.deps.push("narf-far".into());
            }
        }
        let mut tags = tags();
        tags.insert("narf-far".into(), strings(&["far"]));
        tags.insert("narf-drivers-net".into(), strings(&["drivers/net"]));
        tags.insert("narf-frame".into(), strings(&["frame", "efi/runtime"]));
        let p = plan(
            &["net/src/lib.rs".into()],
            &crates,
            &tags,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full && p.run_kernel_test);
        assert!(p.crates.contains("narf-far"), "still in the closure");
        assert!(p.subsystems.contains("drivers/net"), "{:?}", p.subsystems);
        assert!(!p.subsystems.contains("far"), "two edges away");
        // The kernel binary brings its composition tests, not every tag.
        assert!(p.subsystems.contains("frame"));
        assert!(!p.subsystems.contains("efi/runtime"));

        // Changing the kernel binary itself runs all of its own tests.
        let p = plan(
            &["frame/src/lib.rs".into()],
            &crates,
            &tags,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full && p.run_firmware_boot && p.run_native_ring);
        // (`efi/runtime` is the only `efi` test here, so it compacts to it.)
        assert!(p.subsystems.contains("frame") && p.subsystems.contains("efi"));
        assert_eq!(p.test_arches, ["x86_64", "aarch64"]);
    }

    #[test]
    fn aarch64_boots_only_for_code_that_can_differ_there() {
        let none = DiffFacts::default();
        let map = ModuleOnlyMap::default();
        let p = facts_plan(&["net/src/lib.rs", "docs/net.md"], &none, &map);
        assert_eq!(p.test_arches, ["x86_64"]);
        assert_eq!(p.clippy_arches, ["x86_64", "aarch64"], "still compiled");

        // A `target_arch` condition in a changed file.
        let conditional = DiffFacts {
            arch_conditional_files: strings(&["net/src/lib.rs"]),
            ..none.clone()
        };
        let p = facts_plan(&["net/src/lib.rs"], &conditional, &map);
        assert_eq!(p.test_arches, ["x86_64", "aarch64"]);

        // Files inside one architecture's directories boot that one, and a
        // generic file beside them brings the other back.
        let p = facts_plan(&["frame/src/aarch64/trap.rs"], &none, &map);
        assert_eq!(p.test_arches, ["aarch64"]);
        let p = facts_plan(&["net/src/x86_64.rs"], &none, &map);
        assert_eq!(p.test_arches, ["x86_64"]);
        let p = facts_plan(&["net/src/aarch64/csum.rs", "net/src/lib.rs"], &none, &map);
        assert_eq!(p.test_arches, ["x86_64", "aarch64"]);

        // Full runs always boot both.
        let p = facts_plan(&["memory/src/x86_64/paging.rs"], &none, &map);
        assert!(p.full);
        assert_eq!(p.test_arches, ["x86_64", "aarch64"]);
    }

    #[test]
    fn aarch64_boots_for_jobs_with_legs_only_it_runs() {
        let mut crates = fixture();
        crates.push(ci("narf-bus", "bus", &["narf-lib"]));
        crates.push(ci("narf-acpi", "acpi", &["narf-lib"]));
        for c in &mut crates {
            if c.name == "narf-frame" {
                c.deps.extend(["narf-bus".into(), "narf-acpi".into()]);
            }
        }
        let run = |files: &[&str]| {
            plan(
                &files.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
                &crates,
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            )
        };
        let p = run(&["bus/src/addr.rs"]);
        assert!(p.run_virtio_mmio, "the shard exists only on aarch64");
        let p = run(&["acpi/src/lib.rs"]);
        assert!(p.run_firmware_boot && p.test_arches.len() == 2);
        let p = run(&["packaging/test-aarch64-package-boot.sh", "net/src/lib.rs"]);
        assert!(p.run_firmware_boot && p.test_arches.len() == 2);
        // Platform names in a path count, whole words only.
        assert_eq!(run(&["net/src/psci_idle.rs"]).test_arches.len(), 2);
        assert_eq!(run(&["net/src/logic.rs"]).test_arches, ["x86_64"]);
        // Pi 4 hardware needs the board leg, not just an aarch64 boot.
        let p = run(&["net/src/genet.rs"]);
        assert!(p.run_raspi4b && !p.run_firmware_boot && p.test_arches.len() == 2);
        assert!(!run(&["net/src/psci_idle.rs"]).run_raspi4b);
        // #1048: DT/embedded changes get the ACPI-absent DT leg.
        assert!(run(&["firmware/fdt/src/lib.rs"]).run_dt_boot_smoke);
        assert!(run(&["configs/embedded.toml"]).run_dt_boot_smoke);
        assert!(!run(&["net/src/logic.rs"]).run_dt_boot_smoke);
        // A file no image contains does not widen a one-arch diff.
        let p = run(&["frame/src/x86_64/trap.rs", ".github/workflows/release.yml"]);
        assert_eq!(p.test_arches, ["x86_64"]);
        // An embedded userspace program is not virtio-mmio code.
        let p = run(&["userspace/shell/src/main.rs"]);
        assert!(!p.full && !p.run_virtio_mmio);
        assert_eq!(p.test_arches, ["x86_64"]);
        let p = run(&["filesystem/src/device_mapper.rs"]);
        assert!(p.run_encrypted_root && !p.run_firmware_boot);
    }

    #[test]
    fn native_ring_shard_follows_files_that_name_the_feature() {
        let facts = DiffFacts {
            native_ring_files: strings(&["userspace/src/task.rs"]),
            ..DiffFacts::default()
        };
        let p = facts_plan(
            &["userspace/src/task.rs"],
            &facts,
            &ModuleOnlyMap::default(),
        );
        assert!(p.run_native_ring && !p.full);
        // A spec or the planner naming the feature is not code that uses it.
        for file in ["userspace/spec.md", "build/cargo-narf/src/dev/affected.rs"] {
            let facts = DiffFacts {
                native_ring_files: strings(&[file]),
                ..DiffFacts::default()
            };
            assert!(!facts_plan(&[file], &facts, &ModuleOnlyMap::default()).run_native_ring);
        }
    }

    #[test]
    fn a_file_compiled_into_another_crate_counts_as_that_crate_too() {
        let map = ModuleOnlyMap {
            module_builds: BTreeMap::from([(
                "narf-drivers-net".into(),
                strings(&["narf-drivers-net"]),
            )]),
            ..ModuleOnlyMap::default()
        };
        let facts = DiffFacts {
            including_crates: strings(&["narf-drivers-net"]),
            ..DiffFacts::default()
        };
        let p = facts_plan(&["drivers/gpu/src/ids.rs"], &facts, &map);
        assert_eq!(p.module_crates, strings(&["narf-drivers-net"]));
        assert!(p.run_build_module && p.run_release_smoke);
        assert_eq!(
            p.clippy_crates,
            strings(&["narf-drivers-gpu", "narf-drivers-net"])
        );

        // The leaf rule narrows to the changed driver's tests; those of a
        // crate that compiles the changed file still ride along.
        let leaf = LeafDriverMap {
            entries: vec![LeafDriverEntry {
                path: "drivers/gpu".into(),
                tags: strings(&["drivers/gpu"]),
            }],
        };
        let mut tags = tags();
        tags.insert("narf-drivers-net".into(), strings(&["pump"]));
        let p = plan_with_modules(
            &["drivers/gpu/src/ids.rs".to_string()],
            &fixture(),
            &tags,
            &BTreeMap::new(),
            &leaf,
            &map,
            &facts,
            "pull_request",
            false,
        );
        assert!(p.subsystems.contains("pump"), "{:?}", p.subsystems);
        // (`drivers/gpu` is the only `drivers` test here, so it compacts.)
        assert!(p.subsystems.contains("drivers"), "{:?}", p.subsystems);
    }

    #[test]
    fn source_facts_read_the_shipped_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let metadata = load_metadata(&root).expect("metadata loads");
        let crates = workspace_crates(&metadata).expect("workspace loads");
        let facts_for_all = |files: &[String]| {
            for file in files {
                assert!(root.join(file).is_file(), "{file} moved; pick another");
            }
            let mut facts = DiffFacts::default();
            source_facts(&root, &crates, files, &mut facts).expect("tree scans");
            facts
        };
        let facts_for = |file: &str| facts_for_all(&[file.to_string()]);
        // Shared by `#[path]` with NIC `.ko`s that do not depend on its owner.
        let nic = facts_for("drivers/net/module_platform.rs").including_crates;
        assert!(nic.contains("narf-drivers-net-tg3"), "{nic:?}");
        assert!(nic.contains("narf-drivers-net-igb"), "{nic:?}");
        // The condition is on the `mod` line in the parent.
        let file = "power/src/psci_idle.rs";
        assert!(facts_for(file).arch_conditional_files.contains(file));
        // The same for the native ring; this parent is an `include!`d file.
        let ring = ["sys_ring_kick", "sys_bootstrap", "native_authority_tests"]
            .map(|f| format!("userspace/src/handlers/{f}.rs"));
        assert_eq!(facts_for_all(&ring).native_ring_files, ring.into());
        // A test elsewhere reads this driver's source text.
        let read = facts_for("drivers/net/realtek/src/r8169.rs").including_crates;
        assert!(read.contains("narf-drivers-net"), "{read:?}");
        let plain = facts_for("lib/src/lib.rs");
        assert!(plain.including_crates.is_empty());
    }

    #[test]
    fn arch_items_are_found_by_line() {
        let ranges = |src: &str| {
            let mut out = NamingItems::default();
            items_naming(src.parse().unwrap(), &Words::Part(ARCH_WORDS), &mut out);
            out.lines
        };
        let src = r#"use a::b;
#[cfg(target_arch = "x86_64")]
use a::c;
fn plain() -> impl Fn() {
    body();
}
/// Doc.
fn inline() {
    if cfg!(target_arch = "aarch64") {
        body();
    }
}
impl T {
    fn one() {}
    #[cfg(not(target_arch = "x86_64"))]
    pub fn two() {
        body();
    }
    fn three() {}
}
mod tests {
    mod deep {
        #[cfg(target_arch = "aarch64")]
        const X: u32 = 1;
        // target_arch in a comment is not a condition.
        const Y: u32 = 2;
    }
}
#[cfg(target_arch = "aarch64")]
impl U {
    fn four() {}
}
static A: S = S {
    v: if cfg!(target_arch = "x86_64") { 1 } else { 2 },
};
fn last() {}
cfg_if! { if #[cfg(target_arch = "x86_64")] {
    fn a() {}
} }
"#;
        assert_eq!(
            ranges(src),
            [
                (2, 3),
                (7, 12),
                (15, 18),
                (23, 24),
                (29, 32),
                (33, 35),
                (37, 39)
            ]
        );
        assert_eq!(
            ranges("#![no_std]\n#![cfg(target_arch = \"x86_64\")]\nfn a() {}"),
            [(2, 2)]
        );
        assert_eq!(
            ranges("#![cfg(not(target_arch = \"x86_64\"))]\nfn a() {}"),
            [(1, usize::MAX)]
        );
        // Only x86_64 compiles these, whatever their bodies say; the edges
        // still count, since moving them changes what aarch64 compiles.
        let src = "/// Doc.\n#[cfg(all(test, target_arch = \"x86_64\"))]\nmod t {\n\
                   fn a() { cfg!(target_arch = \"aarch64\") }\n}\n\
                   #[cfg(any(test, target_arch = \"x86_64\"))]\nfn b() {}";
        assert_eq!(ranges(src), [(2, 3), (5, 5), (6, 7)]);
        // `Item = u8` is no value: the `impl` ends at its brace.
        let src = "#[cfg(target_arch = \"x86_64\")]\nimpl A for B where C: I<Item = u8> {}\n\
                   fn b() { cfg!(target_arch = \"aarch64\") }\nuse c;";
        assert_eq!(ranges(src), [(1, 2), (3, 3)]);
        // Match arms in an `include!`d file: too wide is fine, too narrow is not.
        assert_eq!(
            ranges("1 => { a() }\n2 => if cfg!(target_arch = \"x86_64\") {\n b() }\n3 => c()"),
            [(1, 4)]
        );
        // A brace that does not end its item.
        let gate = "#[cfg(target_arch = \"aarch64\")]\n";
        assert_eq!(
            ranges(&format!("{gate}impl A<{{ N }}> {{\n x();\n}}")),
            [(1, 4)]
        );
        assert_eq!(
            ranges(&format!("{gate}fn f() -> A<{{ N }}> {{\n x();\n}}")),
            [(1, 4)]
        );
        assert_eq!(
            ranges("if cfg!(target_arch = \"x86_64\") {\n a()\n} else {\n b()\n}"),
            [(1, 5)]
        );
        // Match arms run together, so the first one's gate says nothing.
        let arms = "#[cfg(target_arch = \"x86_64\")]\n1 => a(),\n2 => b(),\n";
        assert_eq!(ranges(&format!("{arms}{gate}3 => c(),")), [(1, 5)]);
        // Devicetree code is Arm code here.
        assert_eq!(ranges("fn a() {}\nfn fan_dt_probe() {\n x()\n}"), [(2, 4)]);
        assert_eq!(
            ranges("fn a() {}\nfn b() {\n BusKind::DtPlatform\n}"),
            [(2, 4)]
        );
        let mut ring = NamingItems::default();
        let src = "fn a() {}\n#[cfg(feature = \"native-ring\")]\nfn b() {}";
        items_naming(
            src.parse().unwrap(),
            &Words::Part(&["native-ring"]),
            &mut ring,
        );
        assert_eq!(ring.lines, [(2, 3)]);
    }

    #[test]
    fn users_of_an_arch_item_count_one_step() {
        let src = r#"#[cfg(target_arch = "x86_64")]
const LIMIT: u64 = 1;
#[cfg(not(target_arch = "x86_64"))]
const LIMIT: u64 = 2;
fn ok(a: u64) -> bool {
    a < LIMIT
}
fn caller() {
    ok(1);
}
#[cfg(target_arch = "aarch64")]
pub(crate) use a::{self, b::{Deep, c as renamed}, last};
mod m {
    fn x() { renamed(); }
    fn y() { c(); b(); }
    fn z() { Deep; a(); }
}
#[cfg(target_arch = "x86_64")]
fn only_x86() {}
#[cfg(target_arch = "x86_64")]
mod t {
    fn u() { LIMIT; }
}
impl S {
    fn both(&self) {
        cfg!(target_arch = "x86_64");
    }
    fn user(&self) {
        self.both();
    }
    fn free(&self) { only_x86(); }
}
#[cfg(not(target_arch = "x86_64"))]
const _: () = ();
fn stream() -> impl I<Item = u8> {
    let _ = crate::x();
}
fn second() {
    cfg!(target_arch = "aarch64");
}
fn third() {
    second();
}
"#;
        let items = arch_items(src.parse().unwrap(), ARCH_WORDS);
        let names: Vec<&str> = items.defined.iter().map(String::as_str).collect();
        assert_eq!(
            names,
            ["Deep", "LIMIT", "a", "both", "last", "renamed", "second"]
        );
        let hit = |line| items.lines.iter().any(|(a, b)| (*a..=*b).contains(&line));
        for line in [4, 6, 12, 14, 16, 21, 23, 26, 29, 34, 39, 42] {
            assert!(hit(line), "{line}");
        }
        for line in [9, 15, 22, 31, 36] {
            assert!(!hit(line), "{line}");
        }
        assert_eq!(items.x86_only[0], (1, 2));
        assert!(items.x86_only.contains(&(20, 23)));
        // The feature is not something a caller inherits.
        let src = "#[cfg(feature = \"native-ring\")]\nfn a() {}\nfn b() { a() }";
        let ring = arch_items(src.parse().unwrap(), &["native-ring"]);
        assert_eq!(ring.lines, [(1, 2)]);
    }

    #[test]
    fn what_an_arch_item_uses_counts_one_step() {
        let lines = |src: &str, words: &[&str]| arch_items(src.parse().unwrap(), words).lines;
        let gate = "#[cfg(target_arch = \"aarch64\")]\n";
        // No x86_64 boot could see a wrong value here.
        let src = format!("const A: u8 = 1;\nconst B: u8 = 2;\n{gate}const C: u8 = A;");
        assert_eq!(lines(&src, ARCH_WORDS), [(1, 1), (3, 4)]);
        let src = "fn a() {}\nfn b() {}\nfn c() {\n #[cfg(not(target_arch = \"x86_64\"))]\n\
                   a();\n b();\n}";
        assert_eq!(lines(src, ARCH_WORDS), [(1, 1), (3, 7)]);
        // What only x86_64 code uses runs there.
        let src = "fn a() {}\n#[cfg(target_arch = \"x86_64\")]\nfn c() { a() }";
        assert_eq!(lines(src, ARCH_WORDS), [(2, 3)]);
        // A gate can be anywhere in the body.
        let used = |gated: &str| {
            let src = format!("fn a() {{}}\nfn b() {{}}\nfn c() {{\n{gated}\n}}");
            lines(&src, ARCH_WORDS)
        };
        let arm = "#[cfg(target_arch = \"aarch64\")]";
        for gated in [
            format!("if x == 0 {{ return; }} {arm} {{ a() }} b()"),
            format!("let v = {{ {arm} a(); 1 }}; b()"),
            format!("{arm} let v: M<u8, u8> = a(); b()"),
            format!("match x {{ 1 => b(), {arm} 2 => a(), _ => b() }}"),
            "if cfg!(target_arch = \"x86_64\") { x() } else { a() } b()".to_string(),
        ] {
            assert_eq!(used(&gated), [(1, 1), (3, 5)], "{gated}");
        }
        let src = "fn a() {}\nfn b() {}\nfn dt_probe() { a() }";
        assert_eq!(lines(src, ARCH_WORDS), [(1, 1), (3, 3)]);
        // The members of a module that is named, not all of it.
        let src = format!("mod m {{\n fn a() {{}}\n fn b() {{}}\n}}\n{gate}use m::a;");
        assert_eq!(lines(&src, ARCH_WORDS), [(2, 2), (5, 6)]);
        let src = "fn fan() {}\nfn b() {}\nstatic M: DtMatch = DtMatch { probe: fan };";
        assert_eq!(lines(src, ARCH_WORDS), [(1, 1), (3, 3)]);
        let src = "fn a() {}\nfn b() {}\n#[cfg(feature = \"native-ring\")]\nfn c() { a() }";
        assert_eq!(lines(src, &["native-ring"]), [(1, 1), (3, 4)]);
    }

    #[test]
    fn names_defined_inside_an_item_count() {
        let names = |src: &str| {
            let tokens: Vec<_> = src
                .parse::<proc_macro2::TokenStream>()
                .unwrap()
                .into_iter()
                .collect();
            let mut out = BTreeSet::new();
            defined_names(&tokens, &mut out);
            out
        };
        assert_eq!(
            names("#[a] unsafe impl<const N: usize> T for [u8; N] { const fn f() {} type U = V; }"),
            strings(&["U", "f"])
        );
        assert_eq!(names("extern \"C\" { fn a(b: u8); }"), strings(&["a"]));
        assert_eq!(
            names("cfg_if! { if #[c] { const A: u8 = 1; } else { fn b() {} } }"),
            strings(&["A", "b"])
        );
        assert_eq!(
            names("macro_rules! m { () => { fn x() {} } }"),
            strings(&["m"])
        );
        assert_eq!(
            names("pub const unsafe fn g() { fn h() {} }"),
            strings(&["g"])
        );
        assert_eq!(
            names("use a::b::{self, c::{self as d}, e};"),
            strings(&["b", "d", "e"])
        );
        // Anything in the file may come from a glob.
        let src = "#[cfg(target_arch = \"aarch64\")]\nuse arm::*;\nfn a() {}";
        let lines = arch_items(src.parse().unwrap(), ARCH_WORDS).lines;
        assert!(lines.contains(&(1, usize::MAX)), "{lines:?}");
    }

    #[test]
    fn changed_lines_are_read_from_hunk_headers() {
        let diff = "--- a/x\n+++ b/x\n@@ -3 +3,2 @@ fn a\n-x\n+y\n+z\n@@ -10,4 +11,0 @@\n-q\n";
        assert_eq!(
            changed_lines(diff, false).unwrap(),
            (vec![(3, 3), (10, 13)], vec![(10, 13)])
        );
        assert_eq!(
            changed_lines(diff, true).unwrap(),
            (vec![(3, 4)], vec![(3, 4)])
        );
        assert!(changed_lines("@@ garbled", true).is_err());
    }

    #[test]
    fn diff_facts_judge_the_changed_lines() {
        let dir = std::env::temp_dir().join(format!("narf-affected-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t.invalid"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        git(&["init", "-q"]);
        let commit = |text: &str, manifest: &str| {
            std::fs::write(dir.join("a.rs"), text).unwrap();
            std::fs::write(dir.join("b.toml"), manifest).unwrap();
            git(&["add", "-A"]);
            git(&["commit", "-q", "-m", "x"]);
            git(&["rev-parse", "HEAD"])
        };
        let gated = "#[cfg(target_arch = \"aarch64\")]\nfn a() {\n    1;\n}\n";
        let base = commit(&format!("{gated}fn b() {{\n    2;\n}}\n"), "k = 1");
        let plain = commit(&format!("{gated}fn b() {{\n    3;\n}}\n"), "k = 1");
        let gone = commit("fn b() {\n    3;\n}\n", "k = 1");
        let config = commit("fn b() {\n    3;\n}\n", "[target.'cfg(target_arch)']");
        let x86 = "#[cfg(target_arch = \"x86_64\")]\n";
        let old = commit(&format!("{x86}fn a() {{\n    1;\n}}\nfn b() {{}}\n"), "");
        let body = commit(&format!("{x86}fn a() {{\n    2;\n}}\nfn b() {{}}\n"), "");
        let taken = commit(&format!("{x86}fn b() {{}}\n"), "");
        let both = |t: &str, u: &str| {
            format!(
                "{x86}mod t {{\nfn a() {{}}\n{t}fn e() {{}}\n}}\nmod u {{\nfn b() {{}}\n{u}}}\n"
            )
        };
        let inside = commit(&both("fn c() {\n}\n", ""), "");
        let moved = commit(&both("// Moved.\n", "fn c() {\n}\n"), "");
        let shared = commit("fn s() {\n    1;\n}\nfn b() {}\n", "");
        let into = commit(
            &format!("{x86}mod t {{\nfn a() {{}}\nfn s() {{\n    1;\n}}\n}}\nfn b() {{}}\n"),
            "",
        );
        let grown = commit(
            &format!(
                "{x86}mod t {{\nfn a() {{}}\nfn n() {{}}\nfn s() {{\n    1;\n}}\n}}\nfn b() {{}}\n"
            ),
            "",
        );
        let off = commit(&format!("/*\n{gated}*/\nfn b() {{}}\n"), "");
        let on = commit(&format!("{gated}fn b() {{}}\n"), "");
        let binary = commit(&format!("{gated}// \0\n"), "");
        let edited = commit(&format!("{}// \0\n", gated.replace('1', "2")), "");
        let files = ["a.rs".to_string(), "b.toml".to_string()];
        let arch = |from: &str, to: &str| {
            diff_facts(&dir, from, to, &files)
                .unwrap()
                .arch_conditional_files
        };
        assert_eq!(arch(&base, &plain), strings(&[]), "only `b` changed");
        assert_eq!(arch(&plain, &gone), strings(&["a.rs"]), "removed code");
        assert_eq!(arch(&gone, &config), strings(&["b.toml"]), "not Rust");
        assert_eq!(arch(&old, &body), strings(&[]), "only x86_64 compiles it");
        assert_eq!(
            arch(&body, &taken),
            strings(&["a.rs"]),
            "the gate moved to `b`"
        );
        assert_eq!(arch(&inside, &moved), strings(&["a.rs"]), "out of `t`");
        assert_eq!(arch(&moved, &inside), strings(&["a.rs"]), "back into `t`");
        assert_eq!(arch(&shared, &into), strings(&["a.rs"]), "into `t`");
        assert_eq!(arch(&into, &grown), strings(&[]), "new code in `t`");
        assert_eq!(arch(&off, &on), strings(&["a.rs"]), "out of a comment");
        assert_eq!(arch(&binary, &edited), strings(&["a.rs"]), "a NUL byte");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mod_arch_gates_are_read_from_their_attributes() {
        let gated = |src: &str| {
            let mut out = Vec::new();
            let gate = |a: &str| a.contains("aarch64") || a.contains("not");
            gated_mods(src.parse().unwrap(), &gate, &mut out);
            out.into_iter()
                .map(|m| match m {
                    GatedMod::Named(n) => n,
                    GatedMod::At(p) => format!("at {p}"),
                })
                .collect::<Vec<_>>()
        };
        let src = r#"
            #[cfg(target_arch = "aarch64")]
            pub(crate) mod a;
            #[cfg(all(test, not(target_arch = "x86_64")))]
            #[allow(dead_code)]
            mod b;
            #[cfg(target_arch = "aarch64")]
            #[path = "../odd/c.rs"]
            mod c;
            #[cfg(target_arch = "x86_64")]
            mod x;
            #[cfg(target_arch = "aarch64")]
            fn not_a_module() {}
            mod plain;
            #[cfg(target_arch = "aarch64")]
            mod inline { mod inner; }
        "#;
        assert_eq!(gated(src), ["a", "b", "at ../odd/c.rs"]);
    }

    #[test]
    fn workspace_only_lockfile_change_is_scoped_to_its_crates() {
        let map = ModuleOnlyMap::default();
        let files = ["Cargo.lock", "userspace/Cargo.toml", "userspace/src/lib.rs"];
        let moved = facts_plan(&files, &DiffFacts::default(), &map);
        assert!(moved.full, "an external package may have moved");
        let facts = DiffFacts {
            lock_is_workspace_only: true,
            ..DiffFacts::default()
        };
        let p = facts_plan(&files, &facts, &map);
        assert!(!p.full, "{:?}", p.reasons);
        assert_eq!(p.changed_crates, strings(&["narf-userspace"]));
        assert!(p.run_feature_matrix);

        let member = "[[package]]\nname = \"narf-x\"\nversion = \"1.0.0\"\n";
        let external = |v: &str| {
            format!(
                "[[package]]\nname = \"log\"\nversion = \"{v}\"\n\
                 source = \"registry+x\"\nchecksum = \"c{v}\"\n"
            )
        };
        let before = external_packages(&external("0.4.1")).unwrap();
        let with_member = format!("{member}{}", external("0.4.1"));
        assert_eq!(before, external_packages(&with_member).unwrap());
        assert_ne!(before, external_packages(&external("0.4.2")).unwrap());
        assert!(external_packages("not toml [").is_err());
    }

    #[test]
    fn build_tool_change_runs_the_build_gates() {
        let map = ModuleOnlyMap::default();
        let mut crates = fixture();
        crates.push(ci("cargo-narf", "build/cargo-narf", &[]));
        let mut tags = tags();
        tags.insert("narf-frame".into(), strings(&["frame"]));
        // The planner and the clippy driver decide what runs; no kernel image
        // depends on them, and a clippy-driver change lints the kernel crate.
        for (file, lints) in [("affected.rs", false), ("ci_clippy.rs", true)] {
            let p = plan(
                &[format!("build/cargo-narf/src/dev/{file}")],
                &crates,
                &tags,
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(!p.full && !p.run_kernel_test && !p.run_boot_smoke, "{file}");
            assert!(!p.run_build_module && !p.run_release_smoke, "{file}");
            assert_eq!(p.run_clippy, lints, "{file}");
            assert_eq!(p.host_clippy_crates, strings(&["cargo-narf"]));
        }
        for file in [
            "build/cargo-narf/src/dev/frame_budget.rs",
            "build/frame-budget.txt",
            "configs/release.toml",
        ] {
            let p = plan(
                &[file.into()],
                &crates,
                &tags,
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(!p.full, "{file}: {:?}", p.reasons);
            assert!(p.run_boot_smoke && p.run_release_smoke && p.run_kernel_test);
            assert!(
                p.run_build_module && p.module_crates.is_empty(),
                "every .ko"
            );
            assert!(!p.run_musl_demo && !p.run_net_smoke && !p.run_native_ring);
            assert_eq!(p.test_arches, ["x86_64", "aarch64"]);
            assert_eq!(p.subsystems, strings(&["frame"]), "{file}");
        }
        // The harness that drives QEMU, and CI itself, stay full.
        for file in [
            "build/cargo-narf/src/dev.rs",
            ".github/actions/setup-qemu/action.yml",
        ] {
            assert!(
                facts_plan(&[file], &DiffFacts::default(), &map).full,
                "{file}"
            );
        }
        // A workflow this one never reads selects no kernel job.
        let p = facts_plan(
            &[".github/workflows/release.yml"],
            &DiffFacts::default(),
            &map,
        );
        assert!(!p.full && !p.docs_only && !p.run_kernel_test && !p.run_boot_smoke);
        assert_eq!(p.jobs(), ["fmt", "host-tests"]);
        // Nor does a file that only such a workflow uses, a manifest included.
        let p = facts_plan(
            &[
                "verification/data/rust-on-narf/run.sh",
                "verification/data/rust-on-narf/crate/Cargo.toml",
            ],
            &DiffFacts::default(),
            &map,
        );
        assert!(!p.full && !p.docs_only && p.changed_crates.is_empty());
        assert_eq!(p.jobs(), ["fmt", "host-tests"]);
    }

    #[test]
    fn module_builds_follow_what_each_ko_compiles() {
        let map = ModuleOnlyMap {
            module_builds: BTreeMap::from([
                (
                    "narf-drivers-net".into(),
                    strings(&["narf-drivers-net", "narf-lib"]),
                ),
                (
                    "narf-drivers-gpu".into(),
                    strings(&["narf-drivers-gpu", "narf-net"]),
                ),
            ]),
            ..ModuleOnlyMap::default()
        };
        let none = DiffFacts::default();
        let p = facts_plan(&["drivers/net/src/lib.rs"], &none, &map);
        assert!(p.run_build_module && p.run_release_smoke);
        assert_eq!(p.module_crates, strings(&["narf-drivers-net"]));
        // Reached through the module build, not through the crate's name.
        let p = facts_plan(&["net/src/lib.rs"], &none, &map);
        assert_eq!(p.module_crates, strings(&["narf-drivers-gpu"]));
        // Compiled into no `.ko`: no module build at all.
        let p = facts_plan(&["filesystem/src/lib.rs"], &none, &map);
        assert!(!p.run_build_module && !p.run_release_smoke);
    }

    #[test]
    fn module_build_inputs_drop_builtin_only_dependencies() {
        let dep = |name: &str, optional: bool| serde_json::json!({"name": name, "path": "x", "optional": optional, "kind": null});
        let json = serde_json::json!({"packages": [
            {"name": "drv", "features": {
                "default": ["builtin"], "builtin": ["dep:kernel"], "module": ["dep:rt", "codec/std"]},
             "dependencies": [dep("kernel", true), dep("rt", true), dep("codec", false),
                {"name": "harness", "path": "x", "optional": false, "kind": "dev"}]},
            {"name": "rt", "features": {}, "dependencies": [dep("rt-core", true)]},
            {"name": "rt-core", "features": {}, "dependencies": []},
            {"name": "codec", "features": {}, "dependencies": []},
            {"name": "kernel", "features": {}, "dependencies": []},
        ]});
        assert_eq!(
            module_build_inputs(&json),
            BTreeMap::from([("drv".into(), strings(&["codec", "drv", "rt", "rt-core"]))])
        );
    }

    #[test]
    fn second_nic_shard_follows_net_driver_changes() {
        for file in ["drivers/net/src/tests.rs", "drivers/net/e1000/src/e1000.rs"] {
            let p = plan(
                &[file.into()],
                &fixture(),
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(!p.full, "{file} must stay a scoped run");
            assert!(p.run_second_nic, "{file} must select the second-NIC shard");
            assert!(!p.run_large_memory && !p.run_xapic && !p.run_virtio_mmio && !p.run_user_mode);
        }
    }

    #[test]
    fn full_matrix_escape_hatches() {
        for event in ["schedule", "workflow_dispatch"] {
            let p = plan(
                &["README.md".into()],
                &fixture(),
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                event,
                false,
            );
            assert!(
                p.full
                    && p.run_large_memory
                    && p.run_xapic
                    && p.run_user_mode
                    && p.run_virtio_mmio
                    && p.run_second_nic
            );
            assert_eq!(p.clippy_crates.len(), fixture().len());
        }
        let p = plan(
            &[],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.full);
        let p = plan(
            &["README.md".into()],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            true,
        );
        assert!(p.full);
    }

    #[test]
    fn embedded_images_select_consumer_without_linting_enclosing_crate() {
        for path in [
            "userspace/shell/src/main.rs",
            "userspace/login-core/src/lib.rs",
            "narf-libc/src/lib.rs",
        ] {
            let p = plan(
                &[path.into()],
                &fixture(),
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(!p.full, "{path}");
            assert!(p.crates.contains(VERIFICATION));
            assert!(p.run_kernel_test && p.run_musl_demo && p.run_user_mode);
            assert!(p.clippy_crates.is_empty());
        }
    }

    #[test]
    fn runtime_build_script_edge_is_not_a_lint_target() {
        let mut crates = fixture();
        crates.push(ci("narf-user-runtime", "user-runtime", &[]));
        let p = plan(
            &["user-runtime/src/lib.rs".into()],
            &crates,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.crates.contains(VERIFICATION));
        assert_eq!(p.clippy_crates, strings(&["narf-user-runtime"]));
        assert!(p.run_musl_demo);
    }

    #[test]
    fn assets_are_build_inputs_and_deleted_manifests_force_full() {
        for path in ["filesystem/fixture.txt", "drivers/gpu/cursor.png"] {
            let p = plan(
                &[path.into()],
                &fixture(),
                &tags(),
                &BTreeMap::new(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(p.run_kernel_test && p.run_clippy);
        }
        let p = plan(
            &["drivers/gpu/deleted/Cargo.toml".into()],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.full);
    }

    #[test]
    fn host_and_loader_changes_have_separate_lint_gates() {
        let mut crates = fixture();
        crates.push(ci("cargo-narf", "build/cargo-narf", &[]));
        crates.push(ci("narf-boot-protocol", "boot/protocol", &[]));
        crates.push(ci("narf-ext4-host", "verification/ext4-host", &[]));
        let p = plan(
            &["build/cargo-narf/src/main.rs".into()],
            &crates,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.full);
        assert_eq!(p.host_clippy_crates, strings(&["cargo-narf"]));
        assert!(p.clippy_crates.is_empty());
        let p = plan(
            &["build/uefi-loader/src/main.rs".into()],
            &crates,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.run_uefi && !p.full && !p.run_clippy);
        let p = plan(
            &["boot/protocol/src/lib.rs".into()],
            &crates,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.run_uefi && p.run_boot_smoke && !p.run_clippy);
        assert_eq!(p.host_clippy_crates, strings(&["narf-boot-protocol"]));
        // The ext4 host harness is a std binary: it routes to the host
        // lint gate, never to the kernel-target clippy job (no `std`
        // there — see the main-oracle E0463 break from merged #2549).
        let p = plan(
            &["verification/ext4-host/src/main.rs".into()],
            &crates,
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.run_clippy);
        assert!(p.clippy_crates.is_empty());
        assert_eq!(p.host_clippy_crates, strings(&["narf-ext4-host"]));
    }

    #[test]
    fn compact_prefixes_preserve_exact_test_membership() {
        let selected = strings(&["drivers/usb/hid", "drivers/usb/uac", "audio/hda"]);
        let universe = strings(&[
            "drivers/usb/hid",
            "drivers/usb/uac",
            "audio/hda",
            "audio/sbc",
            "drivers/gpu",
        ]);
        let compact = compact_tags(selected.clone(), &universe);
        assert_eq!(compact, strings(&["drivers/usb", "audio/hda"]));
        for tag in universe {
            assert_eq!(
                selected.contains(&tag),
                compact
                    .iter()
                    .any(|t| tag == *t || tag.starts_with(&format!("{t}/")))
            );
        }
    }

    #[test]
    fn many_child_tags_fit_without_disabling_test_selection() {
        let cr = fixture();
        let mut tm = tags();
        tm.insert(
            "narf-filesystem".into(),
            (0..100).map(|i| format!("filesystem/area{i}")).collect(),
        );
        let p = plan(
            &["filesystem/src/lib.rs".into()],
            &cr,
            &tm,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.subsystems.contains("filesystem"));
        assert!(!p.full && !p.subsystems.is_empty());
    }

    #[test]
    fn registration_scan_ignores_examples_and_accepts_rust_macro_syntax() {
        let mut out = BTreeSet::new();
        extract_tags(
            r##"
            // kernel_test_in!("wrong/comment", test);
            /// kernel_test!(wrong);
            const EXAMPLE: &str = "kernel_test_in!(\"wrong/string\", test)";
            kernel_test_in ! { r#"audio/hda"#, test }
            fn nested() { narf_kernel_test::kernel_test_in!["filesystem", test]; }
            macro_rules! register { () => { kernel_test_in!("drivers/usb", test); } }
        "##,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, strings(&["audio/hda", "filesystem", "drivers/usb"]));
        assert!(extract_tags("fn broken(", &mut out).is_err());
    }

    #[test]
    fn github_outputs_are_consistent_json() {
        let p = plan(
            &["filesystem/src/lib.rs".into()],
            &fixture(),
            &tags(),
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        let json: serde_json::Value = serde_json::from_str(&plan_to_json(&p)).unwrap();
        let github = plan_to_github(&p);
        let outputs: BTreeMap<_, _> = github.lines().filter_map(|l| l.split_once('=')).collect();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(outputs["clippy_crates"]).unwrap(),
            json["clippy_crates"]
        );
        assert_eq!(outputs["run_musl_demo"], "true");
        assert_eq!(outputs["test_arches"], r#"["x86_64"]"#);
        assert_eq!(outputs["subsystems"], "filesystem,syscall_abi");
    }
    #[test]
    fn metadata_keeps_renamed_optional_build_and_target_edges() {
        let metadata = serde_json::json!({
            "workspace_root": "/workspace",
            "workspace_members": ["root", "child", "leaf"],
            "packages": [
                {"id": "root", "name": "root", "manifest_path": "/workspace/Cargo.toml",
                 "dependencies": [
                    {"name": "child", "rename": "renamed", "path": "/workspace/nested", "kind": "build", "optional": true, "target": "cfg(target_arch = \"aarch64\")"},
                    {"name": "external", "path": null}
                 ]},
                {"id": "child", "name": "child", "manifest_path": "/workspace/nested/Cargo.toml",
                 "dependencies": [{"name": "leaf", "path": "/workspace/nested/leaf", "kind": "dev"}]},
                {"id": "leaf", "name": "leaf", "manifest_path": "/workspace/nested/leaf/Cargo.toml", "dependencies": []},
                {"id": "external", "name": "external", "manifest_path": "/external/Cargo.toml"}
            ]
        });
        let crates = workspace_crates(&metadata).unwrap();
        assert_eq!(file_to_crate("src/lib.rs", &crates), Some("root"));
        assert_eq!(
            file_to_crate("nested/leaf/src/lib.rs", &crates),
            Some("leaf")
        );
        assert_eq!(
            file_to_crate("nested-extra/src/lib.rs", &crates),
            Some("root")
        );
        assert_eq!(
            reverse_closure(&strings(&["leaf"]), &crates),
            strings(&["root", "child", "leaf"])
        );
        assert!(!crates[0].deps.contains(&"external".into()));
    }

    /// Fixture graph for directory narrowing: wireless crate with two
    /// family tag sets, frame depending on it (so frame tags ride along
    /// on every narrowed run, as in production).
    fn wireless_crates() -> Vec<CrateInfo> {
        vec![
            ci("narf-lib", "lib", &[]),
            ci("narf-drivers-wireless", "drivers/wireless", &["narf-lib"]),
            ci("narf-frame", "frame", &["narf-drivers-wireless"]),
        ]
    }

    fn wireless_tags() -> BTreeMap<String, BTreeSet<String>> {
        let mut m = BTreeMap::new();
        m.insert(
            "narf-drivers-wireless".to_string(),
            strings(&[
                "drivers/wireless/rtw88",
                "drivers/wireless/rtw88/usb",
                "drivers/wireless/ath9k",
            ]),
        );
        m.insert("narf-frame".to_string(), strings(&["frame"]));
        m
    }

    fn wireless_dir_tags() -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
        let mut cells = BTreeMap::new();
        cells.insert(
            "src/rtw88".to_string(),
            strings(&["drivers/wireless/rtw88", "drivers/wireless/rtw88/usb"]),
        );
        cells.insert(
            "src/ath9k".to_string(),
            strings(&["drivers/wireless/ath9k"]),
        );
        cells.insert(
            "src".to_string(),
            strings(&[
                "drivers/wireless/rtw88",
                "drivers/wireless/rtw88/usb",
                "drivers/wireless/ath9k",
            ]),
        );
        let mut m = BTreeMap::new();
        m.insert("narf-drivers-wireless".to_string(), cells);
        m
    }

    #[test]
    fn single_family_wireless_change_narrows_to_family_plus_frame() {
        let cr = wireless_crates();
        let p = plan(
            &["drivers/wireless/src/rtw88/reserved_page_tests.rs".into()],
            &cr,
            &wireless_tags(),
            &wireless_dir_tags(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.full);
        assert!(p.run_kernel_test);
        // rtw88/usb folds into rtw88 (strict prefix present); ath9k and
        // every other family drop out; frame rides along via the closure.
        assert_eq!(p.subsystems, strings(&["drivers/wireless/rtw88", "frame"]));
    }

    #[test]
    fn deeper_file_in_same_family_stays_at_family_level() {
        // The cell is the first two segments below the crate dir, so a
        // file in a family subdir narrows to the family, not the subdir
        // (family-root test files register subdir-scoped tags).
        let cr = wireless_crates();
        let p = plan(
            &["drivers/wireless/src/rtw88/mac/x.rs".into()],
            &cr,
            &wireless_tags(),
            &wireless_dir_tags(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert_eq!(p.subsystems, strings(&["drivers/wireless/rtw88", "frame"]));
    }

    #[test]
    fn cross_family_and_shared_wireless_changes_stay_full_family_set() {
        let cr = wireless_crates();
        for files in [
            vec![
                "drivers/wireless/src/rtw88/x.rs",
                "drivers/wireless/src/ath9k/y.rs",
            ],
            vec!["drivers/wireless/src/lib.rs"],
            vec!["drivers/wireless/Cargo.toml"],
        ] {
            let p = plan(
                &files.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
                &cr,
                &wireless_tags(),
                &wireless_dir_tags(),
                &LeafDriverMap::default(),
                "pull_request",
                false,
            );
            assert!(!p.full);
            // Both families selected, so prefix collapse folds them all
            // the way to drivers (the whole wireless universe under that
            // prefix is selected); frame still rides along.
            assert!(p.subsystems.contains("drivers"));
            assert!(p.subsystems.contains("frame"));
        }
    }

    #[test]
    fn non_allowlisted_crate_ignores_dir_map() {
        // A dir map entry for a crate outside DIR_NARROW_CRATES must not
        // narrow it: the crate keeps its full tag set.
        let cr = fixture();
        let mut dirs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
        let mut gpu_cells = BTreeMap::new();
        gpu_cells.insert("src/amdgpu".to_string(), strings(&["drivers/gpu/amdgpu"]));
        dirs.insert("narf-drivers-gpu".to_string(), gpu_cells);
        let p = plan(
            &["drivers/gpu/src/amdgpu/x.rs".into()],
            &cr,
            &tags(),
            &dirs,
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(p.subsystems.contains("drivers"));
        assert!(
            !p.subsystems.contains("drivers/gpu/amdgpu"),
            "non-allowlisted crate must not narrow"
        );
    }

    // ── module-only short-circuit ─────────────────────────────────

    /// Three dual-build driver crates under the frame: `fixture-drv` is a
    /// kernel-test `.ko` fixture loaded by `modules/e2e/wired`, `stale-drv`
    /// a fixture whose mapped subsystem selects no test, `plain-drv` no
    /// fixture.
    fn module_fixture() -> (
        Vec<CrateInfo>,
        BTreeMap<String, BTreeSet<String>>,
        ModuleOnlyMap,
    ) {
        let crates = vec![
            ci("narf-lib", "lib", &[]),
            ci("narf-modules", "modules", &["narf-lib"]),
            ci("fixture-drv", "drivers/fixture", &["narf-lib"]),
            ci("plain-drv", "drivers/plain", &["narf-lib"]),
            ci("stale-drv", "drivers/stale", &["narf-lib"]),
            ci(
                "narf-drivers",
                "drivers",
                &["fixture-drv", "plain-drv", "stale-drv"],
            ),
            ci("narf-frame", "frame", &["narf-drivers", "narf-modules"]),
        ];
        let mut tags = BTreeMap::new();
        tags.insert(
            "narf-modules".to_string(),
            strings(&["modules/e2e", "modules/e2e/wired", "modules/kabi"]),
        );
        tags.insert("plain-drv".to_string(), strings(&["drivers/plain"]));
        tags.insert("fixture-drv".to_string(), strings(&["drivers/fixture"]));
        tags.insert("narf-frame".to_string(), strings(&["frame"]));
        let map = ModuleOnlyMap {
            files: strings(&[
                "drivers/fixture/src/module_probe.rs",
                "drivers/plain/src/module_probe.rs",
                "drivers/stale/src/module_probe.rs",
            ]),
            dirs: strings(&["drivers/plain/src/module_probe"]),
            module_builds: BTreeMap::new(),
            fixture_tests: BTreeMap::from([
                ("fixture-drv".to_string(), strings(&["modules/e2e/wired"])),
                ("stale-drv".to_string(), strings(&["modules/e2e/gone"])),
            ]),
        };
        (crates, tags, map)
    }

    fn fixture_map(rows: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        rows.iter()
            .map(|(c, tests)| (c.to_string(), strings(tests)))
            .collect()
    }

    fn module_plan(files: &[&str], event: &str, force_full: bool) -> Plan {
        let (crates, tags, map) = module_fixture();
        plan_with_modules(
            &files.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
            &crates,
            &tags,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            &map,
            &DiffFacts::default(),
            event,
            force_full,
        )
    }

    fn only_module_jobs(p: &Plan) -> bool {
        !p.full
            && !p.docs_only
            && !p.run_uefi
            && !p.run_boot_smoke
            && !p.run_gpu_tests
            && !p.run_musl_demo
            && !p.run_net_smoke
            && !p.run_feature_matrix
            && !p.run_large_memory
            && !p.run_xapic
            && !p.run_virtio_mmio
            && !p.run_second_nic
            && !p.run_user_mode
            && !p.run_native_ring
            && !p.run_release_smoke
            && !p.run_firmware_boot
            && !p.run_btrfs_host
            && !p.run_packaging
            && p.run_build_module
    }

    #[test]
    fn module_only_change_runs_only_module_tests() {
        // A non-fixture crate's `.ko`-only file (and a file in that
        // module's directory, plus docs): that crate's `.ko` build only.
        // Kernel-target clippy is dropped: its `builtin` contexts never
        // compile the changed files.
        let p = module_plan(
            &[
                "drivers/plain/src/module_probe.rs",
                "drivers/plain/src/module_probe/ring.rs",
                "drivers/plain/README.md",
            ],
            "pull_request",
            false,
        );
        assert!(p.module_only, "{:?}", p.reasons);
        assert!(only_module_jobs(&p));
        assert!(!p.run_kernel_test, "no kernel test loads plain-drv.ko");
        assert!(p.subsystems.is_empty());
        assert!(!p.run_clippy && p.clippy_crates.is_empty());
        assert_eq!(p.crates, strings(&["plain-drv"]));
        assert_eq!(p.module_crates, strings(&["plain-drv"]));
        assert_eq!(p.jobs(), ["fmt", "build-module"]);

        // A kernel-test fixture crate: only the subsystem that loads its
        // `.ko`, not the rest of `modules/e2e`.
        let p = module_plan(
            &["drivers/fixture/src/module_probe.rs"],
            "pull_request",
            false,
        );
        assert!(p.module_only);
        assert!(only_module_jobs(&p));
        assert!(p.run_kernel_test);
        assert_eq!(p.subsystems, strings(&["modules/e2e/wired"]));
        assert_eq!(p.module_crates, strings(&["fixture-drv"]));
        assert_eq!(p.jobs(), ["fmt", "build-module", "kernel-test"]);

        // The GitHub outputs carry what the workflow gates on.
        let outputs = plan_to_github(&p);
        assert!(outputs.lines().any(|l| l == "module_only=true"));
        assert!(outputs.lines().any(|l| l == "subsystems=modules/e2e/wired"));
        assert!(outputs
            .lines()
            .any(|l| l == r#"module_crates=["fixture-drv"]"#));
        assert!(outputs.lines().any(|l| l == "run_clippy=false"));
    }

    #[test]
    fn module_only_stale_fixture_subsystem_widens_to_all_module_e2e() {
        // A fixture row whose subsystem selects no scanned test must not
        // run nothing: it widens to the whole `modules/e2e` subtree.
        let p = module_plan(
            &["drivers/stale/src/module_probe.rs"],
            "pull_request",
            false,
        );
        assert!(p.module_only && p.run_kernel_test);
        assert_eq!(p.subsystems, strings(&["modules/e2e"]));

        // Beside a narrow one, the parent alone remains (it already
        // prefix-selects the child).
        let p = module_plan(
            &[
                "drivers/stale/src/module_probe.rs",
                "drivers/fixture/src/module_probe.rs",
            ],
            "pull_request",
            false,
        );
        assert!(p.module_only);
        assert_eq!(p.subsystems, strings(&["modules/e2e"]));
        assert_eq!(p.module_crates, strings(&["fixture-drv", "stale-drv"]));
    }

    #[test]
    fn module_crates_is_empty_outside_module_only_runs() {
        // An empty list with `run_build_module` set is what tells the job to
        // build every `.ko`; this fixture maps no module builds.
        for files in [
            &["drivers/plain/src/lib.rs"][..],
            &["drivers/plain/README.md"][..],
        ] {
            let p = module_plan(files, "pull_request", false);
            assert!(!p.module_only);
            assert!(p.module_crates.is_empty());
            assert!(plan_to_github(&p).lines().any(|l| l == "module_crates=[]"));
        }
        let p = module_plan(&["drivers/plain/src/module_probe.rs"], "push", false);
        assert!(p.full && p.run_build_module && p.module_crates.is_empty());
    }

    #[test]
    fn module_only_never_covers_shared_or_full_runs() {
        // One builtin file beside the `.ko`-only one: the normal closure.
        let p = module_plan(
            &[
                "drivers/plain/src/module_probe.rs",
                "drivers/plain/src/lib.rs",
            ],
            "pull_request",
            false,
        );
        assert!(!p.module_only);
        assert!(p.run_kernel_test && p.run_boot_smoke);

        // A non-Rust file inside a module-only directory is not covered.
        let p = module_plan(
            &["drivers/plain/src/module_probe/table.bin"],
            "pull_request",
            false,
        );
        assert!(!p.module_only);

        // A crate manifest is never module-only (features live there).
        let p = module_plan(
            &[
                "drivers/plain/src/module_probe.rs",
                "drivers/plain/Cargo.toml",
            ],
            "pull_request",
            false,
        );
        assert!(!p.module_only);
        assert!(p.run_kernel_test && p.run_boot_smoke);

        // A fixture driver's shared code runs its `.ko` tests as well as its
        // built-in ones.
        let (crates, tags, mut map) = module_fixture();
        map.module_builds
            .insert("fixture-drv".into(), strings(&["fixture-drv"]));
        let p = plan_with_modules(
            &["drivers/fixture/src/lib.rs".to_string()],
            &crates,
            &tags,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            &map,
            &DiffFacts::default(),
            "pull_request",
            false,
        );
        assert!(!p.module_only && p.run_kernel_test);
        assert!(
            p.subsystems.contains("modules/e2e/wired"),
            "{:?}",
            p.subsystems
        );

        // Infra rides along: full.
        let p = module_plan(
            &[
                "drivers/plain/src/module_probe.rs",
                ".github/workflows/ci.yml",
            ],
            "pull_request",
            false,
        );
        assert!(p.full && !p.module_only);

        // Docs alone stay docs-only, not module-only.
        let p = module_plan(&["drivers/plain/README.md"], "pull_request", false);
        assert!(p.docs_only && !p.module_only);

        // Pushes, nightlies, manual runs and `ci-full` stay full.
        for event in ["push", "schedule", "workflow_dispatch"] {
            let p = module_plan(&["drivers/plain/src/module_probe.rs"], event, false);
            assert!(p.full && !p.module_only, "{event} runs the full matrix");
        }
        let p = module_plan(&["drivers/plain/src/module_probe.rs"], "pull_request", true);
        assert!(p.full && !p.module_only);

        // The empty map (what `plan` passes) never short-circuits.
        let (crates, tags, _) = module_fixture();
        let p = plan(
            &["drivers/plain/src/module_probe.rs".to_string()],
            &crates,
            &tags,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            "pull_request",
            false,
        );
        assert!(!p.module_only && p.run_kernel_test);
    }

    #[test]
    fn module_only_fixture_without_e2e_tests_falls_through() {
        // If the scanned universe has no `modules/e2e` test, a fixture
        // change must not silently run nothing: take the normal closure.
        let (crates, mut tags, map) = module_fixture();
        tags.remove("narf-modules");
        let p = plan_with_modules(
            &["drivers/fixture/src/module_probe.rs".to_string()],
            &crates,
            &tags,
            &BTreeMap::new(),
            &LeafDriverMap::default(),
            &map,
            &DiffFacts::default(),
            "pull_request",
            false,
        );
        assert!(!p.module_only);
        assert!(p.run_kernel_test && p.run_boot_smoke);
    }

    fn decls(src: &str) -> ModDecls {
        let mut out = ModDecls::default();
        collect_mod_decls(src.parse().unwrap(), "c/src", false, true, &mut out);
        out
    }

    #[test]
    fn mod_decl_gates_follow_cfg_semantics() {
        let d = decls(
            r#"
            //! crate docs
            #![no_std]
            #[cfg(feature = "module")]
            mod module_probe;
            /// documented
            #[cfg(all(test, feature = "module"))]
            pub(crate) mod module_tests;
            #[cfg(any(feature = "builtin", feature = "module"))]
            mod either;
            #[cfg(not(feature = "builtin"))]
            mod not_builtin;
            #[cfg_attr(feature = "module", allow(dead_code))]
            mod hardware;
            #[cfg(feature = "builtin")]
            mod packet;
            #[cfg(feature = "module")]
            use foo::bar;
            mod after_use;
            #[cfg(feature = "module")]
            mod inline { mod nested; }
            "#,
        );
        let items: Vec<(String, String, bool)> = d.items;
        let gated = |name: &str| {
            items
                .iter()
                .find(|(_, n, _)| n == name)
                .unwrap_or_else(|| panic!("{name} not found"))
                .2
        };
        assert!(gated("module_probe"));
        assert!(gated("module_tests"));
        assert!(!gated("either"));
        assert!(!gated("not_builtin"));
        assert!(!gated("hardware"));
        assert!(!gated("packet"));
        assert!(
            !gated("after_use"),
            "a gated `use` must not leak onto the next item"
        );
        let nested = items.iter().find(|(_, n, _)| n == "nested").unwrap();
        assert_eq!(nested.0, "c/src/inline");
        assert!(nested.2, "children of a gated inline module are gated");
        assert!(d.other.is_empty());
    }

    #[test]
    fn mod_decls_in_macros_or_with_path_are_never_trusted() {
        let d = decls(
            r#"
            #[cfg(feature = "module")]
            #[path = "elsewhere.rs"]
            mod relocated;
            #[cfg(feature = "module")]
            #[cfg_attr(test, path = "t.rs")]
            mod maybe_relocated;
            cfg_if::cfg_if! {
                if #[cfg(feature = "module")] { mod in_macro; }
            }
            fn f() { mod in_fn; }
            "#,
        );
        assert!(d.items.is_empty(), "{:?}", d.items);
        let other: BTreeSet<String> = d.other.into_iter().map(|(_, n)| n).collect();
        assert_eq!(
            other,
            strings(&["relocated", "maybe_relocated", "in_macro", "in_fn"])
        );
    }

    /// Write `files` (repo-relative) under a fresh temp root.
    fn temp_tree(tag: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "narf-affected-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for (rel, text) in files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        root
    }

    #[test]
    fn scan_marks_only_files_no_builtin_build_compiles() {
        let root = temp_tree(
            "scan",
            &[
                (
                    "drv/src/lib.rs",
                    r#"
                    pub mod codec;
                    #[cfg(feature = "module")] mod module_probe;
                    #[cfg(feature = "builtin")] mod both;
                    #[cfg(feature = "module")] mod both;
                    #[cfg(feature = "module")] mod included;
                    pub mod sub;
                    "#,
                ),
                ("drv/src/codec.rs", ""),
                ("drv/src/module_probe.rs", "mod ring;"),
                ("drv/src/module_probe/ring.rs", ""),
                ("drv/src/both.rs", ""),
                ("drv/src/included.rs", ""),
                ("drv/src/sub.rs", r#"#[cfg(feature = "module")] mod kabi;"#),
                ("drv/src/sub/kabi.rs", ""),
                // Another crate pulls a gated file in by path: shared.
                (
                    "other/src/lib.rs",
                    r#"include!("../../drv/src/included.rs");"#,
                ),
                // Not a dual-build crate: never scanned for gates.
                ("single/src/lib.rs", r#"#[cfg(feature = "module")] mod m;"#),
                ("single/src/m.rs", ""),
            ],
        );
        let crates = vec![
            ci("drv", "drv", &[]),
            ci("other", "other", &[]),
            ci("single", "single", &[]),
        ];
        let map = scan_module_only(
            &root,
            &crates,
            &strings(&["drv"]),
            &fixture_map(&[("drv", &["modules/e2e/drv"])]),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&root);

        assert!(map.covers("drv/src/module_probe.rs"));
        assert!(map.covers("drv/src/module_probe/ring.rs"));
        assert!(
            map.covers("drv/src/sub/kabi.rs"),
            "a gated file below an ungated module is module-only"
        );
        assert!(!map.covers("drv/src/lib.rs"));
        assert!(!map.covers("drv/src/codec.rs"));
        assert!(!map.covers("drv/src/sub.rs"));
        assert!(
            !map.covers("drv/src/both.rs"),
            "declared ungated too, so the builtin build compiles it"
        );
        assert!(
            !map.covers("drv/src/included.rs"),
            "named by include! elsewhere"
        );
        assert!(!map.covers("single/src/m.rs"));
        assert_eq!(
            map.fixture_tests,
            fixture_map(&[("drv", &["modules/e2e/drv"])])
        );
    }

    #[test]
    fn dual_build_crates_drop_any_crate_whose_module_feature_can_turn_on() {
        let pkg = |id: &str, features: serde_json::Value, deps: serde_json::Value| {
            serde_json::json!({
                "id": id, "name": id, "features": features, "dependencies": deps,
                "targets": [{"kind": ["lib"]}],
            })
        };
        let dual = serde_json::json!({"builtin": [], "module": [], "default": ["builtin"]});
        let mut macro_pkg = pkg("macros", dual.clone(), serde_json::json!([]));
        macro_pkg["targets"] = serde_json::json!([{"kind": ["proc-macro"]}]);
        let json = serde_json::json!({
            "workspace_members": [
                "ok", "default-on", "via-dep", "via-feature", "via-alias",
                "macros", "user",
            ],
            "packages": [
                pkg("ok", dual.clone(), serde_json::json!([])),
                pkg(
                    "default-on",
                    serde_json::json!({"module": [], "ko": ["module"], "default": ["ko"]}),
                    serde_json::json!([]),
                ),
                pkg("via-dep", dual.clone(), serde_json::json!([])),
                pkg(
                    "via-feature",
                    serde_json::json!({"module": [], "glue": ["module"]}),
                    serde_json::json!([]),
                ),
                pkg("via-alias", dual.clone(), serde_json::json!([])),
                macro_pkg,
                pkg(
                    "user",
                    serde_json::json!({
                        "x": ["vf?/glue"],
                        "y": ["alias/module"],
                    }),
                    serde_json::json!([
                        {"name": "ok", "features": []},
                        {"name": "via-dep", "features": ["module"]},
                        {"name": "via-feature", "rename": "vf", "features": []},
                        {"name": "via-alias", "rename": "alias", "features": []},
                    ]),
                ),
            ],
        });
        assert_eq!(dual_build_crates(&json), strings(&["ok"]));
    }

    #[test]
    fn normalize_rel_resolves_dot_segments() {
        assert_eq!(
            normalize_rel("modules/src/../../drivers/gpu/src/ids.rs").as_deref(),
            Some("drivers/gpu/src/ids.rs")
        );
        assert_eq!(normalize_rel("a/./b//c.rs").as_deref(), Some("a/b/c.rs"));
        assert_eq!(normalize_rel("../outside.rs"), None);
    }

    /// The shipped tree: the scanner must find the known `.ko`-only files,
    /// keep every builtin entry point out, and agree with the kernel-test
    /// fixture list (every fixture is a dual-build workspace crate, so a
    /// renamed fixture cannot silently drop out of the `modules/e2e` gate).
    #[test]
    fn shipped_module_only_map_matches_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let metadata = load_metadata(&root).expect("metadata loads");
        let crates = workspace_crates(&metadata).expect("workspace loads");
        let dual = dual_build_crates(&metadata);
        let fixtures = shipped_fixture_tests();
        let (tag_map, _) = scan_test_tags(&root, &crates).expect("test tags scan");
        let universe: BTreeSet<String> = tag_map.values().flatten().cloned().collect();
        for (f, tests) in &fixtures {
            assert!(
                dual.contains(f),
                "kernel-test fixture {f} is not a dual-build crate"
            );
            // Each fixture is narrowed to its own smokes, and each of those
            // subsystems names real tests (else the planner widens it).
            assert!(
                !tests.contains(MODULE_E2E_TAG),
                "fixture {f} has no DRIVER_MODULE_FIXTURE_TESTS row"
            );
            for t in tests {
                assert!(
                    tag_selects_tests(t, &universe),
                    "fixture {f}'s subsystem {t} selects no kernel test"
                );
            }
        }
        // Every crate in a CI `.ko` list has a module build the planner can
        // see, or a change to it would build no `.ko` at all.
        let builds = module_build_inputs(&metadata);
        let ci = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci");
        let job = ci
            .split("\n  build-module:\n")
            .nth(1)
            .and_then(|rest| rest.split("\n  clippy-kernel:\n").next())
            .expect("build-module job in ci.yml");
        let listed: BTreeSet<&str> = job
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .flat_map(|l| l.split([' ', ';', '\\']))
            .filter(|w| w.starts_with("narf-"))
            .collect();
        assert!(listed.len() > 50, "only {} crates parsed", listed.len());
        for name in listed {
            assert!(builds.contains_key(name), "{name} has no `module` feature");
        }
        let map = scan_module_only(&root, &crates, &dual, &fixtures).expect("scan succeeds");
        for f in [
            "drivers/usb/ftdi/src/module_probe.rs",
            "drivers/net/e1000/src/module_probe.rs",
            "drivers/wireless/rtw/src/rtw88/usb_kabi.rs",
        ] {
            assert!(map.covers(f), "{f} should be module-only");
        }
        for f in [
            "drivers/usb/ftdi/src/lib.rs",
            "drivers/usb/ftdi/src/codec.rs",
            "drivers/net/e1000/src/lib.rs",
            "drivers/net/igc/src/hardware.rs",
            "modules/src/lib.rs",
        ] {
            assert!(!map.covers(f), "{f} is compiled into the kernel");
        }
        // Every covered file belongs to a dual-build crate.
        for f in map.files.iter().chain(&map.dirs) {
            let owner = file_to_crate(f, &crates).unwrap_or("<none>");
            assert!(dual.contains(owner), "{f} owned by non-dual-build {owner}");
        }
    }
}
// ── Whole-remainder consolidation (#3794) ──────────────────────────
//
// L0–L4 of the fan-out programme are in tree (affected matcher,
// enumerator, matrix fan-out, GPU on the shared artifact, budget
// fallback to ancestor prefixes), the release-config boot-smoke
// job runs, and the publish gate decision landed with the
// composition slice. The code-side remainder is L5 (finer group
// splits on re-measurement) plus the standing decisions the
// tracker left open, encoded with the leans already taken so
// Daniel flips a constant instead of re-litigating a design:
// matrix mode, phase-2 shape, artifact retention, and the
// publish dry-run state. Publishing itself and the history
// rewrite remain Daniel's calls and are not encoded as actions.

/// Kernel-test matrix shape (decision 1): one job per affected
/// tag up to the threshold, fixed groups beyond it.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MatrixMode {
    /// Mode A: one job per affected tag.
    PerTag,
    /// Mode B: the fixed group matrix, sharded.
    FixedGroups,
}

/// Tag count at which the matrix switches from per-tag jobs to
/// the fixed groups (the tracker's N=16 lean).
#[cfg(test)]
pub const MATRIX_PER_TAG_THRESHOLD: usize = 16;

/// Choose the matrix mode for an affected-tag count. A full run
/// always takes the fixed groups.
#[cfg(test)]
pub fn matrix_mode(affected_tags: usize, full_run: bool) -> MatrixMode {
    if full_run || affected_tags > MATRIX_PER_TAG_THRESHOLD {
        MatrixMode::FixedGroups
    } else {
        MatrixMode::PerTag
    }
}

/// Phase-2 shape (decision 2, option C as implemented): no
/// in-job phase 2; boot-smoke is standalone and the aggregate
/// runs the production boot only on the divergence where
/// kernel-test ran without boot-smoke.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase2Plan {
    /// Boot-smoke already ran standalone; aggregate does not
    /// repeat the production boot.
    StandaloneOnly,
    /// Kernel-test ran but boot-smoke did not (module-only /
    /// verification-only change): aggregate runs the production
    /// boot so the divergence is still covered.
    AggregateProductionBoot,
    /// Neither ran (docs-only): nothing to cover.
    Nothing,
}

/// Decide the phase-2 plan from what the fan-out ran.
#[cfg(test)]
pub fn phase2_plan(kernel_test_ran: bool, boot_smoke_ran: bool) -> Phase2Plan {
    match (kernel_test_ran, boot_smoke_ran) {
        (_, true) => Phase2Plan::StandaloneOnly,
        (true, false) => Phase2Plan::AggregateProductionBoot,
        (false, false) => Phase2Plan::Nothing,
    }
}

/// Artifact retention for the kernel-test image (decision 3):
/// one day, the musl precedent; post-mortem value does not pay
/// for a week of ~100 MB artifacts per run.
#[cfg(test)]
pub const KERNEL_TEST_ARTIFACT_RETENTION_DAYS: u32 = 1;

/// L5 group-split decision: a fixed group splits when its
/// measured duration exceeds the split threshold and it contains
/// a separable subsystem; splitting a group that is merely slow
/// because of one inseparable suite buys nothing.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GroupSplit {
    Keep,
    Split,
}

/// Duration above which a fixed group is a split candidate
/// (seconds; btrfs at its 900 s cap and wireless at ~15 min are
/// the named candidates).
#[cfg(test)]
pub const GROUP_SPLIT_THRESHOLD_SECS: u32 = 600;

/// Decide whether a fixed group splits on re-measurement.
#[cfg(test)]
pub fn group_split(measured_secs: u32, separable_subsystem: bool) -> GroupSplit {
    if measured_secs > GROUP_SPLIT_THRESHOLD_SECS && separable_subsystem {
        GroupSplit::Split
    } else {
        GroupSplit::Keep
    }
}

/// Publish dry-run state: what a release dispatch would do,
/// without dispatching. The bot cannot dispatch workflows and
/// publishing is Daniel's call; this only names the state.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PublishDryRun {
    /// No release exists and the workflow fix is in: a dispatch
    /// with the release version should publish.
    ReadyToDispatch,
    /// The release already exists; a dispatch would collide.
    AlreadyPublished,
    /// The release-config boot-smoke has not passed on this tip:
    /// do not dispatch.
    BlockedOnReleaseSmoke,
    /// The signed tag does not point at this tip: only Daniel
    /// signs, so the lane stops here.
    BlockedOnTag,
}

/// Decide the publish dry-run state.
#[cfg(test)]
pub fn publish_dry_run(
    release_exists: bool,
    release_smoke_passed: bool,
    tag_points_at_tip: bool,
) -> PublishDryRun {
    if release_exists {
        return PublishDryRun::AlreadyPublished;
    }
    if !tag_points_at_tip {
        return PublishDryRun::BlockedOnTag;
    }
    if !release_smoke_passed {
        return PublishDryRun::BlockedOnReleaseSmoke;
    }
    PublishDryRun::ReadyToDispatch
}

#[cfg(test)]
mod lane9_ci_release_remainder_tests {
    use super::*;

    #[test]
    fn matrix_and_phase2() {
        assert_eq!(matrix_mode(4, false), MatrixMode::PerTag);
        assert_eq!(matrix_mode(40, false), MatrixMode::FixedGroups);
        assert_eq!(matrix_mode(4, true), MatrixMode::FixedGroups);
        assert_eq!(phase2_plan(true, true), Phase2Plan::StandaloneOnly);
        assert_eq!(
            phase2_plan(true, false),
            Phase2Plan::AggregateProductionBoot
        );
        assert_eq!(phase2_plan(false, false), Phase2Plan::Nothing);
        assert_eq!(KERNEL_TEST_ARTIFACT_RETENTION_DAYS, 1);
    }

    #[test]
    fn split_and_publish() {
        assert_eq!(group_split(900, true), GroupSplit::Split);
        assert_eq!(group_split(900, false), GroupSplit::Keep);
        assert_eq!(group_split(300, true), GroupSplit::Keep);
        assert_eq!(
            publish_dry_run(false, true, true),
            PublishDryRun::ReadyToDispatch
        );
        assert_eq!(
            publish_dry_run(true, true, true),
            PublishDryRun::AlreadyPublished
        );
        assert_eq!(
            publish_dry_run(false, false, true),
            PublishDryRun::BlockedOnReleaseSmoke
        );
        assert_eq!(
            publish_dry_run(false, true, false),
            PublishDryRun::BlockedOnTag
        );
    }
}

// ── Closes-whole consumer wiring (#3794) ────────────────────────────
// The fan-out consumer: matrix mode, phase-2 plan, L5 group split,
// artifact retention and publish dry-run state decided together
// with the standing leans. Publishing and the history rewrite stay
// Daniel's calls; the dry-run input in release.yml exercises the
// publish path without publishing.

/// CI/release consumer plan for one fan-out/publish decision.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CiReleaseConsumer {
    /// Matrix shape for the affected tags.
    pub matrix: MatrixMode,
    /// Phase-2 coverage plan.
    pub phase2: Phase2Plan,
    /// L5 split verdict for the measured group.
    pub split: GroupSplit,
    /// Kernel-test artifact retention in days.
    pub retention_days: u32,
    /// Publish dry-run state.
    pub publish: PublishDryRun,
}

/// Build the CI/release consumer plan.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn ci_release_consumer(
    affected_tags: usize,
    full_run: bool,
    kernel_test_ran: bool,
    boot_smoke_ran: bool,
    group_measured_secs: u32,
    group_separable: bool,
    release_exists: bool,
    release_smoke_passed: bool,
    tag_points_at_tip: bool,
) -> CiReleaseConsumer {
    CiReleaseConsumer {
        matrix: matrix_mode(affected_tags, full_run),
        phase2: phase2_plan(kernel_test_ran, boot_smoke_ran),
        split: group_split(group_measured_secs, group_separable),
        retention_days: KERNEL_TEST_ARTIFACT_RETENTION_DAYS,
        publish: publish_dry_run(release_exists, release_smoke_passed, tag_points_at_tip),
    }
}

#[cfg(test)]
mod closes_ci_release_wiring_tests {
    use super::*;

    #[test]
    fn consumer_plan_standing_decisions() {
        let c = ci_release_consumer(4, false, true, true, 900, true, false, true, true);
        assert_eq!(c.matrix, MatrixMode::PerTag);
        assert_eq!(c.phase2, Phase2Plan::StandaloneOnly);
        assert_eq!(c.split, GroupSplit::Split);
        assert_eq!(c.retention_days, 1);
        assert_eq!(c.publish, PublishDryRun::ReadyToDispatch);
        let c = ci_release_consumer(40, true, true, false, 300, true, false, false, true);
        assert_eq!(c.matrix, MatrixMode::FixedGroups);
        assert_eq!(c.phase2, Phase2Plan::AggregateProductionBoot);
        assert_eq!(c.split, GroupSplit::Keep);
        assert_eq!(c.publish, PublishDryRun::BlockedOnReleaseSmoke);
    }
}
