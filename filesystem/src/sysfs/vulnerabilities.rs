// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF per-CPU policy: arch/src/speculation.rs. Linux CPU vulnerability ABI:
// drivers/base/cpu.c and arch/x86/kernel/cpu/bugs.c. See LICENSES.md.

//! Linux CPU vulnerability ABI consumed by util-linux lscpu.
//! Each read samples the current online set and published register readbacks.

use super::{get_or_create_child, kobject_add_attr, Kobject};
use crate::procfs::vulnerability_facts;
use alloc::{format, string::String};
use narf_arch::speculation::{self, State, X86Controls};
use narf_arch::x86_64::cpu_bugs::{
    CpuBug, CpuFacts, ARCH_CAP_GDS_NO, ARCH_CAP_IBRS_ALL, ARCH_CAP_ITS_NO, ARCH_CAP_MMIO_NO,
    ARCH_CAP_RFDS_CLEAR, ARCH_CAP_RFDS_NO, ARCH_CAP_TAA_NO, ARCH_CAP_TSX_CTRL_MSR,
};
use narf_arch::x86_64::ident::Vendor;
use narf_arch::x86_64::spec_ctrl::{
    spectre_v2_bug_present, spectre_v2_status, ssb_status, SpectreV2Status, SsbMode, SsbStatus,
};
use narf_lib::cpumask::CpuMask;
use narf_lib::tcb_arena::TcbArc;

#[derive(Clone, Copy)]
enum Vulnerability {
    SpectreV2,
    StoreBypass,
}

// Linux drivers/base/cpu.c and arch/x86/kernel/cpu/bugs.c (cpu_show_common).
// A flaw the CPU has is reported with what is done about it
// (`CpuFacts::mitigation`). `Not affected` needs positive evidence, which
// Linux does not ask for where it lists the affected models: a model on
// neither side stays `Unknown`.
#[derive(Clone, Copy)]
enum HardwareIssue {
    Flaw(CpuBug),
    Unassessed,
    Ghostwrite,
}

const HARDWARE_REPORTS: &[(&str, HardwareIssue)] = &[
    ("meltdown", HardwareIssue::Flaw(CpuBug::Meltdown)),
    ("spectre_v1", HardwareIssue::Flaw(CpuBug::SpectreV1)),
    ("l1tf", HardwareIssue::Flaw(CpuBug::L1tf)),
    ("mds", HardwareIssue::Flaw(CpuBug::Mds)),
    ("tsx_async_abort", HardwareIssue::Flaw(CpuBug::Taa)),
    ("itlb_multihit", HardwareIssue::Flaw(CpuBug::ItlbMultihit)),
    ("srbds", HardwareIssue::Flaw(CpuBug::Srbds)),
    (
        "mmio_stale_data",
        HardwareIssue::Flaw(CpuBug::MmioStaleData),
    ),
    ("retbleed", HardwareIssue::Flaw(CpuBug::Retbleed)),
    ("spec_rstack_overflow", HardwareIssue::Flaw(CpuBug::Srso)),
    ("gather_data_sampling", HardwareIssue::Flaw(CpuBug::Gds)),
    ("reg_file_data_sampling", HardwareIssue::Flaw(CpuBug::Rfds)),
    ("ghostwrite", HardwareIssue::Ghostwrite),
    ("old_microcode", HardwareIssue::Unassessed),
    (
        "indirect_target_selection",
        HardwareIssue::Flaw(CpuBug::Its),
    ),
    ("tsa", HardwareIssue::Flaw(CpuBug::Tsa)),
    ("vmscape", HardwareIssue::Flaw(CpuBug::Vmscape)),
];

/// Whether something the CPU enumerates, or its model, rules `bug` out.
fn immune(bug: CpuBug, facts: CpuFacts) -> bool {
    if facts.bugs().has(bug) {
        return false;
    }
    let amd = matches!(facts.vendor, Vendor::Amd | Vendor::Hygon);
    let intel = facts.vendor == Vendor::Intel;
    // Linux's generic AMD/Hygon whitelist covers only selected issues.
    // For model-table exclusions, require a native family actually
    // enumerated in cpu_vuln_blacklist. Future families stay unassessed.
    let known_native_amd = !facts.hypervisor
        && matches!(
            (facts.vendor, facts.family),
            (Vendor::Amd, 0x15 | 0x16 | 0x17 | 0x19 | 0x1a) | (Vendor::Hygon, 0x18)
        );
    // The bit reads as zero, which a read that faulted does not say.
    let clear = |bit: u64| facts.arch_caps.is_some_and(|caps| caps & bit == 0);
    match bug {
        // Assumed of every CPU that nothing rules out.
        CpuBug::Meltdown
        | CpuBug::SpectreV1
        | CpuBug::L1tf
        | CpuBug::Mds
        | CpuBug::ItlbMultihit => true,
        CpuBug::Taa => {
            facts.arch_cap(ARCH_CAP_TAA_NO)
                || (known_native_amd && !facts.rtm && clear(ARCH_CAP_TSX_CTRL_MSR))
        }
        CpuBug::Srbds => known_native_amd,
        CpuBug::MmioStaleData => amd || facts.arch_cap(ARCH_CAP_MMIO_NO),
        CpuBug::Retbleed => facts.btc_no,
        CpuBug::Srso => intel || facts.srso_no,
        CpuBug::Gds => known_native_amd || facts.arch_cap(ARCH_CAP_GDS_NO),
        // RFDS_CLEAR can enumerate susceptibility.
        CpuBug::Rfds => {
            facts.arch_cap(ARCH_CAP_RFDS_NO) || (known_native_amd && clear(ARCH_CAP_RFDS_CLEAR))
        }
        CpuBug::Its => amd || facts.arch_cap(ARCH_CAP_ITS_NO),
        CpuBug::Tsa => intel || facts.tsa_no,
        _ => false,
    }
}

impl HardwareIssue {
    /// The system's line: of the online CPUs that have the flaw, the least
    /// mitigated answers for it, whatever is known of the others; without one,
    /// every online CPU must be known not to have it. `ibrs` is a CPU's
    /// verified `SPEC_CTRL.IBRS`, and `smt` Linux's `sched_smt_active()`.
    fn status(
        self,
        online: CpuMask,
        get: impl Fn(usize) -> Option<CpuFacts>,
        ibrs: impl Fn(usize) -> bool,
        smt: bool,
    ) -> String {
        const UNVERIFIED: &str = "Unknown: CPU susceptibility or mitigation unverified\n";
        let bug = match self {
            // The attribute is RISC-V's.
            Self::Ghostwrite => return "Not affected\n".into(),
            _ if online.is_empty() => return "Unknown: no online CPUs\n".into(),
            Self::Unassessed => return UNVERIFIED.into(),
            Self::Flaw(bug) => bug,
        };
        let mut worst: Option<(CpuFacts, &'static str)> = None;
        let mut all_immune = true;
        for cpu in online.iter() {
            let Some(facts) = get(cpu) else {
                all_immune = false;
                continue;
            };
            if !facts.bugs().has(bug) {
                all_immune &= immune(bug, facts);
                continue;
            }
            let line = facts.mitigation(bug, ibrs(cpu));
            // CPUs that differ are only as good as the unmitigated one.
            if worst.is_none_or(|(_, prior)| severity(line) > severity(prior)) {
                worst = Some((facts, line));
            }
        }
        match worst {
            // Linux `mds_show_state`. Without a mitigation, a CPU open only
            // to MSBDS is open across threads too.
            Some((facts, line)) if bug == CpuBug::Mds => {
                let smt = if facts.hypervisor {
                    "Host state unknown"
                } else if smt || facts.bugs().has(CpuBug::MsbdsOnly) {
                    "vulnerable"
                } else {
                    "disabled"
                };
                format!("{line}; SMT {smt}\n")
            }
            Some((_, line)) => format!("{line}\n"),
            None if all_immune => "Not affected\n".into(),
            None => UNVERIFIED.into(),
        }
    }
}

/// Orders the status lines of [`CpuFacts::mitigation`], the most exposed
/// last.
fn severity(line: &str) -> u8 {
    if line.contains("Mitigation") {
        0
    } else if line.starts_with("Unknown") {
        1
    } else {
        2
    }
}

/// `spec_store_bypass` when no CPU's controls bear on the answer: Linux
/// `cpu_show_common` reports `Not affected` without the flaw, and
/// `ssb_strings[SPEC_STORE_BYPASS_NONE]` when nothing mitigates it.
fn store_bypass_unconditional(ssb: SsbStatus) -> Option<&'static str> {
    if !ssb.bug {
        Some("Not affected\n")
    } else if ssb.mode == SsbMode::None {
        Some("Vulnerable\n")
    } else {
        None
    }
}

/// What the system selected at boot, which every CPU's line is read against.
#[derive(Clone, Copy)]
struct Selected {
    /// The Speculative Store Bypass mode.
    ssb: SsbStatus,
    /// What `mitigations=` left of the Spectre v2 baseline.
    spectre_v2: SpectreV2Status,
    /// The boot CPU has the Spectre v2 flaw (Linux `X86_BUG_SPECTRE_V2`).
    spectre_v2_bug: bool,
    /// An online CPU has the legacy IBRS ([`CpuFacts::legacy_ibrs`]).
    legacy_ibrs: bool,
}

/// A CPU's verified controls. One that has no speculation control at all
/// runs without any.
fn live_controls(cpu: usize) -> Option<X86Controls> {
    match speculation::state(cpu) {
        State::Unsupported => Some(X86Controls::default()),
        _ => speculation::x86_controls(cpu),
    }
}

impl Selected {
    fn live(online: CpuMask) -> Self {
        Self {
            ssb: ssb_status(),
            spectre_v2: spectre_v2_status(),
            spectre_v2_bug: spectre_v2_bug_present(),
            legacy_ibrs: online
                .iter()
                .any(|cpu| vulnerability_facts(cpu).is_some_and(|facts| facts.legacy_ibrs())),
        }
    }
}

impl Vulnerability {
    /// One CPU's line. A Speculative Store Bypass mode is reported only
    /// where the CPU's verified controls carry it out: SSBD in the baseline
    /// for `Disable`, an armed task switch for the per-task modes.
    fn describe(self, controls: X86Controls, selected: Selected) -> &'static str {
        let ssb = selected.ssb;
        if let (Self::StoreBypass, Some(line)) = (self, store_bypass_unconditional(ssb)) {
            return line;
        }
        // This CPU runs without a kernel mitigation, whether it was
        // deselected (`mitigations=off`, both the user-to-kernel and
        // guest-to-host vectors, or `speculation_control`) or the CPU has
        // none: Linux's `spectre_v2_strings[SPECTRE_V2_NONE]`, with its IBPB
        // and STIBP states.
        if matches!(self, Self::SpectreV2)
            && !controls.auto_ibrs
            && (!controls.ibrs || selected.legacy_ibrs)
        {
            return if !selected.spectre_v2_bug {
                "Not affected\n"
            } else if controls.stibp {
                "Vulnerable; IBPB: disabled; STIBP: always-on\n"
            } else {
                "Vulnerable; IBPB: disabled; STIBP: disabled\n"
            };
        }
        match self {
            Self::SpectreV2 if controls.auto_ibrs && controls.stibp => {
                "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: always-on\n"
            }
            // STIBP was deselected (both the user-to-user and
            // guest-to-guest vectors, or `no_cross_thread`).
            Self::SpectreV2 if controls.auto_ibrs && !selected.spectre_v2.stibp => {
                "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: disabled\n"
            }
            Self::SpectreV2 if controls.auto_ibrs => {
                "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: unverified\n"
            }
            // Neither AutoIBRS nor known to be the legacy control. What
            // enhanced IBRS leaves open (BHI, PBRSB) is not assessed.
            Self::SpectreV2 if controls.stibp => {
                "Unknown: IBRS enabled, kernel-entry protection unverified; STIBP: always-on\n"
            }
            Self::SpectreV2 => "Unknown: IBRS enabled, kernel-entry protection unverified\n",
            // Linux `ssb_strings[]`, each with its newline.
            Self::StoreBypass => match ssb.mode {
                SsbMode::Disable if controls.ssbd => {
                    "Mitigation: Speculative Store Bypass disabled\n"
                }
                SsbMode::Prctl if controls.ssbd_switch => {
                    "Mitigation: Speculative Store Bypass disabled via prctl\n"
                }
                SsbMode::Seccomp if controls.ssbd_switch => {
                    "Mitigation: Speculative Store Bypass disabled via prctl and seccomp\n"
                }
                _ if !controls.ssbd && !controls.ssbd_switch => "Vulnerable\n",
                _ => "Unknown: SSBD control unverified on this CPU\n",
            },
        }
    }

    fn status(
        self,
        online: CpuMask,
        get: impl Fn(usize) -> Option<X86Controls>,
        selected: Selected,
    ) -> &'static str {
        if let (Self::StoreBypass, Some(line)) = (self, store_bypass_unconditional(selected.ssb)) {
            return line;
        }
        let mut result = None;
        for cpu in online.iter() {
            let Some(controls) = get(cpu) else {
                return "Unknown: controls unverified on one or more online CPUs\n";
            };
            let current = self.describe(controls, selected);
            if result.is_some_and(|prior| prior != current) {
                return "Unknown: mitigation state differs across online CPUs\n";
            }
            result = Some(current);
        }
        result.unwrap_or("Unknown: no online CPUs\n")
    }
}

pub(super) fn populate(cpu_dir: &TcbArc<Kobject>, online_mask: fn() -> CpuMask) {
    let dir = get_or_create_child(cpu_dir, "vulnerabilities");
    for (name, issue) in [
        ("spectre_v2", Vulnerability::SpectreV2),
        ("spec_store_bypass", Vulnerability::StoreBypass),
    ] {
        kobject_add_attr(&dir, name, move || {
            let online = online_mask();
            issue
                .status(online, live_controls, Selected::live(online))
                .into()
        });
    }
    for &(name, issue) in HARDWARE_REPORTS {
        kobject_add_attr(&dir, name, move || {
            issue.status(
                online_mask(),
                vulnerability_facts,
                |cpu| live_controls(cpu).is_some_and(|controls| controls.ibrs),
                narf_scheduler::current().smt_active(),
            )
        });
    }
}

fn smoke_sysfs_vulnerability_reports() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let enabled = X86Controls {
        auto_ibrs: true,
        stibp: true,
        ssbd: true,
        ibrs: false,
        ssbd_switch: false,
    };
    let disabled = X86Controls::default();
    let get = |cpu| match cpu {
        0 | 3 => Some(enabled),
        2 => Some(disabled),
        _ => None,
    };
    let auto = SpectreV2Status {
        kernel: true,
        stibp: true,
    };
    let on = Selected {
        ssb: SsbStatus {
            mode: SsbMode::Disable,
            bug: true,
        },
        spectre_v2: auto,
        spectre_v2_bug: true,
        legacy_ibrs: false,
    };
    if Vulnerability::SpectreV2.status(CpuMask::from_u64(0b1001), get, on)
        != "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: always-on\n"
        || Vulnerability::StoreBypass.status(CpuMask::from_u64(0b1001), get, on)
            != "Mitigation: Speculative Store Bypass disabled\n"
    {
        return TestResult::Fail("offline CPUs affected a vulnerability result");
    }
    for mask in [0, 0b0011, 0b1101].map(CpuMask::from_u64) {
        if !Vulnerability::SpectreV2
            .status(mask, get, on)
            .starts_with("Unknown")
            || !Vulnerability::StoreBypass
                .status(mask, get, on)
                .starts_with("Unknown")
        {
            return TestResult::Fail("empty, unknown or mixed CPU set reported a mitigation");
        }
    }
    let root = Kobject::new_root("cpu");
    populate(&root, || CpuMask::single(0));
    let Some(dir) = root.get_child("vulnerabilities") else {
        return TestResult::Fail("missing Linux vulnerabilities directory");
    };
    for name in ["spectre_v2", "spec_store_bypass"] {
        if !dir.attr_show(name).is_some_and(|v| v.ends_with('\n')) {
            return TestResult::Fail("missing Linux vulnerability status line");
        }
    }
    for &(name, _) in HARDWARE_REPORTS {
        if !dir.attr_show(name).is_some_and(|v| v.ends_with('\n')) || dir.attr_is_writable(name) {
            return TestResult::Fail("missing or writable Linux CPU vulnerability attribute");
        }
    }
    if dir.attr_names().len() != 19 {
        return TestResult::Fail("Linux vulnerability attribute count changed");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_vulnerability_reports);

/// `spec_store_bypass` carries Linux's `ssb_strings[]` for each mode, and a
/// mode is claimed only where the CPUs' verified controls carry it out.
fn smoke_sysfs_spec_store_bypass_modes() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // The baseline of the default mode: no SSBD, an armed task switch.
    let switching = X86Controls {
        auto_ibrs: true,
        stibp: true,
        ssbd: false,
        ibrs: false,
        ssbd_switch: true,
    };
    let always = X86Controls {
        ssbd: true,
        ssbd_switch: false,
        ..switching
    };
    let all = |controls: X86Controls| move |_cpu: usize| Some(controls);
    let system = |mode: SsbMode, bug: bool| Selected {
        ssb: SsbStatus { mode, bug },
        spectre_v2: SpectreV2Status {
            kernel: true,
            stibp: true,
        },
        spectre_v2_bug: true,
        legacy_ibrs: false,
    };
    let status = |mode: SsbMode, bug: bool, controls: X86Controls| {
        Vulnerability::StoreBypass.status(CpuMask::from_u64(0b11), all(controls), system(mode, bug))
    };
    for (mode, controls, want) in [
        (
            SsbMode::Prctl,
            switching,
            "Mitigation: Speculative Store Bypass disabled via prctl\n",
        ),
        (
            SsbMode::Seccomp,
            switching,
            "Mitigation: Speculative Store Bypass disabled via prctl and seccomp\n",
        ),
        (
            SsbMode::Disable,
            always,
            "Mitigation: Speculative Store Bypass disabled\n",
        ),
        (SsbMode::None, switching, "Vulnerable\n"),
    ] {
        if status(mode, true, controls) != want {
            return TestResult::Fail("spec_store_bypass does not carry Linux's string for a mode");
        }
    }
    // Without the flaw the mode and the controls do not matter, and neither
    // does a CPU with no SPEC_CTRL at all.
    let none = |_cpu: usize| None;
    let unaffected = system(SsbMode::None, false);
    let vulnerable = system(SsbMode::None, true);
    if status(SsbMode::None, false, X86Controls::default()) != "Not affected\n"
        || Vulnerability::StoreBypass.status(CpuMask::from_u64(0b1), none, unaffected)
            != "Not affected\n"
        || Vulnerability::StoreBypass.status(CpuMask::from_u64(0b1), none, vulnerable)
            != "Vulnerable\n"
    {
        return TestResult::Fail("spec_store_bypass misreports an unaffected or unmitigated CPU");
    }
    // A mode the CPUs do not carry out is not reported: always-on SSBD is
    // not per-task control, and the reverse.
    if !status(SsbMode::Prctl, true, always).starts_with("Unknown")
        || !status(SsbMode::Seccomp, true, always).starts_with("Unknown")
        || !status(SsbMode::Disable, true, switching).starts_with("Unknown")
    {
        return TestResult::Fail("spec_store_bypass claimed a mode no CPU control backs");
    }
    // Verified to have neither, the CPU is open to the flaw.
    if status(SsbMode::Prctl, true, X86Controls::default()) != "Vulnerable\n" {
        return TestResult::Fail("spec_store_bypass hid a CPU without any SSBD");
    }
    // One CPU that cannot switch SSBD makes the per-task claim unknown.
    let mixed = |cpu: usize| Some(if cpu == 0 { switching } else { always });
    let prctl = system(SsbMode::Prctl, true);
    if !Vulnerability::StoreBypass
        .status(CpuMask::from_u64(0b11), mixed, prctl)
        .starts_with("Unknown")
    {
        return TestResult::Fail("spec_store_bypass hid a CPU without per-task SSBD");
    }
    // The live attribute is the live mode's line.
    let root = Kobject::new_root("cpu");
    populate(&root, || CpuMask::single(0));
    let live = root
        .get_child("vulnerabilities")
        .and_then(|dir| dir.attr_show("spec_store_bypass"));
    let online = CpuMask::single(0);
    let want = Vulnerability::StoreBypass.status(online, live_controls, Selected::live(online));
    if live.as_deref() != Some(want) {
        return TestResult::Fail("spec_store_bypass attribute does not report the live mode");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_spec_store_bypass_modes
);

/// `spectre_v2` follows what `mitigations=` selected: a deselected kernel
/// mitigation reads as Linux's `Vulnerable` line with its IBPB and STIBP
/// states, and a deselected STIBP reads `disabled`, not `unverified`.
fn smoke_sysfs_spectre_v2_follows_mitigations() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let ssb = SsbStatus {
        mode: SsbMode::None,
        bug: true,
    };
    let system = |kernel: bool, stibp: bool, bug: bool| Selected {
        ssb,
        spectre_v2: SpectreV2Status { kernel, stibp },
        spectre_v2_bug: bug,
        legacy_ibrs: false,
    };
    let none = X86Controls::default();
    let stibp_only = X86Controls {
        stibp: true,
        ..none
    };
    let auto_ibrs = X86Controls {
        auto_ibrs: true,
        ..none
    };
    let full = X86Controls {
        auto_ibrs: true,
        stibp: true,
        ..none
    };
    let status = |controls: X86Controls, selected: Selected| {
        Vulnerability::SpectreV2.status(
            CpuMask::from_u64(0b11),
            move |_cpu: usize| Some(controls),
            selected,
        )
    };
    for (controls, selected, want) in [
        // mitigations=off.
        (
            none,
            system(false, false, true),
            "Vulnerable; IBPB: disabled; STIBP: disabled\n",
        ),
        (none, system(false, false, false), "Not affected\n"),
        // mitigations=auto,no_user_kernel,no_guest_host: STIBP stays.
        (
            stibp_only,
            system(false, true, true),
            "Vulnerable; IBPB: disabled; STIBP: always-on\n",
        ),
        // mitigations=auto,no_cross_thread, or no_user_user,no_guest_guest.
        (
            auto_ibrs,
            system(true, false, true),
            "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: disabled\n",
        ),
        // The default.
        (
            full,
            system(true, true, true),
            "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: always-on\n",
        ),
        // A CPU that kept Automatic IBRS although it was deselected says so.
        (
            full,
            system(false, false, true),
            "Mitigation: AMD Automatic IBRS; IBPB: disabled; STIBP: always-on\n",
        ),
    ] {
        if status(controls, selected) != want {
            return TestResult::Fail("spectre_v2 does not follow the mitigations= selection");
        }
    }
    // A selected mitigation that the CPUs are known to run without leaves
    // them as open as a deselected one.
    if status(none, system(true, true, true)) != "Vulnerable; IBPB: disabled; STIBP: disabled\n"
        || !status(auto_ibrs, system(true, true, true)).ends_with("STIBP: unverified\n")
    {
        return TestResult::Fail("spectre_v2 misreports a selected, unverified mitigation");
    }
    // Legacy IBRS is not a mitigation without a write on every kernel entry.
    let ibrs = X86Controls {
        ibrs: true,
        stibp: true,
        ..none
    };
    let legacy = Selected {
        legacy_ibrs: true,
        ..system(true, true, true)
    };
    if status(ibrs, legacy) != "Vulnerable; IBPB: disabled; STIBP: always-on\n"
        || !status(ibrs, system(true, true, true)).starts_with("Unknown")
        || !status(full, legacy).starts_with("Mitigation: AMD Automatic IBRS")
    {
        return TestResult::Fail("spectre_v2 misreports legacy IBRS");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_spectre_v2_follows_mitigations
);

/// An AMD CPU of family 19h with nothing enumerated, on bare metal.
fn amd_facts() -> CpuFacts {
    CpuFacts {
        vendor: Vendor::Amd,
        family: 0x19,
        model: 0x61,
        stepping: 2,
        hypervisor: false,
        vmx: false,
        avx: true,
        rtm: false,
        rng: true,
        atom: false,
        srbds_ctrl: false,
        bhi_ctrl: false,
        arch_caps: Some(0),
        mcu_opt_ctrl: None,
        auto_ibrs: true,
        amd_ibpb: true,
        amd_ibpb_ret: false,
        amd_ssb_no: false,
        btc_no: false,
        srso_no: false,
        tsa_no: false,
    }
}

/// `Not affected` needs evidence from every online CPU.
fn smoke_sysfs_vulnerability_evidence() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let amd = amd_facts();
    // An Intel CPU no table lists, which enumerates nothing.
    let mut intel = CpuFacts {
        vendor: Vendor::Intel,
        family: 6,
        model: 0xFF,
        ..amd
    };
    let show = |bug: CpuBug, online: u64, get: &dyn Fn(usize) -> Option<CpuFacts>| {
        HardwareIssue::Flaw(bug).status(CpuMask::from_u64(online), get, |_| false, false)
    };
    let get = |cpu: usize| match cpu {
        0 | 4 => Some(amd),
        _ => None,
    };
    if show(CpuBug::Meltdown, 0x11, &get) != "Not affected\n" {
        return TestResult::Fail("failed to use documented AMD hardware immunity");
    }
    for online in [0, 3] {
        if !show(CpuBug::Mds, online, &get).starts_with("Unknown") {
            return TestResult::Fail("reported immunity with missing CPU evidence");
        }
    }
    let partial = (1 << 13) | (1 << 14) | (1 << 28);
    intel.arch_caps = Some(partial);
    if immune(CpuBug::MmioStaleData, intel)
        || immune(CpuBug::Rfds, intel)
        || immune(CpuBug::Srso, amd)
        || immune(CpuBug::Tsa, amd)
        || HardwareIssue::Unassessed.status(CpuMask::single(0), get, |_| false, false)
            == "Not affected\n"
    {
        return TestResult::Fail("incomplete evidence or mitigation support reported as immunity");
    }
    let faulted = CpuFacts {
        arch_caps: None,
        ..amd
    };
    if immune(CpuBug::Rfds, faulted)
        || immune(CpuBug::Taa, faulted)
        || immune(
            CpuBug::Gds,
            CpuFacts {
                family: 0xff,
                ..amd
            },
        )
        || immune(
            CpuBug::Srbds,
            CpuFacts {
                hypervisor: true,
                ..amd
            },
        )
    {
        return TestResult::Fail("unverified MSR or family extrapolated to immunity");
    }
    intel.arch_caps = Some(partial | (1 << 15) | (1 << 27) | 1);
    if !immune(CpuBug::MmioStaleData, intel)
        || !immune(CpuBug::Rfds, intel)
        || !immune(CpuBug::Meltdown, intel)
        || !immune(CpuBug::L1tf, intel)
    {
        return TestResult::Fail("architectural immunity bits were ignored");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_vulnerability_evidence);

/// A flaw an online CPU has reads in Linux's words, whatever is known of the
/// other CPUs, and the least mitigated CPU answers for the system.
fn smoke_sysfs_unmitigated_flaws_read_vulnerable() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let amd = amd_facts();
    // Skylake with TSX, and a guest on one.
    let skylake = CpuFacts {
        vendor: Vendor::Intel,
        family: 6,
        model: 0x5E,
        stepping: 3,
        vmx: true,
        rtm: true,
        auto_ibrs: false,
        amd_ibpb: false,
        ..amd
    };
    let guest = CpuFacts {
        hypervisor: true,
        ..skylake
    };
    let patched = CpuFacts {
        srbds_ctrl: true,
        mcu_opt_ctrl: Some(0),
        ..skylake
    };
    let get = |cpu: usize| match cpu {
        0 => Some(amd),
        1 => Some(skylake),
        2 => Some(guest),
        3 => Some(patched),
        _ => None,
    };
    let show = |name: &str, online: u64, smt: bool| {
        HARDWARE_REPORTS
            .iter()
            .find(|(report, _)| *report == name)
            .map(|(_, issue)| issue.status(CpuMask::from_u64(online), get, |_| true, smt))
    };
    for (name, online, smt, want) in [
        ("meltdown", 0b00010, false, "Vulnerable\n"),
        ("spectre_v1", 0b00001, false, "Vulnerable\n"),
        ("l1tf", 0b00010, false, "Vulnerable\n"),
        ("mds", 0b00010, true, "Vulnerable; SMT vulnerable\n"),
        ("mds", 0b00010, false, "Vulnerable; SMT disabled\n"),
        ("mds", 0b00100, true, "Vulnerable; SMT Host state unknown\n"),
        ("tsx_async_abort", 0b00010, false, "Vulnerable\n"),
        ("mmio_stale_data", 0b00010, false, "Vulnerable\n"),
        ("retbleed", 0b00010, false, "Vulnerable\n"),
        ("spec_rstack_overflow", 0b00001, false, "Vulnerable\n"),
        ("tsa", 0b00001, false, "Vulnerable\n"),
        ("vmscape", 0b00001, false, "Vulnerable\n"),
        ("itlb_multihit", 0b00010, false, "Processor vulnerable\n"),
        // A CPU without the flaw, and one that has not reported yet.
        ("meltdown", 0b10011, false, "Vulnerable\n"),
        ("meltdown", 0b00001, false, "Not affected\n"),
        ("srbds", 0b01000, false, "Mitigation: Microcode\n"),
        ("srbds", 0b01010, false, "Vulnerable: No microcode\n"),
        ("ghostwrite", 0b00010, false, "Not affected\n"),
    ] {
        if show(name, online, smt).as_deref() != Some(want) {
            return TestResult::Fail("a flaw without a mitigation does not read as Linux's would");
        }
    }
    let enhanced = CpuFacts {
        arch_caps: Some(ARCH_CAP_IBRS_ALL),
        ..skylake
    };
    if !skylake.legacy_ibrs() || enhanced.legacy_ibrs() || amd.legacy_ibrs() {
        return TestResult::Fail("legacy IBRS misclassified");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_unmitigated_flaws_read_vulnerable
);
