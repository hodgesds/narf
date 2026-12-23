// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF per-CPU policy: arch/src/speculation.rs. Linux CPU vulnerability ABI:
// drivers/base/cpu.c and arch/x86/kernel/cpu/bugs.c. See LICENSES.md.

//! Linux CPU vulnerability ABI consumed by util-linux lscpu.
//! Each read samples the current online set and published register readbacks.

use super::{get_or_create_child, kobject_add_attr, Kobject};
use crate::procfs::{vulnerability_facts, VulnerabilityFacts};
use alloc::sync::Arc;
use narf_arch::speculation::{x86_controls, X86Controls};
use narf_arch::x86_64::ident::Vendor;
use narf_arch::x86_64::spec_ctrl::{
    spectre_v2_bug_present, spectre_v2_status, ssb_status, SpectreV2Status, SsbMode, SsbStatus,
};
use narf_lib::cpumask::CpuMask;

#[derive(Clone, Copy)]
enum Vulnerability {
    SpectreV2,
    StoreBypass,
}

// Linux drivers/base/cpu.c, arch/x86/kernel/cpu/common.c (cpu_set_bug_bits)
// and arch/x86/include/asm/msr-index.h. Report only positive evidence.
// Mitigation support bits (e.g. RFDS_CLEAR) do not prove an active defense.
#[derive(Clone, Copy)]
enum HardwareIssue {
    Unassessed,
    MeltdownOrL1tf,
    Mds,
    Taa,
    ItlbMultihit,
    Srbds,
    MmioStaleData,
    Retbleed,
    Srso,
    Gds,
    Rfds,
    Ghostwrite,
    Its,
    Tsa,
}

const HARDWARE_REPORTS: &[(&str, HardwareIssue)] = &[
    ("meltdown", HardwareIssue::MeltdownOrL1tf),
    ("spectre_v1", HardwareIssue::Unassessed),
    ("l1tf", HardwareIssue::MeltdownOrL1tf),
    ("mds", HardwareIssue::Mds),
    ("tsx_async_abort", HardwareIssue::Taa),
    ("itlb_multihit", HardwareIssue::ItlbMultihit),
    ("srbds", HardwareIssue::Srbds),
    ("mmio_stale_data", HardwareIssue::MmioStaleData),
    ("retbleed", HardwareIssue::Retbleed),
    ("spec_rstack_overflow", HardwareIssue::Srso),
    ("gather_data_sampling", HardwareIssue::Gds),
    ("reg_file_data_sampling", HardwareIssue::Rfds),
    ("ghostwrite", HardwareIssue::Ghostwrite),
    ("old_microcode", HardwareIssue::Unassessed),
    ("indirect_target_selection", HardwareIssue::Its),
    ("tsa", HardwareIssue::Tsa),
    ("vmscape", HardwareIssue::Unassessed),
];

impl HardwareIssue {
    fn immune(self, facts: VulnerabilityFacts) -> bool {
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
        let caps = facts.arch_caps.unwrap_or(0);
        match self {
            Self::Unassessed => false,
            Self::MeltdownOrL1tf => amd || caps & 1 != 0, // RDCL_NO
            Self::Mds => amd || caps & (1 << 5) != 0,     // MDS_NO
            Self::Taa => {
                caps & (1 << 8) != 0 // TAA_NO
                || (known_native_amd && !facts.rtm && facts.arch_caps.is_some_and(|bits| bits & (1 << 7) == 0))
            } // TSX_CTRL
            Self::ItlbMultihit => amd || caps & (1 << 6) != 0, // PSCHANGE_MC_NO
            Self::Srbds => known_native_amd,              // Intel model blacklist
            Self::MmioStaleData => amd || caps & (7 << 13) == 7 << 13, // SBDR_SSDP_NO, FBSDP_NO, PSDP_NO
            Self::Retbleed => facts.btc_no,
            Self::Srso => intel || facts.srso_no,
            Self::Gds => known_native_amd || caps & (1 << 26) != 0, // GDS_NO
            Self::Rfds => {
                caps & (1 << 27) != 0 // RFDS_NO
                || (known_native_amd && facts.arch_caps.is_some_and(|bits| bits & (1 << 28) == 0))
            } // RFDS_CLEAR can enumerate susceptibility
            Self::Ghostwrite => true,                               // RISC-V-specific
            Self::Its => amd || caps & (1 << 62) != 0,              // ITS_NO
            Self::Tsa => intel || facts.tsa_no,
        }
    }

    fn status(
        self,
        online: CpuMask,
        get: impl Fn(usize) -> Option<VulnerabilityFacts>,
    ) -> &'static str {
        if online.is_empty() {
            return "Unknown: no online CPUs\n";
        }
        for cpu in online.iter() {
            if !get(cpu).is_some_and(|facts| self.immune(facts)) {
                return "Unknown: CPU susceptibility or mitigation unverified\n";
            }
        }
        "Not affected\n"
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
}

impl Selected {
    fn live() -> Self {
        Self {
            ssb: ssb_status(),
            spectre_v2: spectre_v2_status(),
            spectre_v2_bug: spectre_v2_bug_present(),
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
        // The kernel mitigation was deselected (`mitigations=off`, or both
        // the user-to-kernel and guest-to-host vectors), and this CPU
        // indeed runs without it:
        // Linux's `spectre_v2_strings[SPECTRE_V2_NONE]`, with its IBPB and
        // STIBP states.
        if matches!(self, Self::SpectreV2)
            && !selected.spectre_v2.kernel
            && !controls.auto_ibrs
            && !controls.ibrs
        {
            return if !selected.spectre_v2_bug {
                "Not affected\n"
            } else if controls.stibp {
                "Vulnerable; IBPB: disabled; STIBP: always-on\n"
            } else {
                "Vulnerable; IBPB: disabled; STIBP: disabled\n"
            };
        }
        if controls == X86Controls::default() {
            return "Unknown: NARF baseline disabled, CPU susceptibility unassessed\n";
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
            // Asserting legacy IBRS once cannot establish kernel-entry protection.
            Self::SpectreV2 if controls.ibrs && controls.stibp => {
                "Unknown: IBRS enabled, kernel-entry protection unverified; STIBP: always-on\n"
            }
            Self::SpectreV2 if controls.ibrs => {
                "Unknown: IBRS enabled, kernel-entry protection unverified\n"
            }
            Self::SpectreV2 => "Unknown: no verified kernel branch prediction mitigation\n",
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

pub(super) fn populate(cpu_dir: &Arc<Kobject>, online_mask: fn() -> CpuMask) {
    let dir = get_or_create_child(cpu_dir, "vulnerabilities");
    for (name, issue) in [
        ("spectre_v2", Vulnerability::SpectreV2),
        ("spec_store_bypass", Vulnerability::StoreBypass),
    ] {
        kobject_add_attr(&dir, name, move || {
            issue
                .status(online_mask(), x86_controls, Selected::live())
                .into()
        });
    }
    for &(name, issue) in HARDWARE_REPORTS {
        kobject_add_attr(&dir, name, move || {
            issue.status(online_mask(), vulnerability_facts).into()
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
    let want =
        Vulnerability::StoreBypass.status(CpuMask::from_u64(1), x86_controls, Selected::live());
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
    // A selected mitigation that no CPU control backs is not `Vulnerable`
    // by choice, and is not claimed either.
    if !status(none, system(true, true, true)).starts_with("Unknown")
        || !status(auto_ibrs, system(true, true, true)).ends_with("STIBP: unverified\n")
    {
        return TestResult::Fail("spectre_v2 misreports a selected, unverified mitigation");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_spectre_v2_follows_mitigations
);

fn smoke_sysfs_vulnerability_evidence() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let amd = VulnerabilityFacts {
        vendor: Vendor::Amd,
        family: 0x19,
        hypervisor: false,
        rtm: false,
        arch_caps: Some(0),
        btc_no: false,
        srso_no: false,
        tsa_no: false,
    };
    let mut intel = VulnerabilityFacts {
        vendor: Vendor::Intel,
        ..amd
    };
    let get = |cpu| match cpu {
        0 | 4 => Some(amd),
        3 => Some(intel),
        _ => None,
    };
    if HardwareIssue::MeltdownOrL1tf.status(CpuMask::from_u64(0x11), get) != "Not affected\n" {
        return TestResult::Fail("failed to use documented AMD hardware immunity");
    }
    for online in [0, 3, 9].map(CpuMask::from_u64) {
        if !HardwareIssue::Mds
            .status(online, get)
            .starts_with("Unknown")
        {
            return TestResult::Fail("reported immunity with missing or mixed CPU evidence");
        }
    }
    let partial = (1 << 13) | (1 << 14) | (1 << 28);
    intel.arch_caps = Some(partial);
    if HardwareIssue::MmioStaleData.immune(intel)
        || HardwareIssue::Rfds.immune(intel)
        || HardwareIssue::Srso.immune(amd)
        || HardwareIssue::Tsa.immune(amd)
        || HardwareIssue::Unassessed.immune(amd)
    {
        return TestResult::Fail("incomplete evidence or mitigation support reported as immunity");
    }
    let faulted = VulnerabilityFacts {
        arch_caps: None,
        ..amd
    };
    if HardwareIssue::Rfds.immune(faulted)
        || HardwareIssue::Taa.immune(faulted)
        || HardwareIssue::Gds.immune(VulnerabilityFacts {
            family: 0xff,
            ..amd
        })
        || HardwareIssue::Srbds.immune(VulnerabilityFacts {
            hypervisor: true,
            ..amd
        })
    {
        return TestResult::Fail("unverified MSR or family extrapolated to immunity");
    }
    intel.arch_caps = Some(partial | (1 << 15) | (1 << 27) | 1);
    if !HardwareIssue::MmioStaleData.immune(intel)
        || !HardwareIssue::Rfds.immune(intel)
        || !HardwareIssue::MeltdownOrL1tf.immune(intel)
    {
        return TestResult::Fail("architectural immunity bits were ignored");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_vulnerability_evidence);
