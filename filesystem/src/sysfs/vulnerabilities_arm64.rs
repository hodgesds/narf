// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux CPU vulnerability ABI on arm64: drivers/base/cpu.c
// (cpu_root_vulnerabilities_attrs, cpu_show_not_affected),
// arch/arm64/kernel/proton-pack.c (cpu_show_spectre_v1, cpu_show_spectre_v2,
// cpu_show_spec_store_bypass, spectre_v2_get_cpu_hw_mitigation_state,
// spectre_v4_get_cpu_hw_mitigation_state, is_spectre_bhb_affected,
// spectre_bhb_enable_mitigation) and arch/arm64/kernel/cpufeature.c
// (unmap_kernel_at_el0, cpu_show_meltdown). NARF per-CPU facts:
// arch/src/aarch64/cpu_facts.rs, arch/src/speculation.rs.
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/cpu/vulnerabilities/` on aarch64.
//!
//! Each read evaluates every online CPU from what that CPU recorded
//! ([`narf_arch::aarch64::cpu_facts`]: MIDR, ID registers, its firmware's
//! `SMCCC_ARCH_FEATURES` answers) and from the mitigation NARF verified on
//! it ([`narf_arch::speculation::state`]), and reports the worst CPU, as
//! Linux's `update_mitigation_state` keeps the worst state seen.
//!
//! Only the mitigations NARF applies count:
//! - SSBS: [`narf_arch::speculation`] clears PSTATE.SSBS and
//!   SCTLR_EL1.DSSBS, and EL0 always runs with SSBS clear, so a CPU it
//!   reports `Protected` is mitigated for Spectre-v4.
//! - ECBHB is hardware: a CPU that implements it needs no software for
//!   Spectre-BHB (Linux's `BHB_HW`).
//! - NARF installs no Spectre-v2 branch-predictor hardening
//!   (`ARCH_WORKAROUND_1`), no BHB loop/`CLRBHB`/`ARCH_WORKAROUND_3`
//!   vectors, no `ARCH_WORKAROUND_2` call and no KPTI, so an affected CPU
//!   is `Vulnerable` there even when its firmware offers the workaround.
//! - Spectre-v1: Linux claims `__user pointer sanitization`; NARF's
//!   uaccess does not mask user pointers, so it reports the state as
//!   unverified (the x86_64 file's wording).
//!
//! Unprivileged eBPF is off (loading needs `CAP_BPF` or `CAP_SYS_ADMIN`),
//! so `spectre_v2` never takes Linux's "Unprivileged eBPF enabled" form.
//! The x86-only issues read `Not affected`, Linux's arm64 fallback.

use super::{get_or_create_child, kobject_add_attr, Kobject};
use narf_arch::aarch64::cpu_facts::{self, midr_model, CpuFacts};
use narf_arch::aarch64::psci::{SMCCC_ARCH_WORKAROUND_RET_UNAFFECTED, SMCCC_RET_NOT_REQUIRED};
use narf_arch::speculation::{self, State};
use narf_lib::cpumask::CpuMask;
use narf_lib::tcb_arena::TcbArc;

const IMP_ARM: u32 = 0x41;
const IMP_CAVIUM: u32 = 0x43;
const IMP_BRCM: u32 = 0x42;
const IMP_QCOM: u32 = 0x51;
const IMP_NVIDIA: u32 = 0x4e;
const IMP_HISI: u32 = 0x48;

const CORTEX_A35: u32 = midr_model(IMP_ARM, 0xd04);
const CORTEX_A53: u32 = midr_model(IMP_ARM, 0xd03);
const CORTEX_A55: u32 = midr_model(IMP_ARM, 0xd05);
const CORTEX_A57: u32 = midr_model(IMP_ARM, 0xd07);
const CORTEX_A72: u32 = midr_model(IMP_ARM, 0xd08);
const CORTEX_A73: u32 = midr_model(IMP_ARM, 0xd09);
const CORTEX_A510: u32 = midr_model(IMP_ARM, 0xd46);
const CORTEX_A520: u32 = midr_model(IMP_ARM, 0xd80);
const CAVIUM_THUNDERX2: u32 = midr_model(IMP_CAVIUM, 0x0af);
const BRAHMA_B53: u32 = midr_model(IMP_BRCM, 0x100);
const BRCM_VULCAN: u32 = midr_model(IMP_BRCM, 0x516);
const KRYO_2XX_GOLD: u32 = midr_model(IMP_QCOM, 0x800);
const KRYO_2XX_SILVER: u32 = midr_model(IMP_QCOM, 0x801);
const KRYO_3XX_SILVER: u32 = midr_model(IMP_QCOM, 0x803);
const KRYO_4XX_SILVER: u32 = midr_model(IMP_QCOM, 0x805);
const NVIDIA_CARMEL: u32 = midr_model(IMP_NVIDIA, 0x004);
const HISI_TSV110: u32 = midr_model(IMP_HISI, 0xd01);

/// cpufeature.c `kpti_safe_list`.
const MELTDOWN_SAFE: &[u32] = &[
    CAVIUM_THUNDERX2,
    BRCM_VULCAN,
    BRAHMA_B53,
    CORTEX_A35,
    CORTEX_A53,
    CORTEX_A55,
    CORTEX_A57,
    CORTEX_A72,
    CORTEX_A73,
    HISI_TSV110,
    NVIDIA_CARMEL,
    KRYO_2XX_GOLD,
    KRYO_2XX_SILVER,
    KRYO_3XX_SILVER,
    KRYO_4XX_SILVER,
];
/// proton-pack.c `spectre_v2_safe_list`.
const SPECTRE_V2_SAFE: &[u32] = &[
    CORTEX_A35,
    CORTEX_A53,
    CORTEX_A55,
    BRAHMA_B53,
    HISI_TSV110,
    KRYO_2XX_SILVER,
    KRYO_3XX_SILVER,
    KRYO_4XX_SILVER,
];
/// proton-pack.c `spectre_v4_safe_list`.
const SPECTRE_V4_SAFE: &[u32] = &[
    CORTEX_A35,
    CORTEX_A53,
    CORTEX_A55,
    BRAHMA_B53,
    KRYO_3XX_SILVER,
    KRYO_4XX_SILVER,
];
/// proton-pack.c `spectre_bhb_safe_list`.
const SPECTRE_BHB_SAFE: &[u32] = &[
    CORTEX_A35,
    CORTEX_A53,
    CORTEX_A55,
    CORTEX_A510,
    CORTEX_A520,
    BRAHMA_B53,
    KRYO_2XX_SILVER,
    KRYO_3XX_SILVER,
    KRYO_4XX_SILVER,
];

/// Linux `enum mitigation_state`, ordered so the worst CPU wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mitigation {
    Unaffected,
    Mitigated,
    Vulnerable,
}

/// What one online CPU contributes: its record and NARF's SSBS outcome.
#[derive(Clone, Copy, Debug)]
struct CpuView {
    facts: CpuFacts,
    ssbs: State,
}

fn listed(facts: &CpuFacts, list: &[u32]) -> bool {
    list.contains(&facts.model())
}

/// `unmap_kernel_at_el0`'s `meltdown_safe`, then `arm64_get_meltdown_state`
/// without KPTI: NARF keeps the kernel mapped at EL0.
fn meltdown(cpu: &CpuView) -> Mitigation {
    if listed(&cpu.facts, MELTDOWN_SAFE) || cpu.facts.csv3() >= 1 {
        Mitigation::Unaffected
    } else {
        Mitigation::Vulnerable
    }
}

/// `has_spectre_v2`: CSV2 or the safe list, else the firmware's
/// `ARCH_WORKAROUND_1` verdict. A CPU still affected is vulnerable: NARF
/// installs no branch-predictor hardening callback.
fn spectre_v2(cpu: &CpuView) -> Mitigation {
    if cpu.facts.csv2() >= 1
        || listed(&cpu.facts, SPECTRE_V2_SAFE)
        || cpu.facts.fw_wa1 == SMCCC_ARCH_WORKAROUND_RET_UNAFFECTED
    {
        Mitigation::Unaffected
    } else {
        Mitigation::Vulnerable
    }
}

/// `is_spectre_bhb_affected` + `spectre_bhb_enable_mitigation` with only
/// the hardware (ECBHB) mitigation, which needs no kernel work. `v2` is
/// the system Spectre-v2 state ("no point mitigating Spectre-BHB alone").
fn spectre_bhb(cpu: &CpuView, v2: Mitigation) -> Mitigation {
    if cpu.facts.csv2() >= 3 || listed(&cpu.facts, SPECTRE_BHB_SAFE) {
        Mitigation::Unaffected
    } else if v2 != Mitigation::Vulnerable && cpu.facts.ecbhb() >= 1 {
        Mitigation::Mitigated
    } else {
        Mitigation::Vulnerable
    }
}

/// `has_spectre_v4` + `spectre_v4_enable_hw_mitigation`: the safe list,
/// NARF's verified SSBS configuration, else the firmware's
/// `ARCH_WORKAROUND_2` verdict (NARF never calls the workaround).
fn spec_store_bypass(cpu: &CpuView) -> Mitigation {
    if listed(&cpu.facts, SPECTRE_V4_SAFE) {
        return Mitigation::Unaffected;
    }
    if cpu.ssbs == State::Protected {
        return Mitigation::Mitigated;
    }
    match cpu.facts.fw_wa2 {
        SMCCC_ARCH_WORKAROUND_RET_UNAFFECTED | SMCCC_RET_NOT_REQUIRED => Mitigation::Unaffected,
        _ => Mitigation::Vulnerable,
    }
}

const UNVERIFIED: &str = "Unknown: CPU susceptibility or mitigation unverified\n";

/// The worst `rate` over the online CPUs, or `None` when one of them has
/// not recorded its facts yet (or none is online).
fn worst(
    online: CpuMask,
    get: &dyn Fn(usize) -> Option<CpuView>,
    rate: &dyn Fn(&CpuView) -> Mitigation,
) -> Option<Mitigation> {
    let mut state = None;
    for cpu in online.iter() {
        let s = rate(&get(cpu)?);
        state = Some(state.map_or(s, |w: Mitigation| w.max(s)));
    }
    state
}

fn meltdown_show(online: CpuMask, get: &dyn Fn(usize) -> Option<CpuView>) -> &'static str {
    match worst(online, get, &meltdown) {
        None => UNVERIFIED,
        Some(Mitigation::Unaffected) => "Not affected\n",
        Some(Mitigation::Mitigated) => "Mitigation: PTI\n",
        Some(Mitigation::Vulnerable) => "Vulnerable\n",
    }
}

fn spectre_v2_show(online: CpuMask, get: &dyn Fn(usize) -> Option<CpuView>) -> &'static str {
    let Some(v2) = worst(online, get, &spectre_v2) else {
        return UNVERIFIED;
    };
    let Some(bhb) = worst(online, get, &|cpu| spectre_bhb(cpu, v2)) else {
        return UNVERIFIED;
    };
    // cpu_show_spectre_v2 with get_bhb_affected_string; unprivileged eBPF
    // is never enabled on NARF.
    match (v2, bhb) {
        (Mitigation::Unaffected, Mitigation::Unaffected) => "Not affected\n",
        (Mitigation::Unaffected, Mitigation::Mitigated) => "Mitigation: CSV2, BHB\n",
        (Mitigation::Unaffected, Mitigation::Vulnerable) => "Mitigation: CSV2, but not BHB\n",
        (Mitigation::Mitigated, Mitigation::Unaffected) => {
            "Mitigation: Branch predictor hardening\n"
        }
        (Mitigation::Mitigated, Mitigation::Mitigated) => {
            "Mitigation: Branch predictor hardening, BHB\n"
        }
        (Mitigation::Mitigated, Mitigation::Vulnerable) => {
            "Mitigation: Branch predictor hardening, but not BHB\n"
        }
        (Mitigation::Vulnerable, _) => "Vulnerable\n",
    }
}

fn spec_store_bypass_show(online: CpuMask, get: &dyn Fn(usize) -> Option<CpuView>) -> &'static str {
    match worst(online, get, &spec_store_bypass) {
        None => UNVERIFIED,
        Some(Mitigation::Unaffected) => "Not affected\n",
        // Linux's only mitigated arm64 string, printed for every
        // enabled policy (force-on included).
        Some(Mitigation::Mitigated) => "Mitigation: Speculative Store Bypass disabled via prctl\n",
        Some(Mitigation::Vulnerable) => "Vulnerable\n",
    }
}

/// `cpu_root_vulnerabilities_attrs` that arm64 does not override: Linux
/// answers `cpu_show_not_affected`.
const NOT_AFFECTED: &[&str] = &[
    "l1tf",
    "mds",
    "tsx_async_abort",
    "itlb_multihit",
    "srbds",
    "mmio_stale_data",
    "retbleed",
    "spec_rstack_overflow",
    "gather_data_sampling",
    "reg_file_data_sampling",
    "ghostwrite",
    "old_microcode",
    "indirect_target_selection",
    "tsa",
    "vmscape",
];

fn live_view(cpu: usize) -> Option<CpuView> {
    Some(CpuView {
        facts: cpu_facts::facts(cpu)?,
        ssbs: speculation::state(cpu),
    })
}

fn populate_with(
    cpu_dir: &TcbArc<Kobject>,
    online_mask: fn() -> CpuMask,
    get: fn(usize) -> Option<CpuView>,
) {
    let dir = get_or_create_child(cpu_dir, "vulnerabilities");
    kobject_add_attr(&dir, "meltdown", move || {
        meltdown_show(online_mask(), &get).into()
    });
    kobject_add_attr(&dir, "spectre_v1", || UNVERIFIED.into());
    kobject_add_attr(&dir, "spectre_v2", move || {
        spectre_v2_show(online_mask(), &get).into()
    });
    kobject_add_attr(&dir, "spec_store_bypass", move || {
        spec_store_bypass_show(online_mask(), &get).into()
    });
    for &name in NOT_AFFECTED {
        kobject_add_attr(&dir, name, || "Not affected\n".into());
    }
}

pub(super) fn populate(cpu_dir: &TcbArc<Kobject>, online_mask: fn() -> CpuMask) {
    populate_with(cpu_dir, online_mask, live_view);
}

fn view(midr_part: u32, pfr0: u64, pfr1: u64, mmfr1: u64, ssbs: State) -> CpuView {
    CpuView {
        facts: CpuFacts {
            midr: midr_model(IMP_ARM, midr_part) | 0x1,
            revidr: 0,
            aidr: 0,
            pfr0,
            pfr1,
            mmfr1,
            clidr: 0,
            fw_wa1: -1,
            fw_wa2: -1,
            fw_wa3: -1,
        },
        ssbs,
    }
}

/// Neoverse-N1-like: CSV2=1, CSV3=1, SSBS=2, no ECBHB.
const CSV2: u64 = 1 << 56;
const CSV3: u64 = 1 << 60;

fn smoke_sysfs_vulnerabilities_arm64_evidence() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let a53 = view(0xd03, 0, 0, 0, State::Unsupported);
    let a72 = view(0xd08, 0, 0, 0, State::Unsupported);
    let a75 = view(0xd0a, 0, 0, 0, State::Unsupported);
    let n1 = view(0xd0c, CSV2 | CSV3, 2 << 4, 0, State::Protected);
    let ecbhb = view(0xd40, CSV2 | CSV3, 2 << 4, 1 << 60, State::Protected);
    let csv2_3 = view(0xd4f, (3 << 56) | CSV3, 2 << 4, 0, State::Protected);
    let mut fw_safe = a72;
    fw_safe.facts.fw_wa1 = SMCCC_ARCH_WORKAROUND_RET_UNAFFECTED;
    fw_safe.facts.fw_wa2 = SMCCC_RET_NOT_REQUIRED;
    let mut unverified_ssbs = n1;
    unverified_ssbs.ssbs = State::Failed;
    let cases: &[(&[CpuView], &str, &str, &str)] = &[
        (&[a53], "Not affected\n", "Not affected\n", "Not affected\n"),
        (&[a72], "Not affected\n", "Vulnerable\n", "Vulnerable\n"),
        (&[a75], "Vulnerable\n", "Vulnerable\n", "Vulnerable\n"),
        (
            &[n1],
            "Not affected\n",
            "Mitigation: CSV2, but not BHB\n",
            "Mitigation: Speculative Store Bypass disabled via prctl\n",
        ),
        (
            &[ecbhb],
            "Not affected\n",
            "Mitigation: CSV2, BHB\n",
            "Mitigation: Speculative Store Bypass disabled via prctl\n",
        ),
        (
            &[csv2_3],
            "Not affected\n",
            "Not affected\n",
            "Mitigation: Speculative Store Bypass disabled via prctl\n",
        ),
        // big.LITTLE: the worst CPU decides.
        (
            &[a53, n1],
            "Not affected\n",
            "Mitigation: CSV2, but not BHB\n",
            "Mitigation: Speculative Store Bypass disabled via prctl\n",
        ),
        // Firmware says unaffected for v2 and v4; BHB still applies (and
        // is unmitigated) on an A72.
        (
            &[fw_safe],
            "Not affected\n",
            "Mitigation: CSV2, but not BHB\n",
            "Not affected\n",
        ),
        // SSBS present but NARF could not verify it.
        (
            &[unverified_ssbs],
            "Not affected\n",
            "Mitigation: CSV2, but not BHB\n",
            "Vulnerable\n",
        ),
    ];
    for (cpus, melt, v2, ssb) in cases {
        let get = |cpu: usize| cpus.get(cpu).copied();
        let online = CpuMask::first_n(cpus.len());
        if meltdown_show(online, &get) != *melt
            || spectre_v2_show(online, &get) != *v2
            || spec_store_bypass_show(online, &get) != *ssb
        {
            return TestResult::Fail("arm64 vulnerability state differs from proton-pack.c");
        }
    }
    // An online CPU without a record, or no online CPU, is unverified;
    // an offline CPU does not count.
    let get = |cpu: usize| (cpu == 0).then_some(a72);
    if spectre_v2_show(CpuMask::from_u64(0b11), &get) != UNVERIFIED
        || meltdown_show(CpuMask::from_u64(0), &get) != UNVERIFIED
        || spectre_v2_show(CpuMask::from_u64(0b01), &get) != "Vulnerable\n"
    {
        return TestResult::Fail("an unrecorded online CPU must leave the state unverified");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_vulnerabilities_arm64_evidence
);

fn smoke_sysfs_vulnerabilities_arm64_files() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let root = Kobject::new_root("cpu");
    populate_with(
        &root,
        || CpuMask::single(0),
        |cpu| (cpu == 0).then_some(view(0xd03, 0, 0, 0, State::Unsupported)),
    );
    let Some(dir) = root.get_child("vulnerabilities") else {
        return TestResult::Fail("missing Linux vulnerabilities directory");
    };
    if dir.attr_names().len() != 19 {
        return TestResult::Fail("arm64 must expose every cpu_root_vulnerabilities_attrs file");
    }
    for name in dir.attr_names() {
        if dir.attr_is_writable(name) || !dir.attr_show(name).is_some_and(|v| v.ends_with('\n')) {
            return TestResult::Fail("vulnerability file unreadable, unterminated or writable");
        }
    }
    if dir.attr_show("l1tf").as_deref() != Some("Not affected\n")
        || dir.attr_show("meltdown").as_deref() != Some("Not affected\n")
        || dir.attr_show("spectre_v1").as_deref() != Some(UNVERIFIED)
    {
        return TestResult::Fail("arm64 fallback or Spectre-v1 wording differs");
    }
    // The live record: every online CPU has recorded once SMP is up.
    let live = Kobject::new_root("cpu");
    populate(&live, || CpuMask::single(0));
    if live
        .get_child("vulnerabilities")
        .and_then(|d| d.attr_show("spectre_v2"))
        .is_none()
    {
        return TestResult::Fail("live spectre_v2 unreadable");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_vulnerabilities_arm64_files
);
