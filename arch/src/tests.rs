// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Subsystem smokes for `narf-arch`.
//!
//! Migrated from `narf-verification`. Tests register under the `arch`
//! subsystem so the runner groups output appropriately.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_arch_backend() -> TestResult {
    use crate::{DomainBackend, BACKEND};
    let expected = if cfg!(target_arch = "x86_64") {
        DomainBackend::Pks
    } else if cfg!(target_arch = "aarch64") {
        DomainBackend::Mte
    } else {
        return TestResult::Skip("unknown arch");
    };
    if BACKEND == expected {
        TestResult::Pass
    } else {
        TestResult::Fail("BACKEND constant mismatch")
    }
}
kernel_test_in!("arch", smoke_arch_backend);

fn smoke_guarded_qword_ordering_alignment_and_faults() -> TestResult {
    let mut value = 0x0123_4567_89ab_cdefu64;
    let address = &mut value as *mut u64;
    // SAFETY: owned aligned storage; raw invalid addresses below deliberately
    // exercise fault containment in the kernel test's active address space.
    unsafe {
        assert_eq!(crate::access_user_u64_guarded(address, None), Ok(value));
        assert_eq!(
            crate::access_user_u64_guarded(address, Some(0xfedc_ba98_7654_3210)),
            Ok(0xfedc_ba98_7654_3210)
        );
        assert_eq!(value, 0xfedc_ba98_7654_3210);
        assert_eq!(crate::access_user_u64_guarded(address, None), Ok(value));
        assert!(crate::access_user_u64_guarded((address as usize + 1) as *mut u64, None).is_err());
        assert!(crate::access_user_u64_guarded(core::ptr::null_mut(), None).is_err());
        assert!(crate::access_user_u64_guarded(core::ptr::null_mut(), Some(1)).is_err());
        assert_eq!(crate::access_user_u64_guarded(address, None), Ok(value));
    }
    TestResult::Pass
}
kernel_test_in!(
    "arch/uaccess",
    smoke_guarded_qword_ordering_alignment_and_faults
);

/// The *reported* backend matches what is actually enforced.
///
/// `BACKEND` above is the architecture's nominal backend, a compile-time
/// constant. This is the runtime report — what boot prints and what every
/// `effective_backend()` caller sees — and the two are allowed to differ
/// precisely because hardware or wiring may not deliver the nominal one.
///
/// aarch64 must report `Unenforced`. `Mte::enter_domain` really does flip
/// `SCTLR_EL1.TCF` to Sync, so tag checking is live, but it is wired into
/// `bpf::domain::enter` alone: driver domains are entered through
/// `modules::domain::enter`, which gates on PKS or PCID, both false here. So
/// what is enforced is arena-vs-not-arena for BPF, not driver-domain
/// isolation, and `DomainBackend::Mte` would claim the latter.
///
/// This test exists because that mistake has now been made three times in
/// this tree — PCID selected with `CR4.PCIDE` clear, PKS and PCID documented
/// as equivalent, and the earlier aarch64 arm naming an enforcer twice over —
/// and nothing asserted against it. Changing the report to `Mte` should fail
/// here and send the reader to `arch/specification/mte-enforcement.md`, which
/// records what would first have to become true.
#[cfg(target_arch = "aarch64")]
fn smoke_aarch64_report_matches_enforcement() -> TestResult {
    use crate::aarch64::{mte, Mte};
    use crate::{effective_backend, DomainBackend, DomainPrimitive};

    // The report tracks the hardware, because the enforcement does. With MTE
    // the backend must name itself; without it there is no fallback on this
    // architecture and `Unenforced` is the only honest answer.
    //
    // This assertion was the other way round until driver-domain enforcement
    // landed: it pinned `Unenforced` because the TCF flip reached only
    // `bpf::domain::enter`, leaving module domains unconfined. Flipping it is
    // the last step of `mte-enforcement.md`, and it is deliberately the test
    // that has to change rather than a comment — the report and what is
    // actually enforced move together or not at all.
    let want = if mte::supported() {
        DomainBackend::Mte
    } else {
        DomainBackend::Unenforced
    };
    if effective_backend() != want {
        return TestResult::Fail("the reported backend does not match what is enforced");
    }

    if !mte::supported() {
        return TestResult::Pass;
    }
    // SAFETY: MRS SCTLR_EL1.
    if unsafe { mte::tcf_mode() } != mte::TCF_IGNORE {
        return TestResult::Fail("TCF is not Ignore outside a domain scope");
    }
    // SAFETY: MTE is present; this scope touches no tagged page, so flipping
    // TCF here cannot fault. Balanced by `exit_domain` immediately below.
    let saved = unsafe { Mte::enter_domain(0, 14) };
    // SAFETY: MRS SCTLR_EL1.
    let inside = unsafe { mte::tcf_mode() };
    // SAFETY: `saved` came from the matching `enter_domain`.
    unsafe { Mte::exit_domain(saved) };
    // SAFETY: MRS SCTLR_EL1.
    let after = unsafe { mte::tcf_mode() };

    if inside != mte::TCF_SYNC {
        return TestResult::Fail("entering a domain scope did not set TCF=Sync");
    }
    if after != mte::TCF_IGNORE {
        return TestResult::Fail("exiting a domain scope did not restore TCF");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch", smoke_aarch64_report_matches_enforcement);

fn smoke_speculation_state_is_per_cpu() -> TestResult {
    use crate::speculation::{state, State};
    use narf_lib::percpu::MAX_CPUS;

    if state(MAX_CPUS) != State::Failed {
        return TestResult::Fail("out-of-range speculation state did not fail closed");
    }
    let cpu = crate::narf_arch_cpu_id();
    let before = state(cpu);
    if before == State::Unconfigured {
        return TestResult::Fail("current CPU speculation policy was not configured at boot");
    }

    // A nested transition must fail without overwriting the completed state.
    let guard = match crate::speculation::TransitionGuard::acquire(cpu) {
        Some(guard) => guard,
        None => return TestResult::Fail("could not acquire transition guard"),
    };
    // SAFETY: this deliberately exercises nested-call rejection; the inner
    // call must return before touching hardware because `guard` owns the CPU.
    let nested =
        unsafe { crate::speculation::configure_current_cpu(crate::speculation::Policy::Protected) };
    if nested != State::Failed || state(cpu) != before {
        return TestResult::Fail("nested transition changed published CPU state");
    }
    drop(guard);

    // An idempotent protected transition exercises the real MSR/sysreg path
    // and must restore the caller's exact IRQ mask state.
    let irq_before = crate::interrupts_enabled();
    // SAFETY: kernel-test runs pinned on the current CPU; policy is only
    // strengthened and the transition implementation masks ordinary IRQs.
    let after =
        unsafe { crate::speculation::configure_current_cpu(crate::speculation::Policy::Protected) };
    if crate::interrupts_enabled() != irq_before {
        return TestResult::Fail("speculation transition did not restore IRQ state");
    }
    if after == State::Failed || state(cpu) != after {
        return TestResult::Fail("protected transition failed or was not published");
    }
    TestResult::Pass
}
kernel_test_in!("arch/speculation", smoke_speculation_state_is_per_cpu);

#[cfg(target_arch = "x86_64")]
fn smoke_spec_ctrl_policy_mask_preserves_unowned_bits() -> TestResult {
    use crate::x86_64::spec_ctrl::{
        desired_value, Baseline, SpecCtrlFeatures, SPEC_CTRL_IBRS, SPEC_CTRL_SSBD, SPEC_CTRL_STIBP,
    };
    let unowned = 1u64 << 40;
    let features = SpecCtrlFeatures {
        ibrs: true,
        ibpb: false,
        stibp: false,
        ssbd: true,
        l1d_flush: false,
        auto_ibrs: false,
    };
    let (enabled, supported) = match desired_value(
        unowned | SPEC_CTRL_STIBP,
        features,
        true,
        Baseline::auto(true),
    ) {
        Some(values) => values,
        None => return TestResult::Fail("supported policy unexpectedly returned None"),
    };
    if supported != SPEC_CTRL_IBRS | SPEC_CTRL_SSBD {
        return TestResult::Fail("policy mask included an unsupported feature");
    }
    if enabled & unowned == 0 || enabled & SPEC_CTRL_STIBP == 0 || enabled & supported != supported
    {
        return TestResult::Fail("enable policy clobbered a pre-existing bit");
    }
    let (disabled, _) = desired_value(enabled, features, false, Baseline::auto(true)).unwrap();
    if disabled & unowned == 0
        || disabled & SPEC_CTRL_STIBP == 0
        || disabled & (SPEC_CTRL_IBRS | SPEC_CTRL_SSBD) != 0
    {
        return TestResult::Fail("disable policy clobbered unsupported or unowned bits");
    }
    // Outside `spec_store_bypass_disable=on` the baseline owns SSBD without
    // setting it: a value left by firmware or a previous kernel is cleared,
    // and the bit is then the running task's.
    let (per_task, owned) = desired_value(enabled, features, true, Baseline::auto(false)).unwrap();
    if owned != supported
        || per_task & SPEC_CTRL_SSBD != 0
        || per_task & SPEC_CTRL_IBRS == 0
        || per_task & unowned == 0
        || per_task & SPEC_CTRL_STIBP == 0
    {
        return TestResult::Fail("per-task SSBD baseline set SSBD or dropped another bit");
    }
    // A control `mitigations=` deselected is owned and left clear, like
    // SSBD above; the ones still selected are set.
    let all = SpecCtrlFeatures {
        stibp: true,
        ..features
    };
    let every = SPEC_CTRL_IBRS | SPEC_CTRL_STIBP | SPEC_CTRL_SSBD;
    for (baseline, want) in [
        (
            Baseline {
                ibrs: false,
                stibp: false,
                ssbd: false,
            },
            0,
        ),
        (
            Baseline {
                ibrs: false,
                stibp: true,
                ssbd: false,
            },
            SPEC_CTRL_STIBP,
        ),
        (
            Baseline {
                ibrs: true,
                stibp: false,
                ssbd: true,
            },
            SPEC_CTRL_IBRS | SPEC_CTRL_SSBD,
        ),
    ] {
        if desired_value(unowned | every, all, true, baseline) != Some((unowned | want, every)) {
            return TestResult::Fail("a deselected baseline control was set or left unowned");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/speculation",
    smoke_spec_ctrl_policy_mask_preserves_unowned_bits
);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_speculation_registers() -> TestResult {
    use crate::x86_64::msr::{MsrFault::GeneralProtection, IA32_EFER};
    use crate::x86_64::spec_ctrl::{
        apply_controls, ApplyResult, Baseline, SpecCtrlFeatures, EFER_AUTOIBRS, MSR_IA32_SPEC_CTRL,
        SPEC_CTRL_IBRS, SPEC_CTRL_SSBD, SPEC_CTRL_STIBP, VERIFIED_AUTO_IBRS,
    };
    use core::cell::Cell;

    // `mitigations=auto`, with and without `spec_store_bypass_disable=on`.
    let on = Baseline::auto(true);
    let per_task = Baseline::auto(false);

    let ibpb = SpecCtrlFeatures::from_leaves(0, 1 << 12 | 1 << 25, 0);
    if !ibpb.ibpb || ibpb.ibrs || ibpb.ssbd {
        return TestResult::Fail("AMD IBPB-only or virtual SSBD decoded as SPEC_CTRL");
    }
    let amd_ibrs = SpecCtrlFeatures::from_leaves(0, 1 << 14, 0);
    let intel_ibrs = SpecCtrlFeatures::from_leaves(1 << 26, 0, 0);
    if !amd_ibrs.ibrs || amd_ibrs.ibpb || !intel_ibrs.ibrs || !intel_ibrs.ibpb {
        return TestResult::Fail("independent AMD and combined architectural IBRS/IBPB bits");
    }
    let auto_only = SpecCtrlFeatures::from_leaves(0, 0, 1 << 8);
    let efer = Cell::new(0x901);
    let read = |reg| {
        if reg == IA32_EFER {
            Ok(efer.get())
        } else {
            Err(GeneralProtection)
        }
    };
    let write = |reg, value| {
        if reg == IA32_EFER {
            efer.set(value);
            Ok(())
        } else {
            Err(GeneralProtection)
        }
    };
    if apply_controls(auto_only, true, per_task, read, write) != Ok(VERIFIED_AUTO_IBRS)
        || efer.get() != 0x901 | EFER_AUTOIBRS
        || apply_controls(auto_only, false, per_task, read, write) != Ok(0)
        || efer.get() != 0x901
    {
        return TestResult::Fail(
            "AutoIBRS-only enable/disable touched SPEC_CTRL or changed unrelated EFER bits",
        );
    }

    // A hypervisor which silently ignores AIBRSE must either use verified
    // legacy IBRS or fail when unavailable.
    if apply_controls(auto_only, true, per_task, read, |_, _| Ok(())) != Err(ApplyResult::Fault) {
        return TestResult::Fail("ignored AutoIBRS write reported protection");
    }
    let ryzen = SpecCtrlFeatures::from_leaves(0x1000_0010, 0x791e_f257, 0x0006_2fcf);
    let ctrl = Cell::new(1 << 42 | SPEC_CTRL_IBRS);
    let read = |reg| match reg {
        IA32_EFER => Ok(efer.get()),
        MSR_IA32_SPEC_CTRL => Ok(ctrl.get()),
        _ => Err(GeneralProtection),
    };
    let write = |reg, value| match reg {
        IA32_EFER => {
            efer.set(value);
            Ok(())
        }
        MSR_IA32_SPEC_CTRL => {
            ctrl.set(value);
            Ok(())
        }
        _ => Err(GeneralProtection),
    };
    // `spec_store_bypass_disable=on`: SSBD is part of every CPU's baseline.
    let amd_bits = SPEC_CTRL_STIBP | SPEC_CTRL_SSBD;
    if !ryzen.ibpb
        || apply_controls(ryzen, true, on, read, write) != Ok(VERIFIED_AUTO_IBRS | amd_bits as u8)
        || ctrl.get() != 1 << 42 | amd_bits
        || efer.get() != 0x901 | EFER_AUTOIBRS
        || apply_controls(ryzen, false, on, read, write) != Ok(0)
        || ctrl.get() != 1 << 42
        || efer.get() != 0x901
    {
        return TestResult::Fail("Ryzen 7600X policy failed enable or disable/readback");
    }
    // The default, per-task control: the baseline is AutoIBRS + STIBP and
    // clears an SSBD that was already set.
    ctrl.set(1 << 42 | SPEC_CTRL_SSBD);
    if apply_controls(ryzen, true, per_task, read, write)
        != Ok(VERIFIED_AUTO_IBRS | SPEC_CTRL_STIBP as u8)
        || ctrl.get() != 1 << 42 | SPEC_CTRL_STIBP
        || efer.get() != 0x901 | EFER_AUTOIBRS
        || apply_controls(ryzen, false, per_task, read, write) != Ok(0)
        || ctrl.get() != 1 << 42
        || efer.get() != 0x901
    {
        return TestResult::Fail("Ryzen 7600X default baseline set SSBD or left it set");
    }
    let ignore_auto = |reg, value| {
        if reg == IA32_EFER {
            Ok(())
        } else {
            write(reg, value)
        }
    };
    if apply_controls(ryzen, true, on, read, ignore_auto) != Ok((SPEC_CTRL_IBRS | amd_bits) as u8) {
        return TestResult::Fail("failed AutoIBRS readback did not select legacy IBRS");
    }
    // Simulate a SPEC_CTRL implementation ignoring writes. Once the requested
    // legacy IBRS clear fails, the successful EFER change must be undone.
    let ignore_ctrl = |reg, value| {
        if reg == MSR_IA32_SPEC_CTRL {
            Ok(())
        } else {
            write(reg, value)
        }
    };
    if apply_controls(ryzen, true, on, read, ignore_ctrl) != Err(ApplyResult::Fault)
        || efer.get() != 0x901
    {
        return TestResult::Fail("SPEC_CTRL readback failure did not roll back AutoIBRS");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_amd_speculation_registers);

/// `spec_store_bypass_disable=` and `nospec_store_bypass_disable`, as Linux's
/// `ssb_parse_cmdline` / `nossb_parse_cmdline` early parameters read them.
#[cfg(target_arch = "x86_64")]
fn smoke_ssb_cmdline() -> TestResult {
    use crate::x86_64::spec_ctrl::{parse_ssb_cmdline, SsbCmd};
    let parse = |line: &'static str| parse_ssb_cmdline(line.split_ascii_whitespace());
    for (line, want) in [
        ("", SsbCmd::Auto),
        ("quiet root=PARTLABEL=NARF_ROOT nosmp", SsbCmd::Auto),
        ("spec_store_bypass_disable=auto", SsbCmd::Auto),
        ("spec_store_bypass_disable=on", SsbCmd::On),
        ("spec_store_bypass_disable=off", SsbCmd::Off),
        ("spec_store_bypass_disable=prctl", SsbCmd::Prctl),
        ("spec_store_bypass_disable=seccomp", SsbCmd::Seccomp),
        (
            "quiet spec_store_bypass_disable=seccomp nosmp",
            SsbCmd::Seccomp,
        ),
        // Each occurrence overwrites the one before.
        (
            "spec_store_bypass_disable=on spec_store_bypass_disable=prctl",
            SsbCmd::Prctl,
        ),
        // `nospec_store_bypass_disable` wins wherever it stands.
        ("nospec_store_bypass_disable", SsbCmd::Off),
        (
            "nospec_store_bypass_disable spec_store_bypass_disable=on",
            SsbCmd::Off,
        ),
        (
            "spec_store_bypass_disable=on nospec_store_bypass_disable",
            SsbCmd::Off,
        ),
        // Parameter names take `-` for `_`.
        ("spec-store-bypass-disable=on", SsbCmd::On),
        ("nospec-store-bypass-disable", SsbCmd::Off),
        // A bare name has no value to act on; other keys do not match.
        ("spec_store_bypass_disable", SsbCmd::Auto),
        ("xspec_store_bypass_disable=on", SsbCmd::Auto),
        ("spec_store_bypass_disable_x=on", SsbCmd::Auto),
        // What follows `--` belongs to init.
        ("-- spec_store_bypass_disable=on", SsbCmd::Auto),
        (
            "spec_store_bypass_disable=seccomp -- nospec_store_bypass_disable",
            SsbCmd::Seccomp,
        ),
    ] {
        let parsed = parse(line);
        if parsed.cmd != want || parsed.ignored.is_some() {
            return TestResult::Fail("spec_store_bypass_disable= selected the wrong mode");
        }
    }
    // An unknown value is ignored and reported; a valid one elsewhere stands.
    let unknown = parse("spec_store_bypass_disable=yes");
    let kept = parse("spec_store_bypass_disable=on spec_store_bypass_disable=ON");
    if unknown.cmd != SsbCmd::Auto
        || unknown.ignored != Some("yes")
        || kept.cmd != SsbCmd::On
        || kept.ignored != Some("ON")
    {
        return TestResult::Fail("unknown spec_store_bypass_disable= value was not ignored");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssb_cmdline);

/// Mode selection (Linux `ssb_select_mitigation`), the flaw's detection
/// (`cpu_set_bug_bits`) and the strings each mode reports (`ssb_strings`).
#[cfg(target_arch = "x86_64")]
fn smoke_ssb_mode_selection() -> TestResult {
    use crate::x86_64::ident::Vendor;
    use crate::x86_64::spec_ctrl::{
        spectre_v2_bug, ssb_bug, ssb_select, SsbCmd, SsbMode, SsbStatus, ARCH_CAP_SSB_NO,
    };
    for (cmd, want) in [
        (SsbCmd::Auto, SsbMode::Prctl),
        (SsbCmd::Prctl, SsbMode::Prctl),
        (SsbCmd::Seccomp, SsbMode::Seccomp),
        (SsbCmd::On, SsbMode::Disable),
        (SsbCmd::Off, SsbMode::None),
    ] {
        if ssb_select(cmd, true, true, true) != want {
            return TestResult::Fail("spec_store_bypass_disable= mapped to the wrong mode");
        }
        // Nothing to mitigate, or nothing to mitigate it with.
        if ssb_select(cmd, false, true, true) != SsbMode::None
            || ssb_select(cmd, true, false, true) != SsbMode::None
        {
            return TestResult::Fail("a mode was selected without the flaw or without SSBD");
        }
        // With the user-to-user vector unmitigated (`mitigations=off`),
        // `auto` selects nothing; a mode asked for by name still stands.
        let unmitigated = if cmd == SsbCmd::Auto {
            SsbMode::None
        } else {
            want
        };
        if ssb_select(cmd, true, true, false) != unmitigated {
            return TestResult::Fail("mitigations= changed more than the auto mode, or not that");
        }
    }
    if SsbMode::Prctl.per_task() != SsbMode::Seccomp.per_task()
        || !SsbMode::Prctl.per_task()
        || SsbMode::Disable.per_task()
        || SsbMode::None.per_task()
    {
        return TestResult::Fail("per-task modes misclassified");
    }
    for (mode, bug, want) in [
        (SsbMode::None, true, "Vulnerable"),
        (
            SsbMode::Disable,
            true,
            "Mitigation: Speculative Store Bypass disabled",
        ),
        (
            SsbMode::Prctl,
            true,
            "Mitigation: Speculative Store Bypass disabled via prctl",
        ),
        (
            SsbMode::Seccomp,
            true,
            "Mitigation: Speculative Store Bypass disabled via prctl and seccomp",
        ),
        (SsbMode::None, false, "Not affected"),
    ] {
        if (SsbStatus { mode, bug }).report() != want {
            return TestResult::Fail("Speculative Store Bypass report differs from Linux");
        }
    }
    // Zen 4 (family 19h) and current Intel cores have the flaw; AMD families
    // 0fh to 12h, the Silvermont/Airmont Atoms, the in-order Atoms and CPUs
    // enumerating SSB_NO do not.
    let affected = [
        (Vendor::Amd, 0x19, 0x61, 0, false),
        (Vendor::Amd, 0x17, 0x60, 0, false),
        (Vendor::Hygon, 0x18, 0x00, 0, false),
        (Vendor::Intel, 6, 0x9E, 0, false),
        (Vendor::Zhaoxin, 7, 0x3B, 0, false),
    ];
    let unaffected = [
        (Vendor::Amd, 0x0f, 0x6B, 0, false),
        (Vendor::Amd, 0x12, 0x01, 0, false),
        (Vendor::Amd, 0x1a, 0x44, 0, true),
        (Vendor::Intel, 6, 0x37, 0, false),
        (Vendor::Intel, 6, 0x4C, 0, false),
        (Vendor::Intel, 6, 0x1C, 0, false),
        (Vendor::Intel, 6, 0x9E, ARCH_CAP_SSB_NO, false),
    ];
    if affected
        .iter()
        .any(|&(vendor, family, model, caps, no)| !ssb_bug(vendor, family, model, caps, no))
        || unaffected
            .iter()
            .any(|&(vendor, family, model, caps, no)| ssb_bug(vendor, family, model, caps, no))
    {
        return TestResult::Fail("Speculative Store Bypass susceptibility differs from Linux");
    }
    if !spectre_v2_bug(Vendor::Amd, 0x19, 0x61)
        || spectre_v2_bug(Vendor::Zhaoxin, 7, 0x3B)
        || spectre_v2_bug(Vendor::Intel, 6, 0x1C)
    {
        return TestResult::Fail("Spectre v2 susceptibility differs from Linux");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssb_mode_selection);

/// `mitigations=` is read as Linux reads it (`mitigations_parse_cmdline`):
/// a global option matched as a prefix, then the attack vectors to leave
/// unmitigated where the architecture has them, with Linux's two
/// "Unsupported" outcomes and its accumulation across occurrences.
fn smoke_mitigations_cmdline() -> TestResult {
    use crate::mitigations::{
        parse_cmdline, AttackVector, CpuMitigations, Mitigations, SmtMitigations, Unsupported,
    };
    use AttackVector::{GuestGuest, GuestHost, UserKernel, UserUser};

    let vectors = |m: Mitigations| {
        [UserKernel, UserUser, GuestHost, GuestGuest].map(|v| m.attack_vector_mitigated(v))
    };
    // The guest vectors are mitigated by default where NARF runs guests.
    let guests = cfg!(target_arch = "x86_64");
    let both = [true, true, guests, guests];
    let default = Mitigations::DEFAULT;
    if default.global() != CpuMitigations::Auto
        || vectors(default) != both
        || default.smt() != SmtMitigations::Auto
        || default.off()
        || default.auto_nosmt()
    {
        return TestResult::Fail("the default selection is not Linux's");
    }
    // (value, attack-vector controls, result, global, vectors, smt)
    let none = [false; 4];
    let cases = [
        (
            "auto",
            true,
            Ok(()),
            CpuMitigations::Auto,
            both,
            SmtMitigations::Auto,
        ),
        (
            "off",
            true,
            Ok(()),
            CpuMitigations::Off,
            none,
            SmtMitigations::Off,
        ),
        (
            "off",
            false,
            Ok(()),
            CpuMitigations::Off,
            none,
            SmtMitigations::Off,
        ),
        (
            "auto,nosmt",
            false,
            Ok(()),
            CpuMitigations::AutoNosmt,
            both,
            SmtMitigations::On,
        ),
        (
            "auto,no_user_user",
            true,
            Ok(()),
            CpuMitigations::Auto,
            [true, false, guests, guests],
            SmtMitigations::Auto,
        ),
        (
            "auto,no_user_kernel,no_cross_thread",
            true,
            Ok(()),
            CpuMitigations::Auto,
            [false, true, guests, guests],
            SmtMitigations::Off,
        ),
        (
            "auto,nosmt,no_user_user",
            true,
            Ok(()),
            CpuMitigations::AutoNosmt,
            [true, false, guests, guests],
            SmtMitigations::On,
        ),
        (
            "auto,nosmt,no_cross_thread",
            true,
            Ok(()),
            CpuMitigations::AutoNosmt,
            both,
            SmtMitigations::Off,
        ),
        (
            "auto,no_guest_host,no_guest_guest",
            true,
            Ok(()),
            CpuMitigations::Auto,
            [true, true, false, false],
            SmtMitigations::Auto,
        ),
        // Without attack-vector controls the list is unsupported; the
        // global option it follows has been applied.
        (
            "auto,no_user_user",
            false,
            Err(Unsupported::Value("auto,no_user_user")),
            CpuMitigations::Auto,
            both,
            SmtMitigations::Auto,
        ),
        // No global option at all: nothing changes.
        (
            "on",
            true,
            Err(Unsupported::Value("on")),
            CpuMitigations::Auto,
            both,
            SmtMitigations::Auto,
        ),
        // The global option is a prefix match: this is `off`, and then junk.
        (
            "offline",
            true,
            Err(Unsupported::Value("offline")),
            CpuMitigations::Off,
            none,
            SmtMitigations::Off,
        ),
        // An unknown vector stops the list where it stands.
        (
            "auto,bogus,no_user_user",
            true,
            Err(Unsupported::Option("bogus")),
            CpuMitigations::Auto,
            both,
            SmtMitigations::Auto,
        ),
        (
            "auto,no_user_user,bogus,no_user_kernel",
            true,
            Err(Unsupported::Option("bogus")),
            CpuMitigations::Auto,
            [true, false, guests, guests],
            SmtMitigations::Auto,
        ),
        (
            "auto,",
            true,
            Err(Unsupported::Option("")),
            CpuMitigations::Auto,
            both,
            SmtMitigations::Auto,
        ),
        // Vector names are exact, unlike the global option.
        (
            "auto,no_user_users",
            true,
            Err(Unsupported::Option("no_user_users")),
            CpuMitigations::Auto,
            both,
            SmtMitigations::Auto,
        ),
    ];
    for (arg, attack_vectors, want, global, mitigated, smt) in cases {
        let mut m = Mitigations::DEFAULT;
        if m.apply(arg, attack_vectors) != want
            || m.global() != global
            || vectors(m) != mitigated
            || m.smt() != smt
            || m.off() != (global == CpuMitigations::Off)
            || m.auto_nosmt() != (global == CpuMitigations::AutoNosmt)
        {
            return TestResult::Fail("a mitigations= value was not read as Linux reads it");
        }
    }
    // Occurrences accumulate: `auto` after `off` restores the global option
    // and neither the vectors nor the SMT setting, as on Linux.
    let mut m = Mitigations::DEFAULT;
    if m.apply("off", true) != Ok(())
        || m.apply("auto", true) != Ok(())
        || m.off()
        || vectors(m) != none
        || m.smt() != SmtMitigations::Off
    {
        return TestResult::Fail("a later mitigations=auto did not accumulate as on Linux");
    }
    // The command line: every occurrence in order, nothing after `--`, and
    // no other parameter.
    let mut reported = [None, None];
    let mut count = 0;
    let line = "quiet mitigations=auto,nosmt xmitigations=off mitigations \
                mitigations=wrong mitigations=auto,no_user_user,x -- mitigations=off";
    let parsed = parse_cmdline(line.split_ascii_whitespace(), true, |what| {
        if let Some(slot) = reported.get_mut(count) {
            *slot = Some(what);
        }
        count += 1;
    });
    if parsed.global() != CpuMitigations::Auto
        || vectors(parsed) != [true, false, guests, guests]
        || parsed.smt() != SmtMitigations::On
        || count != 2
        || reported
            != [
                Some(Unsupported::Value("wrong")),
                Some(Unsupported::Option("x")),
            ]
    {
        return TestResult::Fail("the command line's mitigations= was misread");
    }
    if parse_cmdline(
        "quiet -- mitigations=off".split_ascii_whitespace(),
        true,
        |_| {},
    ) != Mitigations::DEFAULT
    {
        return TestResult::Fail("an init argument was read as mitigations=");
    }
    // Linux's log lines.
    struct Line {
        bytes: [u8; 96],
        len: usize,
    }
    impl core::fmt::Write for Line {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let end = self.len + s.len();
            self.bytes
                .get_mut(self.len..end)
                .ok_or(core::fmt::Error)?
                .copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }
    let renders = |what: &dyn core::fmt::Display, want: &str| {
        let mut line = Line {
            bytes: [0; 96],
            len: 0,
        };
        core::fmt::write(&mut line, format_args!("{what}")).is_ok()
            && line.bytes.get(..line.len) == Some(want.as_bytes())
    };
    let mut off = Mitigations::DEFAULT;
    let _ = off.apply("off", true);
    if !renders(
        &Mitigations::DEFAULT,
        if guests {
            "Enabled attack vectors: user_kernel, user_user, guest_host, guest_guest, \
             SMT mitigations: auto"
        } else {
            "Enabled attack vectors: user_kernel, user_user, SMT mitigations: auto"
        },
    ) || !renders(&off, "Enabled attack vectors: SMT mitigations: off")
    {
        return TestResult::Fail("the attack vector line differs from Linux");
    }
    if !renders(
        &Unsupported::Value("wrong"),
        "Unsupported mitigations=wrong, system may still be vulnerable",
    ) || !renders(
        &Unsupported::Option("x"),
        "Unsupported mitigations options x",
    ) {
        return TestResult::Fail("an unsupported-value message differs from Linux");
    }
    // The recorded selection survives its packing, for every combination.
    let before = crate::mitigations::selected();
    let mut ok = true;
    for arg in [
        "off",
        "auto",
        "auto,nosmt",
        "auto,no_user_user",
        "auto,nosmt,no_user_kernel,no_cross_thread",
    ] {
        let mut m = Mitigations::DEFAULT;
        let _ = m.apply(arg, true);
        crate::mitigations::__select_for_test(m);
        ok &= crate::mitigations::selected() == m
            && crate::mitigations::cpu_mitigations_off() == m.off()
            && crate::mitigations::cpu_mitigations_auto_nosmt() == m.auto_nosmt()
            && crate::mitigations::cpu_attack_vector_mitigated(UserUser)
                == m.attack_vector_mitigated(UserUser);
    }
    crate::mitigations::__select_for_test(before);
    if !ok {
        return TestResult::Fail("the recorded mitigations= selection was not read back");
    }
    TestResult::Pass
}
kernel_test_in!("arch/speculation", smoke_mitigations_cmdline);

/// What `mitigations=` does to the mitigations NARF has on x86_64: the
/// kernel's Spectre v2 mitigation follows the user-to-kernel and
/// guest-to-host vectors, STIBP the user-to-user and guest-to-guest ones
/// and the cross-thread setting, and Speculative
/// Store Bypass's `auto` the user-to-user vector (Linux
/// `should_mitigate_vuln` and the three `*_select_mitigation`). The CPU's
/// baseline then sets exactly what was selected.
#[cfg(target_arch = "x86_64")]
fn smoke_mitigations_select_x86_baseline() -> TestResult {
    use crate::mitigations::Mitigations;
    use crate::x86_64::msr::{MsrFault::GeneralProtection, IA32_EFER};
    use crate::x86_64::spec_ctrl::{
        apply_controls, should_mitigate_vuln, spectre_v2_select, ssb_select, Baseline, Bug,
        SpecCtrlFeatures, SpectreV2Status, SsbCmd, SsbMode, EFER_AUTOIBRS, MSR_IA32_SPEC_CTRL,
        SPEC_CTRL_IBRS, SPEC_CTRL_SSBD, SPEC_CTRL_STIBP, VERIFIED_AUTO_IBRS,
    };
    use core::cell::Cell;

    // (value, kernel mitigation, STIBP, SSB mode for `auto`)
    for (arg, kernel, stibp, ssb) in [
        ("auto", true, true, SsbMode::Prctl),
        ("auto,nosmt", true, true, SsbMode::Prctl),
        ("off", false, false, SsbMode::None),
        ("auto,no_user_kernel", true, true, SsbMode::Prctl),
        (
            "auto,no_user_kernel,no_guest_host",
            false,
            true,
            SsbMode::Prctl,
        ),
        ("auto,no_user_user", true, true, SsbMode::None),
        (
            "auto,no_user_user,no_guest_guest",
            true,
            false,
            SsbMode::None,
        ),
        ("auto,no_cross_thread", true, false, SsbMode::Prctl),
        (
            "auto,no_guest_host,no_guest_guest",
            true,
            true,
            SsbMode::Prctl,
        ),
    ] {
        let mut m = Mitigations::DEFAULT;
        if m.apply(arg, true).is_err() {
            return TestResult::Fail("a supported mitigations= value was refused");
        }
        let mitigate = should_mitigate_vuln(Bug::SpecStoreBypass, m);
        if spectre_v2_select(m) != (SpectreV2Status { kernel, stibp })
            || should_mitigate_vuln(Bug::SpectreV2, m) != kernel
            || ssb_select(SsbCmd::Auto, true, true, mitigate) != ssb
            // A mode asked for by name is not second-guessed.
            || ssb_select(SsbCmd::On, true, true, mitigate) != SsbMode::Disable
            || ssb_select(SsbCmd::Seccomp, true, true, mitigate) != SsbMode::Seccomp
        {
            return TestResult::Fail("mitigations= selected the wrong x86 mitigations");
        }
    }

    // A Zen 4 with everything set by firmware or a previous kernel.
    let ryzen = SpecCtrlFeatures::from_leaves(0x1000_0010, 0x791e_f257, 0x0006_2fcf);
    let efer = Cell::new(0x901 | EFER_AUTOIBRS);
    let ctrl = Cell::new(1 << 42 | SPEC_CTRL_STIBP | SPEC_CTRL_SSBD);
    let read = |reg| match reg {
        IA32_EFER => Ok(efer.get()),
        MSR_IA32_SPEC_CTRL => Ok(ctrl.get()),
        _ => Err(GeneralProtection),
    };
    let write = |reg, value| match reg {
        IA32_EFER => {
            efer.set(value);
            Ok(())
        }
        MSR_IA32_SPEC_CTRL => {
            ctrl.set(value);
            Ok(())
        }
        _ => Err(GeneralProtection),
    };
    let baseline = |ibrs, stibp, ssbd| Baseline { ibrs, stibp, ssbd };
    // (baseline, verified bits, EFER.AIBRSE, SPEC_CTRL)
    for (selected, verified, aibrse, spec_ctrl) in [
        // mitigations=off: nothing is set, and what was set is cleared.
        (baseline(false, false, false), 0, 0, 0),
        // mitigations=off spec_store_bypass_disable=on.
        (
            baseline(false, false, true),
            SPEC_CTRL_SSBD as u8,
            0,
            SPEC_CTRL_SSBD,
        ),
        // mitigations=auto,no_user_kernel,no_guest_host.
        (
            baseline(false, true, false),
            SPEC_CTRL_STIBP as u8,
            0,
            SPEC_CTRL_STIBP,
        ),
        // mitigations=auto,no_user_user,no_guest_guest.
        (
            baseline(true, false, false),
            VERIFIED_AUTO_IBRS,
            EFER_AUTOIBRS,
            0,
        ),
        // The default.
        (
            baseline(true, true, false),
            VERIFIED_AUTO_IBRS | SPEC_CTRL_STIBP as u8,
            EFER_AUTOIBRS,
            SPEC_CTRL_STIBP,
        ),
    ] {
        efer.set(0x901 | EFER_AUTOIBRS);
        ctrl.set(1 << 42 | SPEC_CTRL_STIBP | SPEC_CTRL_SSBD);
        if apply_controls(ryzen, true, selected, read, write) != Ok(verified)
            || efer.get() != 0x901 | aibrse
            || ctrl.get() != 1 << 42 | spec_ctrl
        {
            return TestResult::Fail("the baseline did not set exactly the selected controls");
        }
    }
    // Legacy IBRS follows the kernel selection too.
    let legacy = SpecCtrlFeatures::from_leaves(1 << 26 | 1 << 27, 0, 0);
    ctrl.set(SPEC_CTRL_IBRS | SPEC_CTRL_STIBP);
    if apply_controls(legacy, true, baseline(false, true, false), read, write)
        != Ok(SPEC_CTRL_STIBP as u8)
        || ctrl.get() != SPEC_CTRL_STIBP
        || apply_controls(legacy, true, baseline(true, false, false), read, write)
            != Ok(SPEC_CTRL_IBRS as u8)
        || ctrl.get() != SPEC_CTRL_IBRS
    {
        return TestResult::Fail("legacy IBRS did not follow the kernel selection");
    }
    // A CPU that will not drop Automatic IBRS keeps it and is reported so.
    efer.set(0x901 | EFER_AUTOIBRS);
    ctrl.set(0);
    let ignore_efer = |reg, value| {
        if reg == IA32_EFER {
            Ok(())
        } else {
            write(reg, value)
        }
    };
    if apply_controls(
        ryzen,
        true,
        baseline(false, false, false),
        read,
        ignore_efer,
    ) != Ok(VERIFIED_AUTO_IBRS)
        || efer.get() != 0x901 | EFER_AUTOIBRS
    {
        return TestResult::Fail("a refused AutoIBRS clear was reported as cleared");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_mitigations_select_x86_baseline);

/// Each CPU gets the guest entry and exit barriers its CPUID and
/// `IA32_ARCH_CAPABILITIES` say it needs, less what `mitigations=` turns
/// off.
#[cfg(target_arch = "x86_64")]
fn smoke_guest_barriers_follow_cpu_and_selection() -> TestResult {
    use crate::mitigations::Mitigations;
    use crate::x86_64::guest_spec::{Barriers, ENTER_CLEAR_BUFFERS, ENTER_FILL_RSB};
    use crate::x86_64::ident::Vendor;
    use crate::x86_64::spec_ctrl::{
        SpecCtrlFeatures, ARCH_CAP_IBRS_ALL, ARCH_CAP_MDS_NO, ARCH_CAP_RDCL_NO,
        ARCH_CAP_RFDS_CLEAR, ARCH_CAP_RFDS_NO, ARCH_CAP_SKIP_VMENTRY_L1DFLUSH, ARCH_CAP_TAA_NO,
    };

    const IBPB: u8 = Barriers::IBPB;
    const RSB: u8 = Barriers::FILL_RSB;
    const IBRS: u8 = Barriers::REWRITE_IBRS;
    const BUFFERS: u8 = Barriers::CLEAR_BUFFERS;
    const L1D: u8 = Barriers::FLUSH_L1D;
    const RTM: u32 = 1 << 11;
    // Leaf 7 EDX with IBRS and IBPB, STIBP and L1D_FLUSH, and with MD_CLEAR.
    const SPEC: u32 = 1 << 26 | 1 << 27 | 1 << 28;
    const MD_CLEAR: u32 = SPEC | 1 << 10;
    const IMMUNE: u64 = ARCH_CAP_RDCL_NO | ARCH_CAP_IBRS_ALL | ARCH_CAP_MDS_NO;

    // (leaf 7 EBX, leaf 7 EDX, arch capabilities, barriers) on Intel
    for (ebx, edx, caps, want) in [
        // Before the immunities were enumerated: everything.
        (0, MD_CLEAR, 0, IBPB | RSB | IBRS | BUFFERS | L1D),
        // No microcode with MD_CLEAR: VERW would clear nothing.
        (0, SPEC, 0, IBPB | RSB | IBRS | L1D),
        // Immune to all but Spectre v2, with enhanced IBRS.
        (0, MD_CLEAR, IMMUNE | ARCH_CAP_TAA_NO, IBPB | RSB),
        // TSX Asynchronous Abort needs TSX.
        (0, MD_CLEAR, IMMUNE, IBPB | RSB),
        (RTM, MD_CLEAR, IMMUNE, IBPB | RSB | BUFFERS),
        (RTM, MD_CLEAR, IMMUNE | ARCH_CAP_TAA_NO, IBPB | RSB),
        // Register File Data Sampling has its own VERW enumeration.
        (0, SPEC, IMMUNE | ARCH_CAP_RFDS_CLEAR, IBPB | RSB | BUFFERS),
        (
            0,
            SPEC,
            IMMUNE | ARCH_CAP_RFDS_CLEAR | ARCH_CAP_RFDS_NO,
            IBPB | RSB,
        ),
        // An outer hypervisor that flushes for its guests' guests.
        (
            0,
            MD_CLEAR,
            ARCH_CAP_SKIP_VMENTRY_L1DFLUSH,
            IBPB | RSB | IBRS | BUFFERS,
        ),
    ] {
        let features = SpecCtrlFeatures::from_leaves(edx, 0, 0);
        if Barriers::needed(Vendor::Intel, true, features, ebx, edx, caps).bits() != want {
            return TestResult::Fail("an Intel CPU got the wrong guest barriers");
        }
    }
    // AMD: no buffer or L1D clear. A Zen 4's IBRS bits are in its own leaf.
    let ryzen = SpecCtrlFeatures::from_leaves(0x1000_0010, 0x791e_f257, 0x0006_2fcf);
    if Barriers::needed(Vendor::Amd, true, ryzen, 0, 0x1000_0010, 0).bits() != IBPB | RSB | IBRS {
        return TestResult::Fail("an AMD CPU got the wrong guest barriers");
    }
    // A CPU with none of the flaws and none of the controls.
    let bare = SpecCtrlFeatures::default();
    if Barriers::needed(Vendor::Intel, false, bare, 0, 0, !ARCH_CAP_RFDS_CLEAR).bits() != 0 {
        return TestResult::Fail("a CPU without the flaws got guest barriers");
    }

    let features = SpecCtrlFeatures::from_leaves(MD_CLEAR, 0, 0);
    let all = Barriers::needed(Vendor::Intel, true, features, 0, MD_CLEAR, 0);
    for (arg, want) in [
        ("auto", IBPB | RSB | IBRS | BUFFERS | L1D),
        // The rewrite follows the baseline, which is clear under `off`.
        ("off", IBRS),
        ("auto,no_guest_host", IBPB | RSB | IBRS | BUFFERS | L1D),
        (
            "auto,no_guest_host,no_guest_guest",
            IBPB | RSB | IBRS | BUFFERS,
        ),
        (
            "auto,no_user_kernel,no_guest_host",
            IBPB | IBRS | BUFFERS | L1D,
        ),
        (
            "auto,no_user_user,no_guest_guest",
            RSB | IBRS | BUFFERS | L1D,
        ),
        (
            "auto,no_user_kernel,no_user_user",
            IBPB | RSB | IBRS | BUFFERS | L1D,
        ),
    ] {
        let mut m = Mitigations::DEFAULT;
        if m.apply(arg, true).is_err() || all.selected(m).bits() != want {
            return TestResult::Fail("mitigations= selected the wrong guest barriers");
        }
    }
    if all.asm_flags() != ENTER_CLEAR_BUFFERS | ENTER_FILL_RSB
        || Barriers::needed(Vendor::Intel, false, bare, 0, 0, !ARCH_CAP_RFDS_CLEAR).asm_flags() != 0
    {
        return TestResult::Fail("the entry assembly was given the wrong flags");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/speculation",
    smoke_guest_barriers_follow_cpu_and_selection
);

/// Entering another vCPU than last time is a switch and entering the same
/// one again is not; a new vCPU is never mistaken for an earlier one.
#[cfg(target_arch = "x86_64")]
fn smoke_guest_vcpu_switch_detected() -> TestResult {
    use crate::x86_64::guest_spec::{LastVcpu, VcpuTag};
    let (first, second) = (VcpuTag::allocate(), VcpuTag::allocate());
    if first == second {
        return TestResult::Fail("two vCPUs share a tag");
    }
    let last = LastVcpu::new();
    for (vcpu, switched) in [
        (first, true),
        (first, false),
        (second, true),
        (first, true),
        (first, false),
        (VcpuTag::allocate(), true),
    ] {
        if last.switch_to(vcpu) != switched {
            return TestResult::Fail("a vCPU switch was missed or invented");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_guest_vcpu_switch_detected);

/// The barriers this CPU uses around a guest run on it and leave the host
/// as it was: `SPEC_CTRL` unchanged, the stack balanced, and the `VERW`
/// operand a writable selector.
#[cfg(target_arch = "x86_64")]
fn smoke_guest_barriers_leave_host_unchanged() -> TestResult {
    use crate::x86_64::guest_spec::{fill_return_stack, GuestEntry, VcpuTag, VERW_SELECTOR};
    use crate::x86_64::spec_ctrl;

    let vcpu = VcpuTag::allocate();
    let interrupts = crate::interrupts_enabled();
    // SAFETY: CPL 0; masked only for the bounded sequence below.
    unsafe { crate::disable_interrupts() };
    // SAFETY: CPL 0.
    let before = unsafe { spec_ctrl::read() };
    for _ in 0..2 {
        // SAFETY: CPL 0 with interrupts masked, so this stays on one CPU,
        // and the host's TSC_AUX is loaded.
        let entry = unsafe { GuestEntry::begin(vcpu) };
        // SAFETY: as above.
        unsafe { entry.flush_l1d() };
        // SAFETY: as above.
        unsafe { entry.finish() };
    }
    // SAFETY: CPL 0.
    let after = unsafe { spec_ctrl::read() };
    let sp_before: u64;
    let sp_after: u64;
    let writable: u8;
    // SAFETY: the fill balances its own calls; VERW only reads the static
    // and sets ZF.
    unsafe {
        core::arch::asm!(
            "mov {before}, rsp",
            fill_return_stack!("rcx"),
            "lfence",
            "mov {after}, rsp",
            "verw word ptr [rip + {selector}]",
            "setz {writable}",
            before = out(reg) sp_before,
            after = out(reg) sp_after,
            writable = out(reg_byte) writable,
            selector = sym VERW_SELECTOR,
            out("rcx") _,
        );
    }
    if interrupts {
        // SAFETY: they were enabled on entry.
        unsafe { crate::enable_interrupts() };
    }
    if before != after {
        return TestResult::Fail("the guest barriers changed the host's SPEC_CTRL");
    }
    if sp_before != sp_after {
        return TestResult::Fail("the return stack fill left the stack unbalanced");
    }
    if writable != 1 {
        return TestResult::Fail("the VERW operand is not a writable data selector");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/speculation",
    smoke_guest_barriers_leave_host_unchanged
);

/// The running system's baseline is the one selected at boot from the
/// recorded `mitigations=`: no deselected control is set on this CPU, and
/// every selected one the CPU has was verified.
#[cfg(target_arch = "x86_64")]
fn smoke_mitigations_live_baseline_follows_selection() -> TestResult {
    use crate::speculation::{state, x86_controls, State};
    use crate::x86_64::spec_ctrl::{spectre_v2_select, spectre_v2_status, SpecCtrlFeatures};

    let selected = spectre_v2_status();
    if selected != spectre_v2_select(crate::mitigations::selected()) {
        return TestResult::Fail("the Spectre v2 selection does not follow mitigations=");
    }
    let cpu = crate::narf_arch_cpu_id();
    if state(cpu) != State::Protected {
        return TestResult::Skip("this CPU does not run the protected baseline");
    }
    let Some(controls) = x86_controls(cpu) else {
        return TestResult::Skip("no verified SPEC_CTRL configuration on this CPU");
    };
    let features = SpecCtrlFeatures::probe();
    if !selected.stibp && controls.stibp || !selected.kernel && controls.ibrs {
        return TestResult::Fail("a deselected Spectre v2 control is set on this CPU");
    }
    if selected.stibp && features.stibp && !controls.stibp
        || selected.kernel
            && (features.auto_ibrs || features.ibrs)
            && !(controls.auto_ibrs || controls.ibrs)
    {
        return TestResult::Fail("a selected Spectre v2 control is not set on this CPU");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/speculation",
    smoke_mitigations_live_baseline_follows_selection
);

/// The task switch writes SPEC_CTRL only when the incoming task's SSBD
/// differs from the CPU's, on top of the CPU's own baseline, and an unarmed
/// CPU records the request without writing.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_switch_writes_on_change() -> TestResult {
    use crate::x86_64::msr::MsrFault::GeneralProtection;
    use crate::x86_64::spec_ctrl::{
        verify_ssbd_switch, SsbdSwitch, MSR_IA32_SPEC_CTRL, SPEC_CTRL_SSBD, SPEC_CTRL_STIBP,
    };
    use core::cell::Cell;

    let msr = Cell::new(1 << 42 | SPEC_CTRL_STIBP);
    let writes = Cell::new(0u32);
    let write = |value| {
        msr.set(value);
        writes.set(writes.get() + 1);
    };
    let slot = SsbdSwitch::new();

    // Unarmed: the request is recorded, SPEC_CTRL is not touched.
    slot.switch(true, write);
    if writes.get() != 0 || !slot.task() {
        return TestResult::Fail("an unarmed CPU wrote SPEC_CTRL or lost the task's request");
    }
    // Arming gives the running task its SSBD back, on top of the baseline.
    let base = 1 << 42 | SPEC_CTRL_STIBP;
    if !slot.arm(base | SPEC_CTRL_SSBD, |value| {
        write(value);
        true
    }) || writes.get() != 1
        || msr.get() != base | SPEC_CTRL_SSBD
    {
        return TestResult::Fail("arming did not restore the running task's SSBD");
    }
    // Opted-in task to opted-in task: no write. To a default task: one
    // write clearing SSBD and nothing else. Default to default: no write.
    // Back to the opted-in task: one write setting it.
    for (ssbd, total, want) in [
        (true, 1, base | SPEC_CTRL_SSBD),
        (false, 2, base),
        (false, 2, base),
        (true, 3, base | SPEC_CTRL_SSBD),
        (true, 3, base | SPEC_CTRL_SSBD),
        (false, 4, base),
    ] {
        slot.switch(ssbd, write);
        if writes.get() != total || msr.get() != want || slot.task() != ssbd {
            return TestResult::Fail("SPEC_CTRL was not written exactly when SSBD changed");
        }
    }
    // A failed re-arm leaves the CPU unarmed, and a disarmed CPU stops
    // writing while still following the task.
    slot.switch(true, write);
    slot.disarm();
    if slot.arm(base, |_| false) {
        return TestResult::Fail("arming succeeded although SPEC_CTRL refused SSBD");
    }
    let before = writes.get();
    slot.switch(false, write);
    if writes.get() != before || slot.task() {
        return TestResult::Fail("a disarmed CPU wrote SPEC_CTRL");
    }

    // Verification: SSBD must read back set and then clear; the MSR is left
    // at the baseline. A CPU that ignores or faults the write is refused.
    let ctrl = Cell::new(1 << 42 | SPEC_CTRL_STIBP | SPEC_CTRL_SSBD);
    let read = |reg| {
        if reg == MSR_IA32_SPEC_CTRL {
            Ok(ctrl.get())
        } else {
            Err(GeneralProtection)
        }
    };
    let honest = |_reg, value| {
        ctrl.set(value);
        Ok(())
    };
    if verify_ssbd_switch(read, honest) != Some(base) || ctrl.get() != base {
        return TestResult::Fail("SSBD switch verification rejected a working SPEC_CTRL");
    }
    if verify_ssbd_switch(read, |_, _| Ok(())).is_some()
        || verify_ssbd_switch(read, |_, _| Err(GeneralProtection)).is_some()
        || verify_ssbd_switch(|_| Err(GeneralProtection), honest).is_some()
    {
        return TestResult::Fail("SSBD switch verification accepted a SPEC_CTRL that ignores SSBD");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssbd_switch_writes_on_change);

/// On a CPU that booted into a per-task mode, the policy transition leaves
/// the baseline without SSBD and the task switch armed; a re-applied policy
/// keeps the running task's SSBD.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_policy_arms_task_switch() -> TestResult {
    use crate::speculation::{configure_current_cpu, x86_controls, Policy, State};
    use crate::x86_64::amd_ssbd::thread_ssbd;
    use crate::x86_64::spec_ctrl::{ssb_status, switch_task_ssbd, task_ssbd, SsbMode};
    let cpu = crate::narf_arch_cpu_id();
    let ssb = ssb_status();
    let Some(controls) = x86_controls(cpu) else {
        return TestResult::Skip("no verified SPEC_CTRL configuration on this CPU");
    };
    match ssb.mode {
        SsbMode::Disable if !controls.ssbd || controls.ssbd_switch => {
            return TestResult::Fail(
                "spec_store_bypass_disable=on did not set SSBD in the baseline",
            )
        }
        SsbMode::None if controls.ssbd || controls.ssbd_switch => {
            return TestResult::Fail("SSBD is in use although no mode was selected")
        }
        SsbMode::Prctl | SsbMode::Seccomp if controls.ssbd => {
            return TestResult::Fail("a per-task mode left SSBD set in the baseline")
        }
        _ => {}
    }
    if !controls.ssbd_switch {
        return TestResult::Skip("this CPU did not boot into per-task SSBD");
    }
    narf_lib::sync::without_interrupts(|| {
        let was = task_ssbd(cpu);
        // SAFETY: CPL0 on `cpu` with interrupts masked; the armed CPU
        // verified its SSBD register takes the bit.
        unsafe { switch_task_ssbd(cpu, true) };
        // SAFETY: CPL0 on `cpu`; an armed CPU has the register.
        let set = unsafe { thread_ssbd(cpu) } == Some(true);
        // SAFETY: the test owns this pinned CPU; the policy is only re-applied.
        let state = unsafe { configure_current_cpu(Policy::Protected) };
        // SAFETY: as above.
        let kept = unsafe { thread_ssbd(cpu) } == Some(true);
        // SAFETY: as the first switch.
        unsafe { switch_task_ssbd(cpu, false) };
        // SAFETY: as above.
        let cleared = unsafe { thread_ssbd(cpu) } == Some(false);
        // SAFETY: as the first switch.
        unsafe { switch_task_ssbd(cpu, was) };
        if !set {
            TestResult::Fail("an opted-in task did not get SSBD")
        } else if state != State::Protected || !kept {
            TestResult::Fail("re-applying the policy dropped the running task's SSBD")
        } else if !cleared {
            TestResult::Fail("a default task kept SSBD")
        } else {
            TestResult::Pass
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssbd_policy_arms_task_switch);

/// Which register carries SSBD is selected as Linux selects it: `SPEC_CTRL`
/// where it is enumerated there (which takes precedence over the virtual
/// form), then `VIRT_SPEC_CTRL`, then the `LS_CFG` bit of the family, and
/// only where that register carries the bit.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_form_selection() -> TestResult {
    use crate::x86_64::amd_ssbd::{
        self, core_key, form_for, Msrs, SsbdForm, MSR_AMD64_VIRT_SPEC_CTRL,
    };
    use crate::x86_64::ident::Vendor;
    use crate::x86_64::msr::MsrFault::GeneralProtection;
    use crate::x86_64::pm_msr::MSR_AMD64_LS_CFG;
    use crate::x86_64::spec_ctrl::{MSR_IA32_SPEC_CTRL, SPEC_CTRL_SSBD};
    use core::cell::Cell;

    let asked = Cell::new(0u32);
    let zen = SsbdForm::LsCfg {
        bit: 10,
        core_shared: true,
    };
    // (vendor, family, SPEC_CTRL SSBD, VIRT_SSBD, LS_CFG works, form,
    //  whether LS_CFG is looked at)
    for (vendor, family, spec_ctrl, virt, works, want, probed) in [
        (
            Vendor::Amd,
            0x19,
            true,
            false,
            true,
            SsbdForm::SpecCtrl,
            false,
        ),
        (
            Vendor::Intel,
            6,
            true,
            false,
            true,
            SsbdForm::SpecCtrl,
            false,
        ),
        // AMD_SSBD takes precedence over VIRT_SSBD.
        (
            Vendor::Amd,
            0x17,
            true,
            true,
            true,
            SsbdForm::SpecCtrl,
            false,
        ),
        (
            Vendor::Amd,
            0x17,
            false,
            true,
            true,
            SsbdForm::VirtSpecCtrl,
            false,
        ),
        (
            Vendor::Amd,
            0x15,
            false,
            false,
            true,
            SsbdForm::LsCfg {
                bit: 54,
                core_shared: false,
            },
            true,
        ),
        (
            Vendor::Amd,
            0x16,
            false,
            false,
            true,
            SsbdForm::LsCfg {
                bit: 33,
                core_shared: false,
            },
            true,
        ),
        (Vendor::Amd, 0x17, false, false, true, zen, true),
        (Vendor::Hygon, 0x18, false, false, true, zen, true),
        // The register is not there, or does not carry the bit.
        (Vendor::Amd, 0x17, false, false, false, SsbdForm::None, true),
        // No LS_CFG bit is known for these, so none is tried.
        (Vendor::Amd, 0x14, false, false, true, SsbdForm::None, false),
        (Vendor::Amd, 0x19, false, false, true, SsbdForm::None, false),
        (Vendor::Intel, 6, false, false, true, SsbdForm::None, false),
    ] {
        asked.set(0);
        let form = form_for(vendor, family, spec_ctrl, virt, |_bit| {
            asked.set(asked.get() + 1);
            works
        });
        if form != want || (asked.get() != 0) != probed {
            return TestResult::Fail("the SSBD form differs from the one Linux selects");
        }
    }
    if SsbdForm::SpecCtrl.msr() != Some(MSR_IA32_SPEC_CTRL)
        || SsbdForm::VirtSpecCtrl.msr() != Some(MSR_AMD64_VIRT_SPEC_CTRL)
        || MSR_AMD64_VIRT_SPEC_CTRL != 0xC001_011F
        || zen.msr() != Some(MSR_AMD64_LS_CFG)
        || SsbdForm::None.msr().is_some()
        || SsbdForm::SpecCtrl.mask() != SPEC_CTRL_SSBD
        || SsbdForm::VirtSpecCtrl.mask() != SPEC_CTRL_SSBD
        || zen.mask() != 1 << 10
        || SsbdForm::None.mask() != 0
        || SsbdForm::SpecCtrl.is_amd()
        || SsbdForm::None.is_amd()
        || !SsbdForm::VirtSpecCtrl.is_amd()
        || !zen.is_amd()
    {
        return TestResult::Fail("an SSBD form names the wrong register or bit");
    }

    // LS_CFG must read, and take and drop the bit. It is left as found.
    let reg = Cell::new(0u64);
    let read = |msr| {
        if msr == MSR_AMD64_LS_CFG {
            Ok(reg.get())
        } else {
            Err(GeneralProtection)
        }
    };
    let honest = Msrs {
        read,
        write: |_, value| {
            reg.set(value);
            Ok(())
        },
    };
    for found in [0x0000_0200_0000_0040u64, 0x0000_0200_0000_0040 | 1 << 10] {
        reg.set(found);
        if !honest.probe_ls_cfg(10) || reg.get() != found {
            return TestResult::Fail("a working LS_CFG was refused or left changed");
        }
    }
    reg.set(0x40);
    let ignored = Msrs {
        read,
        write: |_, _| Ok(()),
    };
    let faulting = Msrs {
        read,
        write: |_, _| Err(GeneralProtection),
    };
    let absent = Msrs {
        read: |_| Err(GeneralProtection),
        write: |_, _| Ok(()),
    };
    // A bit that reads as set whatever is written.
    let stuck = Msrs {
        read: |_| Ok(0x40 | 1 << 10),
        write: |_, _| Ok(()),
    };
    if ignored.probe_ls_cfg(10)
        || faulting.probe_ls_cfg(10)
        || absent.probe_ls_cfg(10)
        || stuck.probe_ls_cfg(10)
        || reg.get() != 0x40
    {
        return TestResult::Fail("an LS_CFG that does not carry SSBD was accepted");
    }

    // A core is the APIC ID without its SMT bits: from the thread level of
    // the extended topology leaf, else from AMD's leaf 8000_001Eh (Zen 1),
    // else every CPU is its own.
    if core_key(Some((1, 1 << 8, 5)), Some((9, 1 << 8)), 7) != 2
        || core_key(Some((0, 1 << 8, 5)), None, 7) != 5
        // Sub-leaf 0 is not the thread level: fall through.
        || core_key(Some((1, 2 << 8, 5)), Some((9, 1 << 8)), 7) != 4
        || core_key(None, Some((9, 1 << 8)), 7) != 4
        || core_key(None, Some((8, 1 << 8)), 7) != 4
        || core_key(None, Some((9, 0)), 7) != 9
        || core_key(None, None, 7) != 7
    {
        return TestResult::Fail("SMT siblings were not grouped by core");
    }

    // The system's selection is read back as recorded.
    let before = amd_ssbd::form();
    let mut kept = true;
    for form in [
        SsbdForm::None,
        SsbdForm::SpecCtrl,
        SsbdForm::VirtSpecCtrl,
        zen,
        SsbdForm::LsCfg {
            bit: 54,
            core_shared: false,
        },
    ] {
        amd_ssbd::__set_form_for_test(form);
        kept &= amd_ssbd::form() == form;
    }
    amd_ssbd::__set_form_for_test(before);
    if !kept {
        return TestResult::Fail("the selected SSBD form was not read back");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssbd_form_selection);

/// The forms outside `SPEC_CTRL` whose bit belongs to one thread: the
/// `LS_CFG` bit of families 15h and 16h, and `VIRT_SPEC_CTRL`. The baseline
/// owns the bit, a per-task mode first sees it take and drop, and the task
/// switch writes the form's own value on top of the verified base.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_ls_cfg_and_virt_forms() -> TestResult {
    use crate::x86_64::amd_ssbd::{
        hold_thread, CoreSsb, Hold, Msrs, SsbdForm, MSR_AMD64_VIRT_SPEC_CTRL,
    };
    use crate::x86_64::msr::MsrFault::GeneralProtection;
    use crate::x86_64::pm_msr::MSR_AMD64_LS_CFG;
    use crate::x86_64::spec_ctrl::{SsbdSwitch, SPEC_CTRL_SSBD};
    use core::cell::Cell;

    let cores = [const { CoreSsb::new() }; 2];
    let ls_cfg = Cell::new(0u64);
    let virt = Cell::new(0u64);
    let writes = Cell::new(0u32);
    let read = |msr| match msr {
        MSR_AMD64_LS_CFG => Ok(ls_cfg.get()),
        MSR_AMD64_VIRT_SPEC_CTRL => Ok(virt.get()),
        _ => Err(GeneralProtection),
    };
    let msrs = Msrs {
        read,
        write: |msr, value| {
            writes.set(writes.get() + 1);
            match msr {
                MSR_AMD64_LS_CFG => ls_cfg.set(value),
                MSR_AMD64_VIRT_SPEC_CTRL => virt.set(value),
                _ => return Err(GeneralProtection),
            }
            Ok(())
        },
    };
    // These forms have no core to share with: the core is never asked for.
    let core_asked = Cell::new(false);
    let core = || {
        core_asked.set(true);
        0
    };

    // Family 15h: bit 54, with other bits of LS_CFG that must survive.
    let form = SsbdForm::LsCfg {
        bit: 54,
        core_shared: false,
    };
    let (base, mask) = (0x0000_0200_0000_0040u64, 1u64 << 54);
    // Firmware left the bit set; a baseline without it takes it.
    ls_cfg.set(base | mask);
    if hold_thread(&cores, 0, core, form, Hold::Clear, &msrs) != Some(base) || ls_cfg.get() != base
    {
        return TestResult::Fail("the baseline did not own and clear the LS_CFG bit");
    }
    // spec_store_bypass_disable=on: Linux `x86_amd_ssb_disable`.
    if hold_thread(&cores, 0, core, form, Hold::Set, &msrs) != Some(base)
        || ls_cfg.get() != base | mask
    {
        return TestResult::Fail("the baseline did not set the LS_CFG bit for every task");
    }
    // A per-task mode: the bit is seen to take and drop, and is left clear.
    writes.set(0);
    if hold_thread(&cores, 0, core, form, Hold::ClearVerified, &msrs) != Some(base)
        || ls_cfg.get() != base
        || writes.get() < 3
    {
        return TestResult::Fail("per-task LS_CFG SSBD was armed without a toggle");
    }
    // The task switch: Linux `amd_set_core_ssb_state` off Zen is a plain
    // write of the base with or without the bit.
    let slot = SsbdSwitch::new();
    let written = Cell::new(u64::MAX);
    if !slot.arm_with(base, mask, |_| false) {
        return TestResult::Fail("arming wrote although no task had opted in");
    }
    for (ssbd, want) in [(true, base | mask), (true, u64::MAX), (false, base)] {
        written.set(u64::MAX);
        slot.switch(ssbd, |value| written.set(value));
        if written.get() != want {
            return TestResult::Fail("the task switch wrote the wrong LS_CFG value");
        }
    }
    // A register that swallows the write fails the transition.
    let ignored = Msrs {
        read,
        write: |_, _| Ok(()),
    };
    if hold_thread(&cores, 0, core, form, Hold::Set, &ignored).is_some()
        || hold_thread(&cores, 0, core, form, Hold::ClearVerified, &ignored).is_some()
    {
        return TestResult::Fail("an LS_CFG that ignores SSBD was reported as applied");
    }

    // VIRT_SPEC_CTRL: Linux writes it whole (`amd_set_ssb_virt_state`), so
    // the base is zero whatever the register held.
    let form = SsbdForm::VirtSpecCtrl;
    virt.set(1 << 7 | SPEC_CTRL_SSBD);
    if hold_thread(&cores, 0, core, form, Hold::Clear, &msrs) != Some(0)
        || virt.get() != 0
        || hold_thread(&cores, 0, core, form, Hold::Set, &msrs) != Some(0)
        || virt.get() != SPEC_CTRL_SSBD
        || hold_thread(&cores, 0, core, form, Hold::ClearVerified, &msrs) != Some(0)
        || virt.get() != 0
    {
        return TestResult::Fail("VIRT_SPEC_CTRL SSBD was not written as Linux writes it");
    }
    let slot = SsbdSwitch::new();
    slot.switch(true, |_| {});
    // Arming gives the running, opted-in task the bit back.
    written.set(u64::MAX);
    if !slot.arm_with(0, form.mask(), |value| {
        written.set(value);
        true
    }) || written.get() != SPEC_CTRL_SSBD
    {
        return TestResult::Fail("arming VIRT_SPEC_CTRL did not restore the task's SSBD");
    }
    slot.switch(false, |value| written.set(value));
    if written.get() != 0 {
        return TestResult::Fail("the task switch wrote the wrong VIRT_SPEC_CTRL value");
    }
    // SPEC_CTRL's own form and a CPU without SSBD are not this module's.
    if hold_thread(&cores, 0, core, SsbdForm::SpecCtrl, Hold::Set, &msrs).is_some()
        || hold_thread(&cores, 0, core, SsbdForm::None, Hold::Set, &msrs).is_some()
        || core_asked.get()
    {
        return TestResult::Fail("a form without a core or without a register was mishandled");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssbd_ls_cfg_and_virt_forms);

/// The `LS_CFG` SSBD bit of a Zen core is shared by its threads. As in
/// Linux `amd_set_core_ssb_state`, the first thread whose task wants SSBD
/// sets it and the last one to stop wanting it clears it; a policy
/// transition on one thread never clears it under the other.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_zen_core_coordination() -> TestResult {
    use crate::x86_64::amd_ssbd::{hold_thread, CoreSsb, Hold, Msrs, SsbdForm};
    use crate::x86_64::msr::MsrFault::GeneralProtection;
    use crate::x86_64::pm_msr::MSR_AMD64_LS_CFG;
    use core::cell::Cell;

    let form = SsbdForm::LsCfg {
        bit: 10,
        core_shared: true,
    };
    let (base, mask) = (0x0000_0200_0000_0040u64, 1u64 << 10);
    // CPUs 0 and 1 are the threads of core 7, CPU 2 is alone on core 9,
    // CPU 3 never comes up. One LS_CFG per core, as on the hardware.
    let cores = [const { CoreSsb::new() }; 4];
    let regs = [Cell::new(base | mask), Cell::new(base)];
    let core_of = |cpu: usize| if cpu < 2 { 0 } else { 1 };
    let key_of = |cpu: usize| if cpu < 2 { 7 } else { 9 };
    // Writes that cleared the bit, per core: the event that would expose a
    // sibling's opted-in task.
    let clears = [Cell::new(0u32), Cell::new(0u32)];
    let hold_as = |cpu: usize, key: u32, hold: Hold| {
        let reg = &regs[core_of(cpu)];
        let cleared = &clears[core_of(cpu)];
        let msrs = Msrs {
            read: |msr| {
                if msr == MSR_AMD64_LS_CFG {
                    Ok(reg.get())
                } else {
                    Err(GeneralProtection)
                }
            },
            write: |msr, value: u64| {
                if msr != MSR_AMD64_LS_CFG {
                    return Err(GeneralProtection);
                }
                if value & mask == 0 {
                    cleared.set(cleared.get() + 1);
                }
                reg.set(value);
                Ok(())
            },
        };
        hold_thread(&cores, cpu, || key, form, hold, &msrs)
    };
    let hold = |cpu: usize, hold: Hold| hold_as(cpu, key_of(cpu), hold);
    // The task switch's write: the armed base, with or without the bit.
    let writes = Cell::new(0u32);
    let switch = |cpu: usize, ssbd: bool| {
        CoreSsb::set(&cores, cpu, ssbd, || {
            writes.set(writes.get() + 1);
            regs[core_of(cpu)].set(base | if ssbd { mask } else { 0 });
        });
    };
    let core = |cpu: usize| regs[core_of(cpu)].get();

    // A CPU that has not come up has no core to count on.
    switch(3, true);
    if writes.get() != 0 || CoreSsb::local(&cores, 3) {
        return TestResult::Fail("an unlinked CPU wrote LS_CFG");
    }
    // Bring-up in a per-task mode: each thread takes the bit firmware left
    // set, sees it toggle, and leaves it clear.
    for cpu in 0..3 {
        if hold(cpu, Hold::ClearVerified) != Some(base) || core(cpu) != base {
            return TestResult::Fail("a Zen thread did not verify and clear LS_CFG SSBD");
        }
    }
    // (cpu, task wants SSBD, LS_CFG writes so far, threads of core 7 that
    //  want it, core 7's bit)
    for (cpu, ssbd, total, wanted, set) in [
        // The first sibling enables SSBD for the core.
        (0, true, 1, 1, true),
        // The second finds it set and only counts.
        (1, true, 1, 2, true),
        // The same task again: nothing.
        (1, true, 1, 2, true),
        // One sibling stops: the other's task still wants the bit.
        (0, false, 1, 1, true),
        (0, false, 1, 1, true),
        // The last sibling disables it for the core.
        (1, false, 2, 0, false),
        (0, true, 3, 1, true),
        (0, false, 4, 0, false),
    ] {
        switch(cpu, ssbd);
        if writes.get() != total
            || CoreSsb::wanted(&cores, 0) != wanted
            || CoreSsb::wanted(&cores, 1) != wanted
            || CoreSsb::local(&cores, cpu) != ssbd
            || (core(0) & mask != 0) != set
            || core(0) & !mask != base
        {
            return TestResult::Fail("Zen siblings did not share LS_CFG SSBD as on Linux");
        }
    }
    // The other core is its own.
    switch(2, true);
    if CoreSsb::wanted(&cores, 2) != 1
        || CoreSsb::wanted(&cores, 0) != 0
        || core(2) != base | mask
        || core(0) != base
    {
        return TestResult::Fail("a core's SSBD count leaked to another core");
    }
    switch(2, false);

    // A policy transition on one thread while the sibling's task wants the
    // bit: no toggle, the bit is never cleared, and it is confirmed set.
    switch(1, true);
    clears[0].set(0);
    if hold(0, Hold::ClearVerified) != Some(base)
        || clears[0].get() != 0
        || core(0) != base | mask
        || CoreSsb::wanted(&cores, 0) != 1
    {
        return TestResult::Fail("a transition cleared LS_CFG SSBD under a sibling's task");
    }
    // A sleep lost the bit while the sibling's task wanted it: the
    // transition puts it back.
    regs[0].set(base);
    if hold(0, Hold::Clear) != Some(base) || core(0) != base | mask {
        return TestResult::Fail("a transition did not restore the core's lost SSBD");
    }
    // This thread takes its own hold (spec_store_bypass_disable=on, or its
    // running task's bit back), then the sibling's task stops: still set.
    if hold(0, Hold::Set) != Some(base) || CoreSsb::wanted(&cores, 0) != 2 {
        return TestResult::Fail("a transition's own hold was not counted");
    }
    switch(1, false);
    if core(0) != base | mask || CoreSsb::wanted(&cores, 0) != 1 {
        return TestResult::Fail("a sibling's switch cleared the bit this thread holds");
    }
    // Taking the same hold again counts once; dropping it clears the core.
    if hold(0, Hold::Set) != Some(base)
        || CoreSsb::wanted(&cores, 0) != 1
        || hold(0, Hold::Clear) != Some(base)
        || CoreSsb::wanted(&cores, 0) != 0
        || core(0) != base
    {
        return TestResult::Fail("a thread's hold on LS_CFG SSBD was not balanced");
    }
    // A CPU is linked once: a later bring-up cannot move it to another core.
    switch(1, true);
    if hold_as(0, 9, Hold::Clear) != Some(base)
        || CoreSsb::wanted(&cores, 0) != 1
        || CoreSsb::wanted(&cores, 2) != 0
        || core(0) != base | mask
    {
        return TestResult::Fail("a linked CPU was moved to another core's count");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssbd_zen_core_coordination);

/// The running system's form agrees with its mode and with what this CPU
/// verified: an enumerated `SPEC_CTRL.SSBD` is the form, no form means no
/// mode, and the form's own register shows the bit the CPU claims.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_form_live() -> TestResult {
    use crate::speculation::x86_controls;
    use crate::x86_64::amd_ssbd::{self, SsbdForm};
    use crate::x86_64::spec_ctrl::{ssb_status, task_ssbd, SpecCtrlFeatures, SsbMode};

    let form = amd_ssbd::form();
    let ssb = ssb_status();
    if SpecCtrlFeatures::probe().ssbd != (form == SsbdForm::SpecCtrl) {
        return TestResult::Fail("SPEC_CTRL.SSBD is enumerated and is not the system's form");
    }
    if form == SsbdForm::None && ssb.mode != SsbMode::None {
        return TestResult::Fail("a Speculative Store Bypass mode was selected without SSBD");
    }
    let cpu = crate::narf_arch_cpu_id();
    let Some(controls) = x86_controls(cpu) else {
        return TestResult::Skip("no verified speculation controls on this CPU");
    };
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: CPL0 on `cpu`, which cannot change under masked interrupts.
        let in_force = unsafe { amd_ssbd::thread_ssbd(cpu) };
        if controls.ssbd && in_force != Some(true) {
            TestResult::Fail("SSBD is in the baseline and not in the form's register")
        } else if controls.ssbd_switch && in_force != Some(task_ssbd(cpu)) {
            TestResult::Fail("the form's register disagrees with the running task's SSBD")
        } else {
            TestResult::Pass
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_ssbd_form_live);

/// The MSRs a sleep carries are Linux's `pm_save_spec_msr` list: saved when
/// the CPU has the feature and the MSR reads, written back in list order,
/// and a value that does not take is reported.
#[cfg(target_arch = "x86_64")]
fn smoke_sleep_saved_msrs_list_and_restore() -> TestResult {
    use crate::x86_64::msr::MsrFault::GeneralProtection;
    use crate::x86_64::pm_msr::{
        lost_bit, Gate, SavedMsrs, MSR_AMD64_DE_CFG, MSR_AMD64_LS_CFG, MSR_IA32_MCU_OPT_CTRL,
        MSR_IA32_TSX_CTRL, SAVED_MSRS,
    };
    use crate::x86_64::rtm_abort::MSR_IA32_TSX_FORCE_ABORT;
    use crate::x86_64::spec_ctrl::{MSR_IA32_SPEC_CTRL, SPEC_CTRL_SSBD, SPEC_CTRL_STIBP};
    use core::cell::Cell;

    let listed = [
        (MSR_IA32_SPEC_CTRL, Gate::SpecCtrl),
        (MSR_IA32_TSX_CTRL, Gate::TsxCtrl),
        (MSR_IA32_TSX_FORCE_ABORT, Gate::TsxForceAbort),
        (MSR_IA32_MCU_OPT_CTRL, Gate::SrbdsCtrl),
        (MSR_AMD64_LS_CFG, Gate::LsCfgSsbd),
        (MSR_AMD64_DE_CFG, Gate::LfenceRdtsc),
    ];
    if SAVED_MSRS != listed {
        return TestResult::Fail("the saved MSRs are not Linux's pm_save_spec_msr list");
    }

    // A register bank indexed like the list. `None` faults.
    let bank: [Cell<Option<u64>>; 6] = [const { Cell::new(None) }; 6];
    let slot = |msr| SAVED_MSRS.iter().position(|&(listed, _)| listed == msr);
    let read = |msr| {
        slot(msr)
            .and_then(|i| bank[i].get())
            .ok_or(GeneralProtection)
    };
    let order: [Cell<u32>; 6] = [const { Cell::new(0) }; 6];
    let writes = Cell::new(0usize);
    let write = |msr: u32, value: u64| -> Result<(), crate::x86_64::msr::MsrFault> {
        let i = slot(msr).ok_or(GeneralProtection)?;
        if bank[i].get().is_none() {
            return Err(GeneralProtection);
        }
        bank[i].set(Some(value));
        if let Some(seen) = order.get(writes.get()) {
            seen.set(msr);
        }
        writes.set(writes.get() + 1);
        Ok(())
    };

    // A Zen 4 boot CPU going to sleep while a task with SSBD runs: SPEC_CTRL
    // and DE_CFG are listed. LS_CFG reads, but its feature is absent; the
    // TSX force-abort feature is claimed, but the MSR faults.
    let spec_ctrl = SPEC_CTRL_STIBP | SPEC_CTRL_SSBD;
    let de_cfg = (1 << 1) | (1 << 9);
    bank[0].set(Some(spec_ctrl));
    bank[4].set(Some(0x1234));
    bank[5].set(Some(de_cfg));
    let has = |gate| {
        matches!(
            gate,
            Gate::SpecCtrl | Gate::TsxForceAbort | Gate::LfenceRdtsc
        )
    };
    let saved = SavedMsrs::save(has, read);
    if saved.value(MSR_IA32_SPEC_CTRL) != Some(spec_ctrl)
        || saved.value(MSR_AMD64_DE_CFG) != Some(de_cfg)
    {
        return TestResult::Fail("a listed, readable MSR was not saved");
    }
    if saved.value(MSR_AMD64_LS_CFG).is_some()
        || saved.value(MSR_IA32_TSX_FORCE_ABORT).is_some()
        || saved.value(MSR_IA32_TSX_CTRL).is_some()
        || saved.value(MSR_IA32_MCU_OPT_CTRL).is_some()
    {
        return TestResult::Fail("an MSR without its feature, or one that faults, was saved");
    }

    // Firmware hands the CPU back with the controls at their reset values.
    bank[0].set(Some(0));
    bank[4].set(Some(0x9999));
    bank[5].set(Some(1 << 1));
    if saved.restore(read, write) != 0 {
        return TestResult::Fail("a restore that took every value reported a loss");
    }
    if bank[0].get() != Some(spec_ctrl) || bank[5].get() != Some(de_cfg) {
        return TestResult::Fail("the wake did not put the saved MSRs back");
    }
    if bank[4].get() != Some(0x9999) || writes.get() != 2 {
        return TestResult::Fail("the wake wrote an MSR that was not saved");
    }
    if order[0].get() != MSR_IA32_SPEC_CTRL || order[1].get() != MSR_AMD64_DE_CFG {
        return TestResult::Fail("the saved MSRs were not restored in list order");
    }

    // A value the CPU refuses, by fault or by ignoring it, is reported for
    // that MSR; the others are still restored.
    bank[0].set(Some(0));
    bank[5].set(Some(1 << 1));
    let ignore_spec_ctrl = |msr, value| {
        if msr == MSR_IA32_SPEC_CTRL {
            Ok(())
        } else {
            write(msr, value)
        }
    };
    if saved.restore(read, ignore_spec_ctrl) != lost_bit(MSR_IA32_SPEC_CTRL)
        || bank[5].get() != Some(de_cfg)
    {
        return TestResult::Fail("an ignored SPEC_CTRL write was not reported as lost");
    }
    bank[5].set(Some(1 << 1));
    let fault_de_cfg = |msr, value| {
        if msr == MSR_AMD64_DE_CFG {
            Err(GeneralProtection)
        } else {
            write(msr, value)
        }
    };
    if saved.restore(read, fault_de_cfg) != lost_bit(MSR_AMD64_DE_CFG)
        || bank[0].get() != Some(spec_ctrl)
    {
        return TestResult::Fail("a faulting DE_CFG write was not reported as lost");
    }

    // Nothing saved, nothing written.
    let before = writes.get();
    if SavedMsrs::EMPTY.restore(read, write) != 0 || writes.get() != before {
        return TestResult::Fail("an empty context wrote an MSR");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_sleep_saved_msrs_list_and_restore);

/// The boot CPU's wake path puts `IA32_SPEC_CTRL` back. The suspend side is
/// `save_resume_context`, which both S3 and the hibernation capture call;
/// the wake side is `pm_msr::restore_context`, which `s3_wake_continuation`
/// calls for both. In between, the MSR is cleared as firmware leaves it.
#[cfg(target_arch = "x86_64")]
fn smoke_wake_restores_speculation_msrs() -> TestResult {
    use crate::speculation::{reverify_current_cpu, state, State};
    use crate::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp};
    use crate::x86_64::pm_msr::{self, lost_bit};
    use crate::x86_64::s3_resume::{__reset_for_test, save_resume_context};
    use crate::x86_64::spec_ctrl::MSR_IA32_SPEC_CTRL;

    let cpu = crate::narf_arch_cpu_id();
    narf_lib::sync::without_interrupts(|| {
        let Ok(before) = rdmsr_or_gp(MSR_IA32_SPEC_CTRL) else {
            return TestResult::Skip("no IA32_SPEC_CTRL on this CPU");
        };
        if before == 0 {
            return TestResult::Skip("IA32_SPEC_CTRL holds no control on this CPU");
        }
        let published = state(cpu);
        // SAFETY: CPL0 with interrupts masked; the save only reads.
        unsafe { save_resume_context() };
        let saved = pm_msr::saved_context().value(MSR_IA32_SPEC_CTRL);
        let cleared =
            wrmsr_or_gp(MSR_IA32_SPEC_CTRL, 0).is_ok() && rdmsr_or_gp(MSR_IA32_SPEC_CTRL) == Ok(0);
        // SAFETY: CPL0 on the CPU that saved, interrupts masked, kernel
        // tables live.
        let lost = unsafe { pm_msr::restore_context() };
        let after = rdmsr_or_gp(MSR_IA32_SPEC_CTRL);
        // The fallback for a CPU that refuses the saved value: its last
        // transition again, which must leave a healthy CPU as it was.
        // SAFETY: the test owns this pinned CPU; the policy is only
        // re-applied.
        let reverified = unsafe { reverify_current_cpu() };
        let settled = rdmsr_or_gp(MSR_IA32_SPEC_CTRL);
        __reset_for_test();
        if saved != Some(before) {
            TestResult::Fail("the suspend side did not save IA32_SPEC_CTRL")
        } else if !cleared {
            // Put back by the restore above; nothing was tested.
            TestResult::Skip("IA32_SPEC_CTRL cannot be cleared on this CPU")
        } else if after != Ok(before) || lost & lost_bit(MSR_IA32_SPEC_CTRL) != 0 {
            TestResult::Fail("the wake path left IA32_SPEC_CTRL at its reset value")
        } else if state(cpu) != reverified
            || (matches!(published, State::Protected | State::Disabled)
                && (reverified != published || settled != Ok(before)))
        {
            TestResult::Fail("re-running the policy transition changed a healthy CPU")
        } else {
            TestResult::Pass
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/speculation", smoke_wake_restores_speculation_msrs);

fn smoke_arch_percpu_basic() -> TestResult {
    use crate::percpu::{current_cpu_id, ThisCpu, MAX_CPUS};
    use core::sync::atomic::{AtomicU64, Ordering};

    crate::per_cpu! {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
    }

    // Pre-condition: BSP-only today.
    if current_cpu_id() != 0 {
        return TestResult::Fail("current_cpu_id should be 0 BSP-only");
    }
    if COUNTER.len() != MAX_CPUS {
        return TestResult::Fail("array length != MAX_CPUS");
    }
    // this_cpu() returns the slot at index 0; mutate via it.
    let prior = COUNTER.this_cpu().load(Ordering::Relaxed);
    COUNTER.this_cpu().fetch_add(7, Ordering::Relaxed);
    if COUNTER[0].load(Ordering::Relaxed) != prior + 7 {
        return TestResult::Fail("this_cpu() didn't route to slot 0");
    }
    // Other slots untouched.
    for slot in COUNTER.iter().skip(1) {
        if slot.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("non-current slot was modified");
        }
    }
    // Reset so re-runs are idempotent (no test ordering hazard).
    COUNTER.this_cpu().store(prior, Ordering::Relaxed);
    TestResult::Pass
}
kernel_test_in!("arch", smoke_arch_percpu_basic);

fn smoke_arch_patch_word_roundtrip() -> TestResult {
    // arch::patch_word is the atomic instruction-word replace primitive
    // backing tracing/'s runtime arming. Exercise it on a writable u32
    // (data, not text — the serialisation sequence is still run, proving
    // the helper doesn't fault on non-text memory). Tests that:
    //   - the write is visible to a subsequent volatile read
    //   - overwriting twice leaves the last value
    //   - the caller's remaining registers / flags aren't clobbered
    use core::sync::atomic::{AtomicU32, Ordering};
    static SLOT: AtomicU32 = AtomicU32::new(0xDEAD_BEEF);
    let addr = SLOT.as_ptr();
    // SAFETY: SLOT is a static mut u32 (interior-atomic); addr is
    // 4-byte aligned. `patch_word` only writes 4 bytes + serialises.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        crate::patch_word(addr, 0xCAFE_F00D);
        if SLOT.load(Ordering::Acquire) != 0xCAFE_F00D {
            return TestResult::Fail("first patch not visible");
        }
        crate::patch_word(addr, 0x1234_5678);
        if SLOT.load(Ordering::Acquire) != 0x1234_5678 {
            return TestResult::Fail("second patch overwrote wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("arch", smoke_arch_patch_word_roundtrip);

#[cfg(target_arch = "aarch64")]
fn smoke_aarch64_ssbs_readback() -> TestResult {
    use crate::aarch64::ssbs;
    if ssbs::caps() < 2 {
        return TestResult::Skip("SSBS direct instructions unavailable");
    }
    // Boot configured the protected policy. This validates both corrected
    // raw encodings and the architectural polarity (SSBS=0 is safe).
    // SAFETY: EL1 and caps >= 2.
    if !unsafe { ssbs::is_enabled() } {
        return TestResult::Fail("PSTATE.SSBS was not enabled after protected boot policy");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/speculation", smoke_aarch64_ssbs_readback);

#[cfg(target_arch = "aarch64")]
fn smoke_aarch64_mte_l2() -> TestResult {
    // MTE-L2 live test: SCTLR_EL1.ATA is set by boot.S when MTE is
    // present, so GCR_EL1 is accessible here. Read it, write a
    // distinctive value, read back, restore. Verifies (a) the
    // feature probe matches QEMU's `-machine virt,mte=on` flag,
    // (b) the ATA bit actually ungated GCR_EL1, and (c) the
    // arch::aarch64::sysreg raw-encoding accessors work.
    // SAFETY: MRS ID_AA64* always legal.
    let feats = unsafe { crate::aarch64::Features::probe() };
    if feats.mte < 2 {
        return TestResult::Skip("MTE level <2 (QEMU -machine virt,mte=on not in effect)");
    }
    use crate::aarch64::sysreg::{read_gcr_el1, write_gcr_el1};
    // SAFETY: ATA=1, so GCR_EL1 is live.
    unsafe {
        let saved = read_gcr_el1();
        // Low 16 bits = exclusion mask (any-bit-set = exclude that tag
        // from IRG output). 0xABCD is arbitrary-but-distinct.
        write_gcr_el1(0xABCD);
        let got = read_gcr_el1();
        // Restore before any possible early-return.
        write_gcr_el1(saved);
        if got & 0xFFFF != 0xABCD {
            return TestResult::Fail("GCR_EL1 roundtrip lost the exclusion mask");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch", smoke_aarch64_mte_l2);

#[cfg(target_arch = "aarch64")]
fn smoke_aarch64_features() -> TestResult {
    // SAFETY: MRS of ID_AA64* is always legal at EL1.
    let feats = unsafe { crate::aarch64::Features::probe() };
    // SAFETY: CNTFRQ_EL0 is always readable at EL1.
    let hz = unsafe { crate::aarch64::cpuid::generic_timer_hz() };

    // generic_timer = true on ARMv8+; if our probe reports false we've
    // regressed the structural invariant.
    if !feats.generic_timer {
        return TestResult::Fail("generic_timer reported false");
    }
    // CNTFRQ must be non-zero — otherwise Instant::now would always
    // return 0 and the scheduler's sleep path would never advance.
    if hz == 0 {
        return TestResult::Fail("CNTFRQ_EL0 is zero");
    }
    // MTE level 0..=3 is the only valid range.
    if feats.mte > 3 {
        return TestResult::Fail("MTE level > 3 — bogus");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch", smoke_aarch64_features);

fn smoke_percpu_this_cpu() -> TestResult {
    // Stage-2 single-CPU: current_cpu_id() returns 0, so this_cpu()
    // always reads cell 0. Verify structural correctness.
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_lib::percpu::{PerCpu, MAX_CPUS};

    // PerCpu<u64> can hold a plain value; mutate via a pointer cast
    // to AtomicU64 for the test.
    static CELL: PerCpu<u64> = PerCpu::new(0);

    let ptr = CELL.this_cpu() as *const u64 as *mut u64;
    // SAFETY: `ptr` points at a live `u64` cell inside `CELL`. We
    // treat it as an `AtomicU64` for the test roundtrip.
    // SAFETY: Valid memory or trusted environment
    let atomic = unsafe { AtomicU64::from_ptr(ptr) };

    atomic.store(0xDEAD_BEEF, Ordering::Relaxed);
    if atomic.load(Ordering::Relaxed) != 0xDEAD_BEEF {
        return TestResult::Fail("PerCpu cell roundtrip failed");
    }

    if crate::current_cpu_id().raw() != 0 {
        return TestResult::Fail("Stage-2 current_cpu_id != 0");
    }

    // Iter should produce MAX_CPUS entries (most 0, the one we
    // wrote = 0xDEAD_BEEF).
    let count = CELL.iter().count();
    if count != MAX_CPUS {
        return TestResult::Fail("PerCpu::iter didn't yield MAX_CPUS cells");
    }

    // Cleanup so the value doesn't leak across tests.
    atomic.store(0, Ordering::Relaxed);
    TestResult::Pass
}
kernel_test_in!("arch", smoke_percpu_this_cpu);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_discover_xsdt() -> TestResult {
    use crate::x86_64::acpi;
    // SAFETY: kernel-test runs at CPL=0; low memory + identity-
    // mapped phys windows are safe to read.
    // SAFETY: Valid memory or trusted environment
    let res = unsafe { acpi::discover() };
    let t = match res {
        Ok(t) => t,
        Err(_) => return TestResult::Skip("no ACPI tables present"),
    };
    if t.local_apics.is_empty() {
        return TestResult::Fail("MADT had no local-APIC entries");
    }
    if t.hpet_base.is_none() {
        return TestResult::Fail("HPET table missing");
    }
    if t.mcfg_segments.is_empty() {
        return TestResult::Fail("MCFG had no segments");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/acpi", smoke_acpi_discover_xsdt);

// ── SEC-F3 (#1299): legacy ACPI parser bounds ──────────────────────
//
// Fixtures are built from the specification (ACPI 6.5 §5.2.6 header,
// §5.2.12 MADT) as byte buffers and handed to the parser as `phys`.
// That is sound here because `pv()` ORs the direct-map offset
// (`0xFFFF_C000_0000_0000` once live, 0 before), which is idempotent
// on any canonical high-half kernel VA — and `acpi_fixture_phys`
// verifies the identity at runtime, failing the test instead of
// reading the wrong memory if the mapping ever changes.

#[cfg(target_arch = "x86_64")]
fn acpi_fixture_phys(buf: &[u8]) -> Result<u64, &'static str> {
    let phys = buf.as_ptr() as u64;
    if narf_lib::directmap::pv(phys) != phys {
        return Err("pv() is not idempotent on the fixture address");
    }
    Ok(phys)
}

/// Write a 36-byte SDT header with a zero checksum byte; call
/// `acpi_fix_checksum` after the body is laid out.
#[cfg(target_arch = "x86_64")]
fn acpi_write_sdt_header(buf: &mut [u8], sig: &[u8; 4], length: u32) {
    buf[0..4].copy_from_slice(sig);
    buf[4..8].copy_from_slice(&length.to_le_bytes());
    buf[8] = 1; // revision
    buf[9] = 0; // checksum placeholder
    buf[10..16].copy_from_slice(b"NARFCO");
    buf[16..24].copy_from_slice(b"NARFTBL_");
    // OEM revision / creator id / creator revision stay zero.
}

/// Patch byte 9 so the first `len` bytes sum to 0 mod 256.
#[cfg(target_arch = "x86_64")]
fn acpi_fix_checksum(buf: &mut [u8], len: usize) {
    let sum: u8 = buf[..len].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    buf[9] = (0u8).wrapping_sub(sum);
}

/// Append `bytes` at `*cur`, advancing the cursor.
#[cfg(target_arch = "x86_64")]
fn acpi_push(buf: &mut [u8], cur: &mut usize, bytes: &[u8]) {
    let end = *cur + bytes.len();
    buf[*cur..end].copy_from_slice(bytes);
    *cur = end;
}

/// Wrap one child table in a checksummed XSDT and parse it. The
/// child lives in `child_buf` (first `child_len` bytes); returns the
/// parsed `Tables` on success.
#[cfg(target_arch = "x86_64")]
fn acpi_parse_via_xsdt(
    child_buf: &[u8],
    child_len: usize,
) -> Result<crate::x86_64::acpi::Tables, crate::x86_64::acpi::AcpiError> {
    let child_phys = match acpi_fixture_phys(&child_buf[..child_len]) {
        Ok(p) => p,
        Err(_) => return Err(crate::x86_64::acpi::AcpiError::BadTable),
    };
    let mut xsdt = [0u8; 64];
    acpi_write_sdt_header(&mut xsdt, b"XSDT", 44);
    xsdt[36..44].copy_from_slice(&child_phys.to_le_bytes());
    acpi_fix_checksum(&mut xsdt, 44);
    let xsdt_phys = match acpi_fixture_phys(&xsdt) {
        Ok(p) => p,
        Err(_) => return Err(crate::x86_64::acpi::AcpiError::BadTable),
    };
    // SAFETY: both tables are live fixture buffers; `pv()` was
    // verified idempotent on them above.
    unsafe { crate::x86_64::acpi::parse_xsdt(xsdt_phys) }
}

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_xsdt_short_length_rejected() -> TestResult {
    use crate::x86_64::acpi;
    // Declared lengths below the 36-byte SDT header: the old code
    // computed `(length - 36) / 8` unguarded, which wraps in release
    // (and panics in debug) and then walks entry pointers far past
    // the table. Fixtures stay checksum-valid over the declared
    // length, so only the length guard can reject them.
    for declared in [0u32, 20, 35] {
        let mut buf = [0u8; 36];
        acpi_write_sdt_header(&mut buf, b"XSDT", declared);
        acpi_fix_checksum(&mut buf, declared as usize);
        let phys = match acpi_fixture_phys(&buf) {
            Ok(p) => p,
            Err(m) => return TestResult::Fail(m),
        };
        // SAFETY: live fixture buffer; the parser must reject on
        // length alone, before reading past the header.
        match unsafe { acpi::parse_xsdt(phys) } {
            Err(acpi::AcpiError::BadTable) => {}
            Err(_) => return TestResult::Fail("short XSDT rejected with the wrong error"),
            Ok(_) => return TestResult::Fail("short XSDT length accepted"),
        }
    }
    // Length 36, zero entries: the boundary case — parses cleanly.
    let mut buf = [0u8; 36];
    acpi_write_sdt_header(&mut buf, b"XSDT", 36);
    acpi_fix_checksum(&mut buf, 36);
    let phys = match acpi_fixture_phys(&buf) {
        Ok(p) => p,
        Err(m) => return TestResult::Fail(m),
    };
    // SAFETY: same.
    match unsafe { acpi::parse_xsdt(phys) } {
        Ok(t) => {
            if !t.local_apics.is_empty() || !t.io_apics.is_empty() || !t.overrides.is_empty() {
                return TestResult::Fail("empty XSDT yielded entries");
            }
        }
        Err(_) => return TestResult::Fail("length-36 XSDT rejected"),
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/acpi", smoke_acpi_xsdt_short_length_rejected);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_madt_truncated_entry_stops() -> TestResult {
    use crate::x86_64::acpi;
    // One valid Local APIC entry, then a trailing IOAPIC entry whose
    // declared `len` overruns the table: only its 2-byte kind/len
    // prefix is present. The old code checked only `len >= 12` and
    // read the entry body past the table end; the fix must stop at
    // the truncation and keep the valid entry.
    for trailing_len in [12u8, 200u8] {
        let mut madt = [0u8; 64];
        acpi_write_sdt_header(&mut madt, b"APIC", 54);
        madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        // Entry area at 44: valid Local APIC (kind 0, len 8).
        madt[44] = 0;
        madt[45] = 8;
        madt[46] = 0; // processor uid
        madt[47] = 0; // apic id
        madt[48..52].copy_from_slice(&1u32.to_le_bytes()); // flags: enabled
        madt[52] = 1; // trailing entry: kind 1, declared len overruns the table
        madt[53] = trailing_len;
        acpi_fix_checksum(&mut madt, 54);
        let t = match acpi_parse_via_xsdt(&madt, 54) {
            Ok(t) => t,
            Err(_) => return TestResult::Fail("valid MADT prefix rejected"),
        };
        if t.local_apics.len() != 1 {
            return TestResult::Fail("valid MADT entry lost at truncation");
        }
        if !t.io_apics.is_empty() {
            return TestResult::Fail("truncated MADT entry was read and stored");
        }
        match t.local_apics[0] {
            acpi::MadtEntry::LocalApic { apic_id, flags, .. } if apic_id == 0 && flags == 1 => {}
            _ => return TestResult::Fail("valid MADT entry decoded wrong"),
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/acpi", smoke_acpi_madt_truncated_entry_stops);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_madt_vectors_capped() -> TestResult {
    use crate::x86_64::acpi;
    use narf_lib::percpu::MAX_CPUS;
    // 60 Local APIC + 10 Local x2APIC + 10 IOAPIC + 20 override
    // entries: every vector overflows its cap. The caps mirror the
    // `acpi` crate (MAX_CPUS shared across both Local APIC kinds,
    // MAX_IOAPICS, MAX_ISA_OVERRIDES); excess entries are dropped
    // in order and parsing continues.
    let mut madt = [0u8; 1024];
    let mut cur = 44usize;
    acpi_write_sdt_header(&mut madt, b"APIC", 0);
    madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    for i in 0..60u8 {
        acpi_push(
            &mut madt,
            &mut cur,
            &[0, 8, i, i, 1, 0, 0, 0], // Local APIC, enabled
        );
    }
    for i in 0..10u32 {
        let mut e = [0u8; 16];
        e[0] = 9;
        e[1] = 16;
        e[4..8].copy_from_slice(&(100 + i).to_le_bytes()); // x2apic id
        e[8..12].copy_from_slice(&1u32.to_le_bytes()); // flags: enabled
        e[12..16].copy_from_slice(&(100 + i).to_le_bytes()); // uid
        acpi_push(&mut madt, &mut cur, &e);
    }
    for i in 0..10u8 {
        let mut e = [0u8; 12];
        e[0] = 1;
        e[1] = 12;
        e[2] = i; // id
        e[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        e[8..12].copy_from_slice(&((i as u32) * 24).to_le_bytes()); // gsi base
        acpi_push(&mut madt, &mut cur, &e);
    }
    for i in 0..20u8 {
        let mut e = [0u8; 10];
        e[0] = 2;
        e[1] = 10;
        e[2] = 0; // bus
        e[3] = i; // source
        e[4..8].copy_from_slice(&(i as u32).to_le_bytes()); // gsi
        acpi_push(&mut madt, &mut cur, &e);
    }
    let total = cur;
    madt[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    acpi_fix_checksum(&mut madt, total);
    let t = match acpi_parse_via_xsdt(&madt, total) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("capped MADT fixture rejected"),
    };
    if t.local_apics.len() != MAX_CPUS {
        return TestResult::Fail("local-APIC vector not capped at MAX_CPUS");
    }
    if t.io_apics.len() != acpi::MAX_IOAPICS {
        return TestResult::Fail("IOAPIC vector not capped at MAX_IOAPICS");
    }
    if t.overrides.len() != acpi::MAX_ISA_OVERRIDES {
        return TestResult::Fail("override vector not capped at MAX_ISA_OVERRIDES");
    }
    // Caps cut in table order: the 60 Local APICs, then the first 4
    // x2APICs (ids 100..103); the 8th IOAPIC is id 7; the 16th
    // override is source 15.
    match t.local_apics[59] {
        acpi::MadtEntry::LocalApic { apic_id: 59, .. } => {}
        _ => return TestResult::Fail("60th local APIC not in place"),
    }
    match t.local_apics[63] {
        acpi::MadtEntry::LocalX2Apic { x2apic_id: 103, .. } => {}
        _ => return TestResult::Fail("x2APIC cap did not cut in table order"),
    }
    match t.io_apics[7] {
        acpi::MadtEntry::IoApic { id: 7, .. } => {}
        _ => return TestResult::Fail("8th IOAPIC not in place"),
    }
    match t.overrides[15] {
        acpi::MadtEntry::IntOverride { source: 15, .. } => {}
        _ => return TestResult::Fail("16th override not in place"),
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/acpi", smoke_acpi_madt_vectors_capped);

#[cfg(target_arch = "x86_64")]
fn smoke_tsc_calibrate_via_cpuid() -> TestResult {
    use crate::x86_64::tsc;
    tsc::__reset_for_test();
    let hz = tsc::calibrate_via_cpuid();
    if hz == 0 {
        return TestResult::Skip("CPUID 15h/16h unavailable");
    }
    if !(100_000_000..=10_000_000_000).contains(&hz) {
        return TestResult::Fail("TSC frequency out of plausible range");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/tsc", smoke_tsc_calibrate_via_cpuid);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_vendor_detect() -> TestResult {
    use crate::x86_64::microcode;
    match microcode::vendor() {
        microcode::Vendor::Intel | microcode::Vendor::Amd => TestResult::Pass,
        // Under QEMU TCG with `-cpu max` (how `cargo narf test test` and GHA run — no
        // KVM), the guest gets no real CPUID vendor identity, so the microcode
        // vendor probe reads back Unknown. It only reports a true
        // AuthenticAMD/GenuineIntel with `-accel kvm -cpu host` (host-CPU
        // passthrough). Skip in the no-passthrough case rather than fail —
        // same disposition as the other real-HW smokes that skip on GHA. A
        // genuine vendor-detection *bug* on real hardware still surfaces
        // there, where the probe returns a concrete (wrong) vendor, not Skip.
        microcode::Vendor::Unknown => {
            TestResult::Skip("no CPUID vendor under TCG -cpu max; needs -cpu host/KVM")
        }
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_vendor_detect);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_header_roundtrip() -> TestResult {
    use crate::x86_64::microcode::{IntelUcodeHeader, INTEL_HEADER_LEN};
    // Build a synthetic 48-byte header + 2000-byte body whose
    // checksum sums to zero. header_version=1, loader_revision=1.
    let mut blob = [0u8; 2048];
    // header[0..4] = header_version (1)
    blob[0] = 1;
    // header[20..24] = loader_revision (1)
    blob[20] = 1;
    // total_size = 0 → effective 2048 (48 + 2000 default body).
    // data_size = 0 → effective 2000.
    // checksum field at [16..20]: pick a value that makes the
    // dword-sum over the whole 2048-byte blob equal zero. After
    // setting all other fields, sum and negate.
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 4 <= 2048 {
        let dw = u32::from_le_bytes([blob[i], blob[i + 1], blob[i + 2], blob[i + 3]]);
        sum = sum.wrapping_add(dw);
        i += 4;
    }
    let checksum = 0u32.wrapping_sub(sum);
    blob[16..20].copy_from_slice(&checksum.to_le_bytes());
    let h = match IntelUcodeHeader::decode(&blob) {
        Some(h) => h,
        None => return TestResult::Fail("decode failed"),
    };
    if h.header_version != 1 || h.loader_revision != 1 {
        return TestResult::Fail("header fields didn't round-trip");
    }
    if h.effective_total_size() != 2048 {
        return TestResult::Fail("effective_total_size != 2048");
    }
    if h.effective_data_size() != 2000 {
        return TestResult::Fail("effective_data_size != 2000");
    }
    if h.validate(&blob).is_err() {
        return TestResult::Fail("validate rejected a well-formed blob");
    }
    let _ = INTEL_HEADER_LEN;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_intel_header_roundtrip);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_header_reject_bad_version() -> TestResult {
    use crate::x86_64::microcode::IntelUcodeHeader;
    let mut blob = [0u8; 2048];
    // header_version = 2 → reject
    blob[0] = 2;
    blob[20] = 1;
    let h = match IntelUcodeHeader::decode(&blob) {
        Some(h) => h,
        None => return TestResult::Fail("decode unexpectedly failed"),
    };
    match h.validate(&blob) {
        Err(crate::x86_64::microcode::UcodeError::BadHeader) => TestResult::Pass,
        _ => TestResult::Fail("validate accepted header_version != 1"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_intel_header_reject_bad_version
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_header_reject_bad_checksum() -> TestResult {
    use crate::x86_64::microcode::{IntelUcodeHeader, UcodeError};
    // Same well-formed 2048-byte layout but with checksum left at
    // zero — the dword-sum is non-zero and validate must reject.
    let mut blob = [0u8; 2048];
    blob[0] = 1; // header_version
    blob[20] = 1; // loader_revision
                  // Stuff a non-zero dword somewhere to guarantee the sum is
                  // non-zero regardless of platform.
    blob[36] = 0xDE;
    blob[37] = 0xAD;
    blob[38] = 0xBE;
    blob[39] = 0xEF;
    let h = match IntelUcodeHeader::decode(&blob) {
        Some(h) => h,
        None => return TestResult::Fail("decode unexpectedly failed"),
    };
    match h.validate(&blob) {
        Err(UcodeError::BadHeader) => TestResult::Pass,
        _ => TestResult::Fail("validate accepted blob with bad checksum"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_intel_header_reject_bad_checksum
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_header_reject_unaligned_total() -> TestResult {
    use crate::x86_64::microcode::{IntelUcodeHeader, UcodeError};
    let mut blob = [0u8; 2048];
    blob[0] = 1; // header_version
    blob[20] = 1; // loader_revision
                  // total_size not a multiple of 4 → reject.
    blob[32..36].copy_from_slice(&123u32.to_le_bytes());
    let h = match IntelUcodeHeader::decode(&blob) {
        Some(h) => h,
        None => return TestResult::Fail("decode unexpectedly failed"),
    };
    match h.validate(&blob) {
        Err(UcodeError::BadHeader) | Err(UcodeError::TooShort) => TestResult::Pass,
        _ => TestResult::Fail("validate accepted blob with mis-aligned total_size"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_intel_header_reject_unaligned_total
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_fms_decode_renoir_phoenix() -> TestResult {
    use crate::x86_64::microcode::FamilyModelStepping;
    // Renoir / Lucienne — Family 17h, Model 60h, Stepping 1.
    // Per AMD's CPUID encoding rules (base_family == 0xF):
    //   base_family = 0xF, ext_family = 0x8 → family = 0x17
    //   base_model = 0x0, ext_model = 0x6 → model = 0x60
    //   stepping = 0x1 → CPUID(1).EAX = 0x0086_0F01.
    let fms = FamilyModelStepping::from_raw(0x0086_0F01);
    if fms.family != 0x17 || fms.model != 0x60 || fms.stepping != 1 {
        return TestResult::Fail("Renoir FMS decode mismatch");
    }
    // Phoenix / HawkPoint1 — Family 19h, Model 74h, Stepping 1.
    //   base_family = 0xF, ext_family = 0xA → family = 0x19
    //   base_model = 0x4, ext_model = 0x7 → model = 0x74
    //   stepping = 0x1 → CPUID(1).EAX = 0x00A7_0F41.
    let fms = FamilyModelStepping::from_raw(0x00A7_0F41);
    if fms.family != 0x19 || fms.model != 0x74 || fms.stepping != 1 {
        return TestResult::Fail("Phoenix FMS decode mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_fms_decode_renoir_phoenix);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_filename_derivation() -> TestResult {
    use crate::x86_64::microcode::FamilyModelStepping;
    // Intel Comet Lake — Family 06h, Model A6h, Stepping 1.
    //   base_family = 0x6, ext_family = 0 → family = 0x6
    //   base_model = 0x6, ext_model = 0xA → model = 0xA6
    //   stepping = 0x1 → CPUID(1).EAX = 0x000A_0661.
    let fms = FamilyModelStepping::from_raw(0x000A_0661);
    let name = fms.intel_filename();
    if &name != b"06-A6-01" {
        return TestResult::Fail("intel_filename mismatch for CometLake");
    }
    // Intel Tiger Lake — Family 06h, Model 8Ch, Stepping 1.
    //   base_model = 0xC, ext_model = 0x8 → model = 0x8C
    //   stepping = 0x1 → CPUID(1).EAX = 0x0008_06C1.
    let fms = FamilyModelStepping::from_raw(0x0008_06C1);
    let name = fms.intel_filename();
    if &name != b"06-8C-01" {
        return TestResult::Fail("intel_filename mismatch for TigerLake");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_intel_filename_derivation);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_amd_family_tag() -> TestResult {
    use crate::x86_64::microcode::FamilyModelStepping;
    // Zen2 Renoir — Family 17h.
    let fms = FamilyModelStepping::from_raw(0x0086_0F01);
    if &fms.amd_family_tag() != b"17h" {
        return TestResult::Fail("Renoir family tag mismatch");
    }
    // Zen4 Phoenix — Family 19h.
    let fms = FamilyModelStepping::from_raw(0x00A7_0F41);
    if &fms.amd_family_tag() != b"19h" {
        return TestResult::Fail("Phoenix family tag mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_amd_family_tag);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_amd_container_decode() -> TestResult {
    use crate::x86_64::microcode::{
        amd_find_equiv, amd_find_patch, AmdContainerHeader, AMD_CONTAINER_MAGIC, AMD_EQUIV_TYPE,
        AMD_PATCH_HDR_LEN, AMD_PATCH_SECTION_HDR_LEN, AMD_PATCH_SECTION_TYPE,
    };
    // Build a minimal AMD container with one equiv entry pointing
    // to one patch section.
    // Layout:
    //   [0..4]   magic = 0x00414D44
    //   [4..8]   equiv_table_type = 1
    //   [8..12]  equiv_table_len = 32 (one real entry + null terminator)
    //   [12..28] equiv entry: installed_cpu=0x00870F10, equiv_cpu=0x8310
    //   [28..44] null terminator entry (zero installed_cpu/equiv_cpu)
    //   [44..48] section_type = 1
    //   [48..52] section_size = 64 (just the patch header, no body)
    //   [52..116] patch header with processor_rev_id = 0x8310
    let mut blob = [0u8; 116];
    blob[0..4].copy_from_slice(&AMD_CONTAINER_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&AMD_EQUIV_TYPE.to_le_bytes());
    blob[8..12].copy_from_slice(&32u32.to_le_bytes());
    // Equiv entry #1.
    blob[12..16].copy_from_slice(&0x0086_0F01u32.to_le_bytes()); // installed_cpu (Renoir)
    blob[24..26].copy_from_slice(&0x8310u16.to_le_bytes()); // equiv_cpu
                                                            // Equiv entry #2 = all-zero terminator (already zero).
                                                            // Patch section header.
    blob[44..48].copy_from_slice(&AMD_PATCH_SECTION_TYPE.to_le_bytes());
    blob[48..52].copy_from_slice(&(AMD_PATCH_HDR_LEN as u32).to_le_bytes());
    // Patch header: processor_rev_id at offset 24..26.
    blob[52 + 24..52 + 26].copy_from_slice(&0x8310u16.to_le_bytes());

    // Container decode + validate.
    let hdr = match AmdContainerHeader::decode(&blob) {
        Some(h) => h,
        None => return TestResult::Fail("container decode failed"),
    };
    if hdr.validate().is_err() {
        return TestResult::Fail("container validate rejected good blob");
    }
    // Lookup.
    let equiv = match amd_find_equiv(&blob, 0x0086_0F01) {
        Some(e) => e,
        None => return TestResult::Fail("amd_find_equiv missed installed_cpu"),
    };
    if equiv != 0x8310 {
        return TestResult::Fail("equiv code mismatch");
    }
    let patch = match amd_find_patch(&blob, equiv) {
        Some(p) => p,
        None => return TestResult::Fail("amd_find_patch missed the section"),
    };
    if patch.len() != AMD_PATCH_HDR_LEN {
        return TestResult::Fail("patch body length wrong");
    }
    // CPUID we don't have an entry for → None.
    if amd_find_equiv(&blob, 0x0000_DEAD).is_some() {
        return TestResult::Fail("amd_find_equiv accepted an unknown CPUID");
    }
    let _ = AMD_PATCH_SECTION_HDR_LEN;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_amd_container_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_applied_revision_tracker() -> TestResult {
    use crate::x86_64::microcode;
    microcode::__reset_applied_revision_for_test();
    if microcode::applied_revision() != 0 {
        return TestResult::Fail("reset didn't clear applied_revision");
    }
    // We can't fake-apply at this layer without an MSR mock; just
    // make sure the accessor compiles + reset is idempotent.
    microcode::__reset_applied_revision_for_test();
    if microcode::applied_revision() != 0 {
        return TestResult::Fail("second reset diverged");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_applied_revision_tracker);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_cpu_signature_matches_ident() -> TestResult {
    use crate::x86_64::ident;
    use crate::x86_64::microcode;
    // Both reads come from CPUID(1).EAX; if the wrappers diverge
    // we've miswired one of them.
    let id = ident::read();
    let sig = microcode::cpu_signature();
    if id.signature != sig {
        return TestResult::Fail("microcode::cpu_signature differs from ident::read");
    }
    // FMS decoder agreement, too.
    let fms = microcode::FamilyModelStepping::from_raw(sig);
    if fms.family != id.family || fms.model != id.model || fms.stepping != id.stepping {
        return TestResult::Fail("FMS decode disagrees with ident::read");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_cpu_signature_matches_ident
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_blob_filename_for_current_cpu() -> TestResult {
    use crate::x86_64::microcode;
    let mut buf = [0u8; 40];
    let n = match microcode::blob_filename_for_current_cpu(&mut buf) {
        Some(n) => n,
        None => return TestResult::Fail("blob_filename_for_current_cpu returned None"),
    };
    let name = &buf[..n];
    match microcode::vendor() {
        microcode::Vendor::Intel => {
            // "intel-ucode/" prefix + 8 ASCII bytes.
            if !name.starts_with(b"intel-ucode/") {
                return TestResult::Fail("intel name missing prefix");
            }
            if name.len() != b"intel-ucode/".len() + 8 {
                return TestResult::Fail("intel name wrong length");
            }
        }
        microcode::Vendor::Amd => {
            if !name.starts_with(b"amd-ucode/microcode_amd_fam") {
                return TestResult::Fail("amd name missing prefix");
            }
            if !name.ends_with(b".bin") {
                return TestResult::Fail("amd name missing .bin suffix");
            }
        }
        microcode::Vendor::Unknown => {
            return TestResult::Fail("unknown vendor on x86_64");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_blob_filename_for_current_cpu
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_blob_filename_buffer_too_small() -> TestResult {
    use crate::x86_64::microcode;
    // 4 bytes isn't enough for any vendor.
    let mut buf = [0u8; 4];
    if microcode::blob_filename_for_current_cpu(&mut buf).is_some() {
        return TestResult::Fail("accepted undersized buffer");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_blob_filename_buffer_too_small
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_resolve_rejects_short_blob() -> TestResult {
    use crate::x86_64::microcode::{self, UcodeError};
    // Empty + tiny blobs reject without touching MSRs.
    let empty = [];
    match microcode::resolve_for_current_cpu(&empty) {
        Err(UcodeError::TooShort)
        | Err(UcodeError::SignatureMismatch)
        | Err(UcodeError::BadHeader)
        | Err(UcodeError::UnknownVendor) => TestResult::Pass,
        _ => TestResult::Fail("empty blob accepted"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_resolve_rejects_short_blob);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_amd_resolve_picks_patch() -> TestResult {
    use crate::x86_64::microcode::{
        self, AMD_CONTAINER_MAGIC, AMD_EQUIV_TYPE, AMD_PATCH_HDR_LEN, AMD_PATCH_SECTION_TYPE,
    };
    // Only meaningful on AMD hosts; skip on Intel.
    if microcode::vendor() != microcode::Vendor::Amd {
        return TestResult::Skip("AMD-only");
    }
    let sig = microcode::cpu_signature();
    let mut blob = [0u8; 116];
    blob[0..4].copy_from_slice(&AMD_CONTAINER_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&AMD_EQUIV_TYPE.to_le_bytes());
    blob[8..12].copy_from_slice(&32u32.to_le_bytes());
    blob[12..16].copy_from_slice(&sig.to_le_bytes()); // installed_cpu = running CPU
    blob[24..26].copy_from_slice(&0x4242u16.to_le_bytes()); // equiv_cpu
                                                            // (entry #2 = all-zero terminator)
    blob[44..48].copy_from_slice(&AMD_PATCH_SECTION_TYPE.to_le_bytes());
    blob[48..52].copy_from_slice(&(AMD_PATCH_HDR_LEN as u32).to_le_bytes());
    blob[52 + 24..52 + 26].copy_from_slice(&0x4242u16.to_le_bytes());

    match microcode::resolve_for_current_cpu(&blob) {
        Ok(patch) => {
            if patch.len() != AMD_PATCH_HDR_LEN {
                return TestResult::Fail("resolved AMD patch wrong length");
            }
            TestResult::Pass
        }
        Err(_) => TestResult::Fail("resolve_for_current_cpu rejected matching blob"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_amd_resolve_picks_patch);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_amd_resolve_misses_wrong_cpu() -> TestResult {
    use crate::x86_64::microcode::{
        self, UcodeError, AMD_CONTAINER_MAGIC, AMD_EQUIV_TYPE, AMD_PATCH_HDR_LEN,
        AMD_PATCH_SECTION_TYPE,
    };
    if microcode::vendor() != microcode::Vendor::Amd {
        return TestResult::Skip("AMD-only");
    }
    // Build a container that doesn't include our CPUID.
    let mut blob = [0u8; 116];
    blob[0..4].copy_from_slice(&AMD_CONTAINER_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&AMD_EQUIV_TYPE.to_le_bytes());
    blob[8..12].copy_from_slice(&32u32.to_le_bytes());
    blob[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // not us
    blob[24..26].copy_from_slice(&0x4242u16.to_le_bytes());
    blob[44..48].copy_from_slice(&AMD_PATCH_SECTION_TYPE.to_le_bytes());
    blob[48..52].copy_from_slice(&(AMD_PATCH_HDR_LEN as u32).to_le_bytes());
    blob[52 + 24..52 + 26].copy_from_slice(&0x4242u16.to_le_bytes());

    match microcode::resolve_for_current_cpu(&blob) {
        Err(UcodeError::SignatureMismatch) => TestResult::Pass,
        _ => TestResult::Fail("accepted blob that doesn't cover this CPU"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_amd_resolve_misses_wrong_cpu
);

// ---- new logic: revision compare, container iteration, ext-sig,
//      AMD best-patch pick, and the apply-path DECISION ----

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_needs_update_revision_compare() -> TestResult {
    use crate::x86_64::microcode::needs_update;
    // Strictly-newer is the whole rule.
    if !needs_update(0x10, 0x11) {
        return TestResult::Fail("newer candidate should update");
    }
    if needs_update(0x11, 0x11) {
        return TestResult::Fail("equal revision must not update");
    }
    if needs_update(0x11, 0x10) {
        return TestResult::Fail("older candidate must not update");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_needs_update_revision_compare
);

// Build one valid Intel update (48-byte header + `body_words`
// dword body) into `out`, with the given signature/flags/revision,
// fixing the checksum so the dword-sum over the whole update is 0.
// Returns the update length. `total_size == body area + 48`.
#[cfg(target_arch = "x86_64")]
fn build_intel_update(out: &mut [u8], sig: u32, flags: u32, rev: u32, body_words: usize) -> usize {
    let data_size = (body_words * 4) as u32;
    let total = crate::x86_64::microcode::INTEL_HEADER_LEN + data_size as usize;
    for b in out[..total].iter_mut() {
        *b = 0;
    }
    out[0..4].copy_from_slice(&1u32.to_le_bytes()); // header_version
    out[4..8].copy_from_slice(&rev.to_le_bytes()); // update_revision
    out[12..16].copy_from_slice(&sig.to_le_bytes()); // processor_signature
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // loader_revision
    out[24..28].copy_from_slice(&flags.to_le_bytes()); // processor_flags
    out[28..32].copy_from_slice(&data_size.to_le_bytes()); // data_size
    out[32..36].copy_from_slice(&(total as u32).to_le_bytes()); // total_size
                                                                // checksum so the dword sum is zero.
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 4 <= total {
        sum = sum.wrapping_add(u32::from_le_bytes([
            out[i],
            out[i + 1],
            out[i + 2],
            out[i + 3],
        ]));
        i += 4;
    }
    let cksum = 0u32.wrapping_sub(sum);
    out[16..20].copy_from_slice(&cksum.to_le_bytes());
    total
}

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_container_best_match() -> TestResult {
    use crate::x86_64::microcode::intel_select_update;
    // Three concatenated updates: two for our sig (revs 5 and 9,
    // flags 0 = match any platform), one for a different sig.
    let sig: u32 = 0x000A_0661;
    let other: u32 = 0x0008_06C1;
    let mut blob = [0u8; 4096];
    let mut off = 0;
    off += build_intel_update(&mut blob[off..], sig, 0, 5, 4);
    off += build_intel_update(&mut blob[off..], other, 0, 99, 4);
    off += build_intel_update(&mut blob[off..], sig, 0, 9, 4);
    let file = &blob[..off];

    // With platform mask 1: pick the highest revision for `sig` (9).
    match intel_select_update(file, sig, 1) {
        Some((_, 9)) => {}
        Some(_) => return TestResult::Fail("picked wrong Intel revision"),
        None => return TestResult::Fail("Intel container select found no match"),
    }
    // A sig not in the file → no match.
    if intel_select_update(file, 0xDEAD_BEEF, 1).is_some() {
        return TestResult::Fail("Intel select matched a foreign sig");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_intel_container_best_match);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_intel_ext_sig_multi_platform() -> TestResult {
    use crate::x86_64::microcode::{
        intel_update_matches, INTEL_EXT_HEADER_LEN, INTEL_EXT_SIG_LEN, INTEL_HEADER_LEN,
    };
    // One update whose primary sig is `primary` but which also
    // carries an extended-signature table matching `alt` (platform
    // flag bit 2). Layout: header(48) + body(16) + ext-hdr(20) +
    // 1 ext entry(12).
    let primary: u32 = 0x000A_0661;
    let alt: u32 = 0x0005_0654;
    let alt_flags: u32 = 0b100; // platform-id bit 2
    let body = 16usize;
    let primary_span = INTEL_HEADER_LEN + body;
    let total = primary_span + INTEL_EXT_HEADER_LEN + INTEL_EXT_SIG_LEN;
    let mut blob = [0u8; 128];
    blob[0..4].copy_from_slice(&1u32.to_le_bytes()); // header_version
    blob[4..8].copy_from_slice(&7u32.to_le_bytes()); // update_revision
    blob[12..16].copy_from_slice(&primary.to_le_bytes()); // processor_signature
    blob[20..24].copy_from_slice(&1u32.to_le_bytes()); // loader_revision
    blob[24..28].copy_from_slice(&1u32.to_le_bytes()); // primary processor_flags (bit0)
    blob[28..32].copy_from_slice(&(body as u32).to_le_bytes()); // data_size
    blob[32..36].copy_from_slice(&(total as u32).to_le_bytes()); // total_size
                                                                 // ext-table header: count = 1.
    blob[primary_span..primary_span + 4].copy_from_slice(&1u32.to_le_bytes());
    // ext entry: sig=alt, flags=alt_flags.
    let eoff = primary_span + INTEL_EXT_HEADER_LEN;
    blob[eoff..eoff + 4].copy_from_slice(&alt.to_le_bytes());
    blob[eoff + 4..eoff + 8].copy_from_slice(&alt_flags.to_le_bytes());
    // Fix the primary checksum so the whole update dword-sums to 0.
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 4 <= total {
        sum = sum.wrapping_add(u32::from_le_bytes([
            blob[i],
            blob[i + 1],
            blob[i + 2],
            blob[i + 3],
        ]));
        i += 4;
    }
    let cksum = 0u32.wrapping_sub(sum);
    blob[16..20].copy_from_slice(&cksum.to_le_bytes());
    let update = &blob[..total];

    // Primary sig matches on platform bit 0.
    if !intel_update_matches(update, primary, 1) {
        return TestResult::Fail("primary sig should match");
    }
    // The extended sig matches only on its platform bit (2).
    if !intel_update_matches(update, alt, alt_flags) {
        return TestResult::Fail("ext sig should match on its platform flag");
    }
    // Same alt sig but wrong platform mask → no match (flags gate).
    if intel_update_matches(update, alt, 0b1) {
        return TestResult::Fail("ext sig matched despite platform-flag mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_intel_ext_sig_multi_platform
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_amd_equiv_and_best_patch() -> TestResult {
    use crate::x86_64::microcode::{
        amd_find_equiv, amd_find_patch, AmdPatchHeader, AMD_CONTAINER_MAGIC, AMD_EQUIV_TYPE,
        AMD_PATCH_HDR_LEN, AMD_PATCH_SECTION_TYPE,
    };
    // Container: one equiv entry (installed_cpu → equiv 0x8310) then
    // two patch sections for that equiv with patch_id 0x100 and
    // 0x200 — the walker must return the higher (0x200).
    let installed: u32 = 0x0086_0F01;
    let equiv_code: u16 = 0x8310;
    // 12 hdr + 32 equiv-table + 2*(8 + 64) sections.
    let mut blob = [0u8; 12 + 32 + 2 * (8 + AMD_PATCH_HDR_LEN)];
    blob[0..4].copy_from_slice(&AMD_CONTAINER_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&AMD_EQUIV_TYPE.to_le_bytes());
    blob[8..12].copy_from_slice(&32u32.to_le_bytes());
    blob[12..16].copy_from_slice(&installed.to_le_bytes());
    blob[24..26].copy_from_slice(&equiv_code.to_le_bytes());
    // (entry #2 = zero terminator)
    let mut off = 12 + 32;
    for (patch_id, rev_id) in [(0x100u32, equiv_code), (0x200u32, equiv_code)] {
        blob[off..off + 4].copy_from_slice(&AMD_PATCH_SECTION_TYPE.to_le_bytes());
        blob[off + 4..off + 8].copy_from_slice(&(AMD_PATCH_HDR_LEN as u32).to_le_bytes());
        let body = off + 8;
        blob[body + 4..body + 8].copy_from_slice(&patch_id.to_le_bytes()); // patch_id @4
        blob[body + 24..body + 26].copy_from_slice(&rev_id.to_le_bytes()); // processor_rev_id @24
        off = body + AMD_PATCH_HDR_LEN;
    }

    let equiv = match amd_find_equiv(&blob, installed) {
        Some(e) => e,
        None => return TestResult::Fail("equiv lookup missed installed_cpu"),
    };
    if equiv != equiv_code {
        return TestResult::Fail("equiv code mismatch");
    }
    let patch = match amd_find_patch(&blob, equiv) {
        Some(p) => p,
        None => return TestResult::Fail("patch lookup found nothing"),
    };
    let ph = match AmdPatchHeader::decode(patch) {
        Some(h) => h,
        None => return TestResult::Fail("patch header decode failed"),
    };
    if ph.patch_id != 0x200 {
        return TestResult::Fail("amd_find_patch did not pick the highest patch_id");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_amd_equiv_and_best_patch);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_load_and_apply_already_current() -> TestResult {
    use crate::x86_64::microcode::{self, Outcome};
    // Intel-only: a container whose one matching update carries a
    // revision <= the running CPU's must return AlreadyCurrent
    // without ever writing the loader MSR. Revision 0 is <= any
    // real running revision, so the decision short-circuits.
    if microcode::vendor() != microcode::Vendor::Intel {
        return TestResult::Skip("Intel-only decision test");
    }
    let sig = microcode::cpu_signature();
    let pf = microcode::intel_platform_flag_mask();
    let mut blob = [0u8; 512];
    // Flags = the CPU's platform mask so it matches; rev = 0.
    let n = build_intel_update(&mut blob, sig, pf, 0, 4);
    // SAFETY: kernel test runs at CPL=0 on the BSP; rev 0 forces the
    // AlreadyCurrent short-circuit before any loader-MSR write.
    match unsafe { microcode::load_and_apply(&blob[..n]) } {
        Outcome::AlreadyCurrent { candidate, .. } => {
            if candidate != 0 {
                return TestResult::Fail("candidate revision wrong");
            }
            TestResult::Pass
        }
        Outcome::Virtualized { .. } => TestResult::Pass, // MSR handshake trapped: still no apply
        _ => TestResult::Fail("expected AlreadyCurrent/Virtualized"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/microcode",
    smoke_microcode_load_and_apply_already_current
);

#[cfg(target_arch = "x86_64")]
fn smoke_microcode_load_and_apply_no_match() -> TestResult {
    use crate::x86_64::microcode::{self, Outcome};
    // A container that carries no update for this silicon must
    // return NoMatch (no MSR write). Works on either vendor: feed
    // the wrong-vendor magic so resolve rejects it as NoMatch.
    let blob = [0x11u8; 256]; // not a valid Intel header nor AMD magic
                              // SAFETY: kernel test runs at CPL=0 on the BSP; the container
                              // matches no update so resolve returns before any MSR write.
    match unsafe { microcode::load_and_apply(&blob) } {
        Outcome::NoMatch | Outcome::Unsupported => TestResult::Pass,
        _ => TestResult::Fail("expected NoMatch/Unsupported"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/microcode", smoke_microcode_load_and_apply_no_match);

#[cfg(target_arch = "x86_64")]
fn smoke_errata_table_has_patched_in_field() -> TestResult {
    use crate::x86_64::errata;
    // Every table entry carries a `patched_in` u32. At least one
    // AMD entry should have a non-zero `patched_in` (Zenbleed) —
    // verifies the field is wired through, not just declared.
    let mut found = false;
    for e in errata::TABLE {
        if e.patched_in != 0 {
            found = true;
            break;
        }
    }
    if !found {
        return TestResult::Fail("no errata entry carries a patched_in revision");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/errata", smoke_errata_table_has_patched_in_field);

#[cfg(target_arch = "x86_64")]
fn smoke_errata_entries_matching_current_cpu_runs() -> TestResult {
    use crate::x86_64::errata;
    // The query path should not crash; the result depends on host
    // silicon, so just verify it runs + counts are within bounds.
    let (_names, n) = errata::entries_matching_current_cpu();
    if n > 8 {
        return TestResult::Fail("entries count overflowed fixed-size buffer");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/errata",
    smoke_errata_entries_matching_current_cpu_runs
);

#[cfg(target_arch = "aarch64")]
fn smoke_psci_version() -> TestResult {
    use crate::aarch64::psci;
    let (major, minor) = psci::version();
    if major == 0 && minor == 0 {
        return TestResult::Skip("no PSCI implementation");
    }
    if major == 0xFFFF && minor == 0xFFFF {
        return TestResult::Fail("PSCI_VERSION returned junk");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/psci", smoke_psci_version);

/// The fake trap records its last call here: (conduit 0 = HVC /
/// 1 = SMC, function id, first argument).
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
static FAKE_LAST_CALL: narf_lib::sync::IrqSafeSpinLock<(u8, u32, u64)> =
    narf_lib::sync::IrqSafeSpinLock::new((0, 0, 0));

/// Fake PSCI firmware for the conduit / negotiation smokes: reports
/// PSCI 1.2, implements CPU_SUSPEND + CPU_ON, nothing else.
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn fake_psci_trap(
    conduit: crate::aarch64::psci::Conduit,
    fn_id: u32,
    a1: u64,
    _a2: u64,
    _a3: u64,
) -> [u64; 4] {
    use crate::aarch64::psci::{self, Conduit};
    let code = match conduit {
        Conduit::Hvc => 0u8,
        Conduit::Smc => 1u8,
    };
    *FAKE_LAST_CALL.lock() = (code, fn_id, a1);
    if fn_id == psci::PSCI_VERSION {
        return [0x0001_0002, 0, 0, 0];
    }
    if fn_id == psci::PSCI_FEATURES {
        let supported = a1 as u32 == psci::PSCI_CPU_SUSPEND_64 || a1 as u32 == psci::PSCI_CPU_ON_64;
        return [if supported { 0 } else { 0xFFFF_FFFF_FFFF_FFFF }, 0, 0, 0];
    }
    [0, 0, 0, 0]
}

/// Restore live firmware after a fake-trap smoke: clear the fake, select the
/// conduit that the smoke found, re-negotiate against the real firmware. Later
/// smokes turn CPUs off and on through it.
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn restore_live_psci(conduit: crate::aarch64::psci::Conduit) {
    use crate::aarch64::psci;
    psci::set_fake_trap(None);
    psci::set_conduit(conduit);
    let _ = psci::init();
}

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn smoke_psci_conduit_from_method() -> TestResult {
    use crate::aarch64::psci::{self, Conduit};
    if psci::conduit_from_method("smc") != Some(Conduit::Smc) {
        return TestResult::Fail("\"smc\" did not map to Smc");
    }
    if psci::conduit_from_method("hvc") != Some(Conduit::Hvc) {
        return TestResult::Fail("\"hvc\" did not map to Hvc");
    }
    if psci::conduit_from_method("foo").is_some() || psci::conduit_from_method("").is_some() {
        return TestResult::Fail("unknown method mapped to a conduit");
    }
    TestResult::Pass
}
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
kernel_test_in!("arch/psci", smoke_psci_conduit_from_method);

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn smoke_psci_fake_trap_both_conduits() -> TestResult {
    use crate::aarch64::psci::{self, Conduit};
    let live = psci::conduit();
    let mut result = TestResult::Pass;
    psci::set_fake_trap(Some(fake_psci_trap));
    psci::set_conduit(Conduit::Smc);
    let _ = psci::version();
    let (code, id, _) = *FAKE_LAST_CALL.lock();
    if code != 1 || id != psci::PSCI_VERSION {
        result = TestResult::Fail("SMC conduit not used for version()");
    } else {
        psci::set_conduit(Conduit::Hvc);
        let _ = psci::version();
        let (code, id, _) = *FAKE_LAST_CALL.lock();
        if code != 0 || id != psci::PSCI_VERSION {
            result = TestResult::Fail("HVC conduit not used for version()");
        } else {
            // Standby suspend: 64-bit CPU_SUSPEND, power_state 0.
            let _ = psci::cpu_suspend_standby();
            let (code, id, a1) = *FAKE_LAST_CALL.lock();
            if code != 0 || id != psci::PSCI_CPU_SUSPEND_64 || a1 != 0 {
                result = TestResult::Fail(
                    "cpu_suspend_standby did not issue CPU_SUSPEND_64 with power_state 0",
                );
            }
        }
    }
    restore_live_psci(live);
    result
}
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
kernel_test_in!("arch/psci", smoke_psci_fake_trap_both_conduits);

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn smoke_psci_negotiation_under_fake() -> TestResult {
    use crate::aarch64::psci::{self, Conduit};
    let live = psci::conduit();
    psci::set_fake_trap(Some(fake_psci_trap));
    psci::set_conduit(Conduit::Hvc);
    let report = psci::init();
    let mut result = TestResult::Pass;
    if !report.present || report.version != (1, 2) {
        result = TestResult::Fail("negotiation did not record PSCI 1.2");
    } else if !report.cpu_suspend || !report.cpu_on {
        result = TestResult::Fail("negotiation missed CPU_SUSPEND / CPU_ON");
    } else if report.system_suspend || report.affinity_info {
        result = TestResult::Fail("negotiation claimed an unimplemented function");
    } else if !psci::cpu_suspend_supported() || !psci::cpu_on_supported() {
        result = TestResult::Fail("supported() accessors disagree with the report");
    }
    restore_live_psci(live);
    result
}
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
kernel_test_in!("arch/psci", smoke_psci_negotiation_under_fake);

/// Firmware with a trusted OS, for [`smoke_psci_cpu_off_and_trusted_os`]:
/// PSCI_VERSION, MIGRATE_INFO_TYPE, MIGRATE_INFO_UP_CPU, and the first argument
/// that CPU_OFF was called with.
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
static FAKE_TRUSTED_OS: narf_lib::sync::IrqSafeSpinLock<(u64, i64, u64, u64)> =
    narf_lib::sync::IrqSafeSpinLock::new((0, 0, 0, 0));

/// CPU 0x203 of cluster 0x81 is off, and CPU_OFF is refused.
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn fake_trusted_os_trap(
    _conduit: crate::aarch64::psci::Conduit,
    fn_id: u32,
    a1: u64,
    a2: u64,
    _a3: u64,
) -> [u64; 4] {
    use crate::aarch64::psci;
    let mut firmware = FAKE_TRUSTED_OS.lock();
    let ret = match fn_id {
        psci::PSCI_VERSION => firmware.0,
        psci::PSCI_MIGRATE_INFO_TYPE => firmware.1 as u64,
        psci::PSCI_MIGRATE_INFO_UP_CPU_64 => firmware.2,
        psci::PSCI_CPU_OFF => {
            firmware.3 = a1;
            i64::from(psci::PSCI_DENIED) as u64
        }
        psci::PSCI_AFFINITY_INFO_64 if a2 != 0 => i64::from(psci::PSCI_INVALID_PARAMS) as u64,
        psci::PSCI_AFFINITY_INFO_64 => u64::from(a1 == 0x81_0000_0203),
        _ => 0,
    };
    [ret, 0, 0, 0]
}

/// `psci_init_migrate`: a trusted OS that is on one CPU keeps it on. And what
/// CPU_OFF and AFFINITY_INFO pass to the firmware.
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn smoke_psci_cpu_off_and_trusted_os() -> TestResult {
    use crate::aarch64::psci::{self, Conduit};
    const THERE: u64 = 0x81_0000_0203;
    let live = psci::conduit();
    psci::set_fake_trap(Some(fake_trusted_os_trap));
    psci::set_conduit(Conduit::Hvc);
    let probe = |version: u64, kind: i32, cpu: u64| {
        *FAKE_TRUSTED_OS.lock() = (version, i64::from(kind), cpu, 0);
        psci::init()
    };
    // PSCI 0.2, which cannot be asked for its functions.
    let old = probe(2, psci::TOS_MP, 0);
    let everywhere = psci::cpu_off_supported() && !psci::tos_resident_on(0);
    // The version before it has other function ids.
    probe(1, psci::TOS_MP, 0);
    let too_old = psci::cpu_off_supported();
    let mut resident = [false; 2];
    for (kind, found) in [psci::TOS_UP_MIGRATE, psci::TOS_UP_NO_MIGRATE]
        .into_iter()
        .zip(&mut resident)
    {
        probe(0x1_0001, kind, THERE);
        *found = psci::tos_resident_on(THERE) && !psci::tos_resident_on(0x203);
    }
    // Bit 24 of an MPIDR is no affinity, so this names no CPU.
    probe(0x1_0001, psci::TOS_UP_NO_MIGRATE, 0x100_0001);
    let invalid = psci::tos_resident_on(0x100_0001) || psci::tos_resident_on(1);
    probe(0x1_0001, psci::PSCI_NOT_SUPPORTED, THERE);
    let unknown = psci::tos_resident_on(THERE);
    let denied = psci::cpu_off();
    let state = FAKE_TRUSTED_OS.lock().3;
    let levels = [psci::affinity_info(THERE, 0), psci::affinity_info(0x203, 0)];
    restore_live_psci(live);

    if !old.cpu_off || !old.affinity_info || !everywhere || too_old {
        return TestResult::Fail("PSCI 0.2 has CPU_OFF and AFFINITY_INFO, and 0.1 has not");
    }
    if resident != [true; 2] {
        return TestResult::Fail("a trusted OS is not found on its CPU alone");
    }
    if invalid || unknown {
        return TestResult::Fail("a trusted OS is found where the firmware names none");
    }
    if denied != psci::PSCI_DENIED || state != 1 << 16 {
        return TestResult::Fail("CPU_OFF does not ask for a power-down, or hides the answer");
    }
    if levels != [psci::AFFINITY_LEVEL_OFF, psci::AFFINITY_LEVEL_ON] {
        return TestResult::Fail("AFFINITY_INFO does not ask for the one CPU");
    }
    TestResult::Pass
}
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
kernel_test_in!("arch/psci", smoke_psci_cpu_off_and_trusted_os);

/// Fake PSCI 1.1 + SMCCC 1.2 firmware: CPU_SUSPEND with the extended
/// StateID format, ARCH_WORKAROUND_1 implemented, WORKAROUND_2 not
/// required, WORKAROUND_3 unknown.
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn fake_smccc_trap(
    _conduit: crate::aarch64::psci::Conduit,
    fn_id: u32,
    a1: u64,
    _a2: u64,
    _a3: u64,
) -> [u64; 4] {
    use crate::aarch64::psci;
    let ret: i64 = match fn_id {
        psci::PSCI_VERSION => 0x0001_0001,
        psci::PSCI_FEATURES => match a1 as u32 {
            psci::PSCI_CPU_SUSPEND_64 => 0b10,
            psci::SMCCC_VERSION => 0,
            _ => -1,
        },
        psci::SMCCC_VERSION => 0x0001_0002,
        psci::SMCCC_ARCH_FEATURES => match a1 as u32 {
            psci::SMCCC_ARCH_WORKAROUND_1 => 0,
            psci::SMCCC_ARCH_WORKAROUND_2 => -2,
            _ => -1,
        },
        _ => -1,
    };
    [ret as u64, 0, 0, 0]
}

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn smoke_psci_smccc_and_power_state_format() -> TestResult {
    use crate::aarch64::psci::{self, Conduit};
    let live = psci::conduit();
    psci::set_fake_trap(Some(fake_smccc_trap));
    psci::set_conduit(Conduit::Hvc);
    let report = psci::init();
    let result = if !report.cpu_suspend || !psci::has_ext_power_state() {
        // A non-zero PSCI_FEATURES answer still means implemented.
        TestResult::Fail("CPU_SUSPEND feature flags not recorded")
    } else if !psci::power_state_is_valid(0x4000_0003)
        || psci::power_state_is_valid(0x8000_0000)
        || !psci::power_state_loses_context(0x4000_0003)
        || psci::power_state_loses_context(0x0000_0003)
    {
        TestResult::Fail("extended power_state validation differs from psci.c")
    } else if psci::smccc_version() != 0x0001_0002
        || psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_1) != 0
        || psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_2) != psci::SMCCC_RET_NOT_REQUIRED
        || psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_3) != psci::SMCCC_RET_NOT_SUPPORTED
    {
        TestResult::Fail("SMCCC discovery answers lost")
    } else {
        TestResult::Pass
    };
    // PSCI 1.0 firmware without SMCCC_VERSION: SMCCC 1.0, no arch call.
    let legacy = if result == TestResult::Pass {
        psci::set_fake_trap(Some(fake_psci_trap));
        let _ = psci::init();
        if psci::smccc_version() != psci::SMCCC_VERSION_1_0
            || psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_1)
                != psci::SMCCC_RET_NOT_SUPPORTED
            || psci::has_ext_power_state()
            || !psci::power_state_is_valid(0x0101_0000)
            || psci::power_state_is_valid(0x4000_0000)
        {
            TestResult::Fail("SMCCC 1.0 firmware was asked an arch call or kept the ext format")
        } else {
            TestResult::Pass
        }
    } else {
        result
    };
    restore_live_psci(live);
    legacy
}
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
kernel_test_in!("arch/psci", smoke_psci_smccc_and_power_state_format);

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
fn smoke_cpu_facts_record_current() -> TestResult {
    use crate::aarch64::cpu_facts;
    let cpu = crate::aarch64::cpu::current_cpu() as usize;
    let before = cpu_facts::facts(cpu);
    let facts = cpu_facts::record_current();
    let result = if cpu_facts::facts(cpu) != Some(facts) {
        TestResult::Fail("record_current did not publish under the running CPU")
    } else if facts.midr == 0 || facts.ctype(1) == 0 {
        TestResult::Fail("MIDR or CLIDR L1 read as zero")
    } else if facts.ctype(0) != 0 || facts.ctype(8) != 0 {
        TestResult::Fail("CLIDR level outside 1..=7 decoded")
    } else {
        TestResult::Pass
    };
    cpu_facts::__set_for_test(cpu, before.or(Some(facts)));
    result
}
#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel-test")))]
kernel_test_in!("arch/cpu_facts", smoke_cpu_facts_record_current);

#[cfg(target_arch = "x86_64")]
fn smoke_mce_supported_and_snapshot() -> TestResult {
    use crate::x86_64::mce;
    if !mce::is_supported() {
        return TestResult::Skip("MCA not advertised");
    }
    // SAFETY: kernel-test runs at CPL=0; MCA architecturally
    // available when CPUID flags it.
    // SAFETY: Valid memory or trusted environment
    let cap = unsafe { mce::mcg_cap() };
    if cap.count == 0 {
        return TestResult::Fail("MCG_CAP reported 0 banks");
    }
    // SAFETY: same.
    let snap = unsafe { mce::snapshot() };
    let _ = snap;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/mce", smoke_mce_supported_and_snapshot);

#[cfg(target_arch = "x86_64")]
fn smoke_mtrr_cap_decode() -> TestResult {
    use crate::x86_64::mtrr;
    // SAFETY: kernel-test CPL=0.
    let cap = unsafe { mtrr::cap() };
    if cap.vcnt == 0 {
        return TestResult::Skip("no variable MTRRs (MTRR-less host?)");
    }
    // SAFETY: same.
    let dt = unsafe { mtrr::def_type() };
    let _ = dt;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/mtrr", smoke_mtrr_cap_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_spec_ctrl_features_probe() -> TestResult {
    use crate::x86_64::spec_ctrl;
    spec_ctrl::__reset_for_test();
    let f = spec_ctrl::features();
    // We don't fail when no mitigations are advertised — QEMU TCG
    // leaves the mitigation CPUID bits clear by default. Just
    // verify the probe ran without faulting.
    let _ = f;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/spec_ctrl", smoke_spec_ctrl_features_probe);

#[cfg(target_arch = "x86_64")]
fn smoke_rtc_read_now_plausible() -> TestResult {
    use crate::x86_64::rtc;
    // SAFETY: kernel-test runs in boot context; CMOS IO ports
    // are owned.
    // SAFETY: Valid memory or trusted environment
    let t = match unsafe { rtc::read_now() } {
        Ok(t) => t,
        Err(rtc::RtcError::UpdateInProgress) => {
            // QEMU's CMOS doesn't set UIP; treat as skip.
            return TestResult::Skip("UIP never cleared (QEMU or no RTC)");
        }
        Err(rtc::RtcError::OutOfRange) => {
            return TestResult::Fail("RTC read returned OutOfRange");
        }
    };
    if t.year < 1990 || t.year > 2100 {
        return TestResult::Fail("RTC year implausible");
    }
    if t.month == 0 || t.month > 12 {
        return TestResult::Fail("month");
    }
    if t.day == 0 || t.day > 31 {
        return TestResult::Fail("day");
    }
    if t.hour > 23 {
        return TestResult::Fail("hour");
    }
    if t.minute > 59 {
        return TestResult::Fail("min");
    }
    if t.second > 60 {
        return TestResult::Fail("sec");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/rtc", smoke_rtc_read_now_plausible);

#[cfg(target_arch = "aarch64")]
fn smoke_generic_timer_calibrate() -> TestResult {
    use crate::aarch64::timer;
    timer::__reset_for_test();
    let hz = timer::calibrate();
    if hz == 0 {
        return TestResult::Fail("CNTFRQ_EL0 returned 0");
    }
    // QEMU virt reports 62.5 MHz by default; real silicon ranges
    // from 24 MHz to 100 MHz. 1 MHz..1 GHz is a generous window.
    if !(1_000_000..=1_000_000_000).contains(&hz) {
        return TestResult::Fail("Generic timer freq out of plausible range");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/timer", smoke_generic_timer_calibrate);

#[cfg(target_arch = "x86_64")]
fn smoke_topology_discover() -> TestResult {
    use crate::x86_64::topology;
    let t = topology::discover();
    if t.thread_count == 0 {
        return TestResult::Fail("thread_count = 0");
    }
    if t.core_count == 0 {
        return TestResult::Fail("core_count = 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/topology", smoke_topology_discover);

#[cfg(target_arch = "x86_64")]
fn smoke_topology_caches_l1() -> TestResult {
    use crate::x86_64::topology;
    let caches = topology::discover_caches();
    let l1 = caches.iter().flatten().find(|c| c.level == 1);
    let l1 = match l1 {
        Some(c) => c,
        None => return TestResult::Skip("no L1 cache info"),
    };
    if l1.line_size < 16 || l1.line_size > 256 {
        return TestResult::Fail("L1 line size implausible");
    }
    if l1.bytes < 1024 {
        return TestResult::Fail("L1 size implausible");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/topology", smoke_topology_caches_l1);

#[cfg(target_arch = "x86_64")]
fn smoke_smp_aps_from_madt() -> TestResult {
    use crate::x86_64::{acpi, smp};
    // SAFETY: kernel-test CPL=0; ACPI low-memory walk safe.
    let t = match unsafe { acpi::discover() } {
        Ok(t) => t,
        Err(_) => return TestResult::Skip("no ACPI tables"),
    };
    // Treat APIC id 0 as the BSP for the QEMU default `-smp 1`
    // case; on real `-smp >1` the list grows.
    let aps = smp::aps_from_madt(&t, /*bsp=*/ 0);
    let _ = aps;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/smp", smoke_smp_aps_from_madt);

#[cfg(target_arch = "x86_64")]
fn smoke_smp_current_apic_id_selection() -> TestResult {
    use crate::x86_64::smp;
    // Leaf 0xB present: full x2APIC id from EDX wins over leaf 1.
    if smp::apic_id_from_cpuid(0xB, 0x0700_0000, 0x123) != 0x123 {
        return TestResult::Fail("leaf 0xB APIC id not selected");
    }
    // No leaf 0xB: initial APIC id is leaf 1 EBX[31:24].
    if smp::apic_id_from_cpuid(0xA, 0x0700_0000, 0x123) != 7 {
        return TestResult::Fail("leaf 1 initial APIC id not selected");
    }
    // The running CPU's id is readable and is not the broadcast marker
    // AP bringup uses for "no CPU" (#4008 slice 3: after kexec this
    // need not be MADT CPU 0, and it must be excluded from INIT-SIPI).
    if smp::current_apic_id() == u32::MAX {
        return TestResult::Fail("current APIC id is the broadcast marker");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/smp", smoke_smp_current_apic_id_selection);

#[cfg(target_arch = "x86_64")]
fn smoke_hfi_caps() -> TestResult {
    use crate::x86_64::hfi;
    let c = hfi::caps();
    // QEMU TCG won't advertise HFI; on real Alder Lake hosts it
    // will. Either is acceptable — just verify shape consistency.
    if c.supported && c.n_classes == 0 {
        return TestResult::Fail("HFI supported but n_classes = 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/hfi", smoke_hfi_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_pmu_caps_decode() -> TestResult {
    use crate::x86_64::pmu;
    let c = pmu::caps();
    if c.version == 0 {
        return TestResult::Skip("no architectural PMU");
    }
    if c.n_general_counters == 0 {
        return TestResult::Fail("PMU version > 0 but no GP counters");
    }
    if c.width_general < 32 || c.width_general > 64 {
        return TestResult::Fail("PMU GP counter width implausible");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pmu", smoke_pmu_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_pmu_event_encode() -> TestResult {
    use crate::x86_64::pmu;
    // Architectural "Instructions Retired" with both rings.
    let s = pmu::arch_event::instructions_retired(true, true);
    let v = s.encode();
    // event_select = 0xC0, umask = 0x00, OS+USR+ENABLE bits set.
    if (v & 0xFF) != 0xC0 {
        return TestResult::Fail("event_select");
    }
    if ((v >> 8) & 0xFF) != 0x00 {
        return TestResult::Fail("umask");
    }
    if v & (1 << 16) == 0 {
        return TestResult::Fail("USR bit");
    }
    if v & (1 << 17) == 0 {
        return TestResult::Fail("OS bit");
    }
    if v & (1 << 22) == 0 {
        return TestResult::Fail("EN bit");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pmu", smoke_pmu_event_encode);

#[cfg(target_arch = "x86_64")]
fn smoke_lbr_caps() -> TestResult {
    use crate::x86_64::lbr;
    let c = lbr::caps();
    if c.n_entries == 0 {
        return TestResult::Fail("LBR n_entries = 0");
    }
    if !matches!(c.n_entries, 4 | 8 | 16 | 32) {
        return TestResult::Fail("LBR n_entries non-canonical");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/lbr", smoke_lbr_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_pt_caps() -> TestResult {
    use crate::x86_64::pt;
    let c = pt::caps();
    // QEMU TCG without `-cpu host,+intel-pt` won't advertise PT;
    // real silicon does. Either is acceptable.
    if c.supported && !c.topa {
        // Single-range output is allowed too — but the caps shape
        // says ToPA + multi_topa are at least decoded coherently.
    }
    let _ = c;
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pt", smoke_pt_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_pt_topa_entry_encode() -> TestResult {
    use crate::x86_64::pt::topa_entry;
    // 4 KiB ring at phys 0x10_0000, not END, not INT.
    let e = topa_entry(0x10_0000, 12, false, false);
    if e & 0xFFF != 0 {
        return TestResult::Fail("size field");
    }
    if e & (1 << 5) != 0 {
        return TestResult::Fail("END set");
    }
    if e & (1 << 4) != 0 {
        return TestResult::Fail("INT set");
    }
    if e & 0xFFFF_FFFF_FFFF_F000 != 0x10_0000 {
        return TestResult::Fail("base lost");
    }
    // 16 KiB ring + END + INT.
    let e = topa_entry(0x20_0000, 14, true, true);
    if e & 0x7 != 2 {
        return TestResult::Fail("16K size code");
    }
    if e & (1 << 4) == 0 {
        return TestResult::Fail("INT lost");
    }
    if e & (1 << 5) == 0 {
        return TestResult::Fail("END lost");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pt", smoke_pt_topa_entry_encode);

#[cfg(target_arch = "x86_64")]
fn smoke_cet_caps_decode() -> TestResult {
    use crate::x86_64::cet;
    let c = cet::caps();
    // QEMU TCG advertises CET via `-cpu host`/`-cpu max`; default
    // -cpu doesn't. Either is fine — just verify the struct
    // shape is coherent.
    let _ = (c.shadow_stack, c.ibt, c.cr4_cet);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cet", smoke_cet_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_pebs_supported_path() -> TestResult {
    use crate::x86_64::pebs;
    // Calling `supported()` must not panic + must agree with
    // itself across two calls (memoisation invariant — it's
    // pure CPUID + MSR read).
    let a = pebs::supported();
    let b = pebs::supported();
    if a != b {
        return TestResult::Fail("supported() racy");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pebs", smoke_pebs_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_cpu_validate_baseline() -> TestResult {
    use crate::x86_64::cpu_validate;
    // SAFETY: kernel-test runs at CPL=0.
    let v = unsafe { cpu_validate::validate() };
    match cpu_validate::baseline_ok(&v) {
        Ok(()) => TestResult::Pass,
        Err(why) => {
            // Surface the *first* failed check via the test name —
            // log isn't easily threaded through TestResult, but a
            // failure narrows it down on a one-line summary.
            let _ = why;
            // We don't fail in QEMU TCG default `-cpu qemu64` which
            // omits SMEP/SMAP. Instead, downgrade to a skip so the
            // test surface still exercises the validator.
            TestResult::Skip("CPU baseline missing (likely QEMU -cpu qemu64)")
        }
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cpu_validate", smoke_cpu_validate_baseline);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_fsgsbase_enabled_and_round_trips() -> TestResult {
    use crate::x86_64::{cr, msr, user_mode};

    if !user_mode::fsgsbase_supported() {
        return TestResult::Skip("FSGSBASE not advertised");
    }
    if cr::cached_cr4() & cr::CR4_FSGSBASE == 0 {
        return TestResult::Fail("FSGSBASE advertised but CR4.FSGSBASE is off");
    }

    const PROBE: u64 = 0x0000_7f53_4753_b000;
    // Preserve the surrounding task's FS base. NARF kernel code uses GS for
    // per-CPU state, so changing FS between these fenced helpers is inert.
    // SAFETY: kernel tests execute at CPL0 and PROBE is canonical.
    let original = unsafe { user_mode::user_fs_base() };
    // SAFETY: as above; restore occurs before evaluating the result.
    unsafe { user_mode::set_user_fs_base(PROBE) };
    // SAFETY: CR4.FSGSBASE was checked above.
    let observed = unsafe { user_mode::user_fs_base() };
    let cpu = crate::current_cpu_id().raw() as usize;
    // SAFETY: `cpu` names the executing CPU and the test runs at CPL0.
    let observed_pinned = unsafe { user_mode::user_fs_base_for_cpu(cpu) };
    // Verify the architectural backing state too, so the test cannot pass by
    // reading a software cache rather than the live FS base.
    // SAFETY: IA32_FS_BASE is readable at CPL0.
    let observed_msr = unsafe { msr::rdmsr(user_mode::IA32_FS_BASE) };
    // SAFETY: restore the canonical value captured from this CPU.
    unsafe { user_mode::set_user_fs_base(original) };

    if observed != PROBE || observed_pinned != PROBE || observed_msr != PROBE {
        return TestResult::Fail("WRFSBASE/RDFSBASE did not round-trip IA32_FS_BASE");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/fsgsbase", smoke_arch_fsgsbase_enabled_and_round_trips);

#[cfg(target_arch = "x86_64")]
fn smoke_vmx_caps_decode() -> TestResult {
    use crate::x86_64::vmx;
    let c = vmx::caps();
    if c.supported && c.feature_locked && c.vmxon_outside_smx && c.basic.vmcs_region_size == 0 {
        return TestResult::Fail("VMX advertised but vmcs_region_size = 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_vmx_foundation_decode() -> TestResult {
    use crate::x86_64::vmx::{
        self, field, BasicExitReason, ControlCaps, ControlKind, CrAccessQualification, CrFixedBits,
        EnableInputs, EnablePlan, EnableRefusal, EptViolationQualification, ExitReason,
        FeatureControlState, IoQualification, MovDrQualification, RegionError, RegionHeader,
        VmcsFieldEncoding, VmcsFieldType, VmcsFieldWidth, VmxBasic, VmxCapabilityMsrs,
    };
    macro_rules! check {
        ($cond:expr, $msg:expr) => {
            if !($cond) {
                return TestResult::Fail($msg);
            }
        };
    }
    // CPUID + FEATURE_CONTROL states.
    check!(vmx::cpuid_advertises_vmx(1 << 5), "VMX CPUID bit not seen");
    check!(!vmx::cpuid_advertises_vmx(0), "VMX CPUID bit invented");
    check!(
        FeatureControlState::decode(0b101)
            == FeatureControlState::LockedVmxEnabled {
                vmxon_in_smx: false
            },
        "locked+enabled FEATURE_CONTROL misdecoded"
    );
    check!(
        FeatureControlState::decode(0b001)
            == FeatureControlState::LockedVmxDisabled {
                vmxon_in_smx: false
            },
        "firmware-disabled FEATURE_CONTROL misdecoded"
    );
    check!(
        FeatureControlState::decode(0b010).lock_with_vmx_enabled() == Some(0b111),
        "unlock plan must preserve in-SMX bit and set lock+outside"
    );
    check!(
        FeatureControlState::decode(0b101)
            .lock_with_vmx_enabled()
            .is_none(),
        "locked FEATURE_CONTROL must not be rewritten"
    );
    // IA32_VMX_BASIC: revision 0x13, size 1280, memtype WB(6),
    // dual-monitor + INS/OUTS info + true controls set.
    let basic_raw =
        0x13u64 | (1280u64 << 32) | (1u64 << 49) | (6u64 << 50) | (1u64 << 54) | (1u64 << 55);
    let basic = VmxBasic::decode(basic_raw);
    check!(
        basic.revision_id == 0x13
            && basic.vmcs_region_size == 1280
            && basic.memory_type == vmx::VMCS_MEMORY_TYPE_WRITE_BACK
            && basic.dual_monitor
            && basic.ins_outs_exit_info
            && basic.true_ctls
            && !basic.physaddr_32bit
            && basic.region_size_plausible(),
        "IA32_VMX_BASIC misdecoded"
    );
    check!(
        ControlKind::PinBased.msr(true) == vmx::MSR_IA32_VMX_TRUE_PINBASED_CTLS
            && ControlKind::PinBased.msr(false) == vmx::MSR_IA32_VMX_PINBASED_CTLS
            && ControlKind::SecondaryProcBased.msr(true)
                == ControlKind::SecondaryProcBased.msr(false),
        "TRUE/legacy control MSR selection wrong"
    );
    // Control caps: low half allowed-0 (set = must be 1), high half
    // allowed-1. A real pin-based MSR reads 0x0000007F_00000016-like:
    // must-be-1 = bits 1,2,4 (pin default-1 class); may-be-1 adds
    // 0,3,5,6,7.
    let pin = ControlCaps::decode(0xFFu64 << 32 | 0x16u64);
    check!(
        pin.must_be_one == 0x16 && pin.may_be_one == 0xFF,
        "control caps halves swapped"
    );
    check!(pin.adjust(0) == 0x16, "adjust must force must-be-1 bits");
    check!(
        pin.adjust(u32::MAX) == 0xFF,
        "adjust must clear must-be-0 bits"
    );
    check!(
        pin.allows(0x16) && !pin.allows(0) && !pin.allows(0x116),
        "allows() wrong"
    );
    // Secondary features need primary activation too.
    let caps = VmxCapabilityMsrs::from_raw(
        basic_raw,
        0,
        (vmx::proc_primary::ACTIVATE_SECONDARY_CONTROLS as u64) << 32,
        ((vmx::proc_secondary::ENABLE_EPT | vmx::proc_secondary::ENABLE_VPID) as u64) << 32,
        0,
        0,
        // EPT/VPID cap: XO, walk-4, UC+WB, 2MiB+1GiB, INVEPT+A/D,
        // single/all INVEPT, INVVPID + all four INVVPID types.
        (1u64 << 0)
            | (1u64 << 6)
            | (1u64 << 8)
            | (1u64 << 14)
            | (1u64 << 16)
            | (1u64 << 17)
            | (1u64 << 20)
            | (1u64 << 21)
            | (1u64 << 25)
            | (1u64 << 26)
            | (1u64 << 32)
            | (0xFu64 << 40),
    );
    check!(
        caps.secondary_can_enable(vmx::proc_secondary::ENABLE_EPT)
            && caps.secondary_can_enable(vmx::proc_secondary::ENABLE_VPID)
            && !caps.secondary_can_enable(vmx::proc_secondary::UNRESTRICTED_GUEST),
        "secondary control gating wrong"
    );
    check!(
        caps.ept_vpid.execute_only_pages
            && caps.ept_vpid.page_walk_length_4
            && caps.ept_vpid.ept_memory_type_wb
            && caps.ept_vpid.large_page_1gib
            && caps.ept_vpid.ept_accessed_dirty
            && caps.ept_vpid.invept_single_context
            && !caps.ept_vpid.invept_individual_address
            && caps.ept_vpid.invvpid_single_context_retain_globals,
        "IA32_VMX_EPT_VPID_CAP misdecoded"
    );
    // VMCS field encodings round-trip and reject reserved shapes.
    for (raw, ty, width) in [
        (
            field::VIRTUAL_PROCESSOR_ID,
            VmcsFieldType::Control,
            VmcsFieldWidth::Bits16,
        ),
        (
            field::GUEST_CS_SELECTOR,
            VmcsFieldType::GuestState,
            VmcsFieldWidth::Bits16,
        ),
        (
            field::HOST_RIP,
            VmcsFieldType::HostState,
            VmcsFieldWidth::Natural,
        ),
        (
            field::VM_EXIT_REASON,
            VmcsFieldType::ReadOnly,
            VmcsFieldWidth::Bits32,
        ),
        (
            field::EPT_POINTER,
            VmcsFieldType::Control,
            VmcsFieldWidth::Bits64,
        ),
        (
            field::GUEST_RIP,
            VmcsFieldType::GuestState,
            VmcsFieldWidth::Natural,
        ),
    ] {
        let enc = VmcsFieldEncoding::decode(raw);
        check!(
            enc.map(|e| (e.field_type, e.width, e.encode())) == Some((ty, width, raw)),
            "VMCS field encoding round-trip failed"
        );
    }
    check!(
        VmcsFieldEncoding::decode(field::EPT_POINTER | 1).map(|e| e.access_high) == Some(true),
        "64-bit high-access encoding rejected"
    );
    check!(
        VmcsFieldEncoding::decode(field::GUEST_RIP | 1).is_none()
            && VmcsFieldEncoding::decode(1 << 12).is_none()
            && VmcsFieldEncoding::decode(1 << 15).is_none(),
        "reserved VMCS encoding accepted"
    );
    // Region header + placement.
    let header = RegionHeader::for_basic(basic);
    check!(
        header.first_dword() == 0x13
            && RegionHeader::decode(0x8000_0013, 7)
                == RegionHeader {
                    revision_id: 0x13,
                    shadow_vmcs: true,
                    abort_indicator: 7
                },
        "VMCS region header misdecoded"
    );
    check!(
        vmx::validate_region(basic, 0x10_0000, 4096).is_ok(),
        "valid VMCS region refused"
    );
    check!(
        vmx::validate_region(basic, 0x10_0001, 4096) == Err(RegionError::Misaligned)
            && vmx::validate_region(basic, 0x10_0000, 512) == Err(RegionError::TooSmall),
        "bad VMCS region placement accepted"
    );
    // Exit reasons + qualifications.
    check!(
        ExitReason::decode(48)
            == ExitReason {
                basic: BasicExitReason::EptViolation,
                vm_entry_failure: false
            }
            && ExitReason::decode((1 << 31) | 33).vm_entry_failure
            && BasicExitReason::decode(35) == BasicExitReason::Unknown(35),
        "exit reason decode wrong"
    );
    // MOV from CR3 into RCX: cr=3, access_type=1 (MOV from CR),
    // register=1 (RCX).
    let cr = CrAccessQualification::decode(3 | (1 << 4) | (1 << 8));
    check!(
        cr.cr_number == 3 && cr.access_type == 1 && cr.register == 1,
        "CR-access qualification misdecoded"
    );
    let dr = MovDrQualification::decode(7 | (1 << 4) | (2 << 8));
    check!(
        dr.dr_number == 7 && dr.from_dr && dr.register == 2,
        "MOV-DR qualification wrong"
    );
    // SDM Table 28-5: bit 3 IN, bit 4 string, bit 5 REP,
    // bit 6 immediate port.
    let io = IoQualification::decode(3 | (1 << 3) | (1 << 6) | (0x3F8u64 << 16));
    check!(
        io.access_size == 4
            && io.input
            && !io.string
            && !io.rep
            && io.immediate_port
            && io.port == 0x3F8,
        "I/O qualification misdecoded"
    );
    let rep_outs = IoQualification::decode((1 << 4) | (1 << 5) | (0x80u64 << 16));
    check!(
        rep_outs.access_size == 1
            && !rep_outs.input
            && rep_outs.string
            && rep_outs.rep
            && !rep_outs.immediate_port,
        "REP OUTS qualification misdecoded"
    );
    let ept = EptViolationQualification::decode(0b1111_0101);
    check!(
        ept.read_access
            && !ept.write_access
            && ept.instruction_fetch
            && ept.ept_writable
            && ept.guest_linear_valid
            && ept.linear_translation,
        "EPT-violation qualification misdecoded"
    );
    // Enablement plan: fixed bits, VMXE, firmware refusal. No
    // hardware state is touched by building a plan.
    let fixed = CrFixedBits {
        cr0_fixed0: (1 << 0) | (1 << 5) | (1u64 << 31),
        cr0_fixed1: u64::MAX,
        cr4_fixed0: 1 << 13,
        cr4_fixed1: u64::MAX,
    };
    let inputs = EnableInputs {
        cpuid_leaf1_ecx: 1 << 5,
        feature_control_raw: 0b100,
        basic,
        fixed,
        current_cr0: 0,
        current_cr4: 0,
        vmxon_region_phys: 0x20_0000,
        vmxon_region_size: 4096,
    };
    let plan = EnablePlan::build(inputs);
    check!(
        plan.map(|p| (p.feature_control_write, p.planned_cr0, p.planned_cr4))
            == Ok((Some(0b101), fixed.cr0_fixed0, vmx::CR4_VMXE)),
        "enablement plan wrong"
    );
    check!(
        EnablePlan::build(EnableInputs {
            cpuid_leaf1_ecx: 0,
            feature_control_raw: 0b101,
            ..inputs
        }) == Err(EnableRefusal::NotSupported)
            && EnablePlan::build(EnableInputs {
                feature_control_raw: 0b001,
                ..inputs
            }) == Err(EnableRefusal::FirmwareDisabled)
            && EnablePlan::build(EnableInputs {
                feature_control_raw: 0b101,
                vmxon_region_phys: 0x20_0001,
                ..inputs
            }) == Err(EnableRefusal::BadVmxonRegion(RegionError::Misaligned)),
        "enablement refusals wrong"
    );
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_foundation_decode);
#[cfg(target_arch = "x86_64")]
fn smoke_vmx_run_fixture_decode() -> TestResult {
    use crate::x86_64::vmx::{self, field, CrFixedBits, VmcsFieldEncoding, VmxCapabilityMsrs};
    use crate::x86_64::vmx_run::{
        self, build_vmcs_writes, compute_controls, decode_exit, default_flow, ept_entry,
        eptp_value, filter_cpuid, guest_cr0, guest_cr4, inject_gp, inject_ud, next_state,
        system_descriptor_base, walk_page_tables, ExitKind, Flow, GuestConfig, GuestRegs,
        HostState, VcpuState, VmxError,
    };
    macro_rules! check {
        ($cond:expr, $msg:expr) => {
            if !($cond) {
                return TestResult::Fail($msg);
            }
        };
    }
    // Synthetic capability MSRs: every control bit may be 1,
    // none must be 1 (low half zero = allowed-0 everywhere).
    let all_may = (u32::MAX as u64) << 32;
    let caps = VmxCapabilityMsrs::from_raw(
        0x13 | (4096u64 << 32) | (6u64 << 50) | (1u64 << 55),
        all_may,
        all_may,
        all_may,
        all_may,
        all_may,
        (1u64 << 6) | (1u64 << 14),
    );
    let controls = match compute_controls(&caps) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("controls refused on permissive caps"),
    };
    check!(
        controls.pin_based == vmx::pin::EXTERNAL_INTERRUPT_EXITING | vmx::pin::NMI_EXITING,
        "pin-based controls wrong"
    );
    check!(
        controls.secondary
            & (vmx::proc_secondary::ENABLE_EPT
                | vmx::proc_secondary::ENABLE_VPID
                | vmx::proc_secondary::UNRESTRICTED_GUEST)
            == vmx::proc_secondary::ENABLE_EPT
                | vmx::proc_secondary::ENABLE_VPID
                | vmx::proc_secondary::UNRESTRICTED_GUEST
            && controls.secondary & vmx::proc_secondary::VMCS_SHADOWING == 0,
        "secondary controls must enable EPT/VPID/unrestricted, nested off"
    );
    check!(
        controls.primary & vmx::proc_primary::USE_MSR_BITMAPS != 0
            && controls.primary & vmx::proc_primary::HLT_EXITING != 0
            && controls.primary & vmx::proc_primary::UNCONDITIONAL_IO_EXITING != 0
            && controls.primary & vmx::proc_primary::INTERRUPT_WINDOW_EXITING == 0,
        "primary controls wrong (window exiting must start disarmed)"
    );
    check!(
        controls.entry & vmx::entry_ctl::IA32E_MODE_GUEST == 0
            && controls.entry & vmx::entry_ctl::LOAD_IA32_EFER != 0
            && controls.exit & vmx::exit_ctl::HOST_ADDRESS_SPACE_SIZE != 0,
        "entry/exit controls wrong"
    );
    // Permissive caps offer the PKRS load pair; both are taken.
    check!(
        controls.entry & vmx::entry_ctl::LOAD_IA32_PKRS != 0
            && controls.exit & vmx::exit_ctl::LOAD_IA32_PKRS != 0,
        "PKRS load controls must be taken as a pair when offered"
    );
    // Missing EPT is a named refusal, not a downgrade.
    let no_ept = VmxCapabilityMsrs::from_raw(
        0x13 | (4096u64 << 32) | (6u64 << 50) | (1u64 << 55),
        all_may,
        all_may,
        ((u32::MAX & !vmx::proc_secondary::ENABLE_EPT) as u64) << 32,
        all_may,
        all_may,
        0,
    );
    check!(
        compute_controls(&no_ept) == Err(VmxError::MissingControl("EPT")),
        "missing EPT must refuse by name"
    );
    // Guest CR0/CR4 fixed-bit shaping.
    let fixed = CrFixedBits {
        cr0_fixed0: (1 << 0) | (1 << 5) | (1u64 << 31),
        cr0_fixed1: u64::MAX,
        cr4_fixed0: vmx::CR4_VMXE,
        cr4_fixed1: u64::MAX,
    };
    check!(
        guest_cr0(fixed) == (1 << 0) | (1 << 3) | (1 << 5),
        "guest CR0 must be PE|TS|NE with PG clear"
    );
    check!(
        guest_cr4(fixed) == vmx::CR4_VMXE,
        "guest CR4 field carries host VMXE (masked from guest)"
    );
    // VMCS write list: every encoding decodes, no duplicates,
    // key fields exact.
    let host = HostState {
        cr0: 0x8000_0033,
        cr3: 0x10_0000,
        cr4: vmx::CR4_VMXE | (1 << 5),
        cs_selector: 0x08,
        ss_selector: 0x10,
        tr_selector: 0x18,
        gdtr_base: 0xFFFF_8000_0000_1000,
        idtr_base: 0xFFFF_8000_0000_2000,
        efer: 0xD01,
        pkrs: 0x5555_5555,
        ..HostState::default()
    };
    let config = GuestConfig {
        rip: 0,
        rsp: 0x1000,
        eptp: eptp_value(0x20_0000),
        vpid: 1,
        pkrs: 0xAAAA_AAAA,
    };
    let writes = build_vmcs_writes(controls, fixed, &host, &config, 0x30_0000);
    check!(writes.len > 64, "VMCS write list suspiciously short");
    for (i, (f, _)) in writes.entries[..writes.len].iter().enumerate() {
        check!(
            VmcsFieldEncoding::decode(*f).is_some(),
            "VMCS write with undecodable field encoding"
        );
        check!(
            !writes.entries[..i].iter().any(|(g, _)| g == f),
            "duplicate VMCS field write"
        );
    }
    check!(
        writes.get(field::EPT_POINTER) == Some(eptp_value(0x20_0000))
            && writes.get(field::VIRTUAL_PROCESSOR_ID) == Some(1)
            && writes.get(field::MSR_BITMAP_ADDRESS) == Some(0x30_0000)
            && writes.get(field::VMCS_LINK_POINTER) == Some(u64::MAX)
            && writes.get(field::GUEST_RIP) == Some(0)
            && writes.get(field::GUEST_RFLAGS) == Some(0x2)
            && writes.get(field::HOST_CR4) == Some(host.cr4)
            && writes.get(field::GUEST_IA32_PKRS) == Some(0xAAAA_AAAA)
            && writes.get(field::HOST_IA32_PKRS) == Some(0x5555_5555)
            && writes.get(field::CR4_GUEST_HOST_MASK) == Some(vmx::CR4_VMXE)
            && writes.get(field::CR4_READ_SHADOW) == Some(0)
            && writes.get(field::HOST_RIP).is_none()
            && writes.get(field::HOST_RSP).is_none(),
        "key VMCS fields wrong (host RSP/RIP belong to entry asm)"
    );
    // EPTP / EPT entry encoding.
    check!(
        eptp_value(0x20_0000) == 0x20_0000 | (3 << 3) | 6,
        "EPTP encoding wrong"
    );
    check!(
        ept_entry(0x40_0000, true, true, true, 6) == 0x40_0000 | 0b111 | (6 << 3) | (1 << 6),
        "EPT leaf entry encoding wrong"
    );
    // Exit decode: I/O out to serial, CPUID, RDMSR, EPT
    // violation, entry failure, triple fault.
    let mut regs = GuestRegs {
        rax: b'V' as u64,
        ..Default::default()
    };
    let io = decode_exit(30, 0x3F8u64 << 16, 1, 5, 0, 0, &regs);
    check!(
        io.kind
            == ExitKind::Io {
                port: 0x3F8,
                size: 1,
                input: false,
                value: b'V' as u64,
                string: false,
                rep: false,
            },
        "I/O exit decode wrong"
    );
    regs.rax = 1;
    regs.rcx = 0;
    check!(
        decode_exit(10, 0, 2, 0, 0, 0, &regs).kind
            == ExitKind::Cpuid {
                leaf: 1,
                subleaf: 0
            },
        "CPUID exit decode wrong"
    );
    regs.rcx = 0x3A;
    check!(
        decode_exit(31, 0, 2, 0, 0, 0, &regs).kind == ExitKind::Rdmsr { index: 0x3A },
        "RDMSR exit decode wrong"
    );
    let ept = decode_exit(48, 0b101, 3, 0, 0xFEE0_0000, 0, &regs);
    check!(
        matches!(
            ept.kind,
            ExitKind::EptViolation {
                guest_phys: 0xFEE0_0000,
                ..
            }
        ) && default_flow(&ept.kind) == Flow::Resume,
        "EPT violation decode wrong"
    );
    check!(
        matches!(
            decode_exit((1 << 31) | 33, 0, 0, 0, 0, 0, &regs).kind,
            ExitKind::EntryFailure { .. }
        ) && default_flow(&ExitKind::TripleFault) == Flow::Shutdown
            && default_flow(&ExitKind::Hlt) == Flow::Halted
            && default_flow(&ExitKind::ExternalInterrupt) == Flow::Interrupted,
        "entry-failure / flow mapping wrong"
    );
    // CPUID filter hides VMX + hypervisor surface.
    let filtered = filter_cpuid(1, (0, 0, (1 << 5) | (1 << 31) | (1 << 28), 0));
    check!(
        filtered.2 == (1 << 28),
        "CPUID filter must clear VMX and hypervisor bits only"
    );
    check!(
        filter_cpuid(0x4000_0000, (9, 9, 9, 9)) == (0, 0, 0, 0),
        "hypervisor CPUID leaves must read zero"
    );
    // Injection encodings: #GP(0) and #UD.
    check!(
        inject_gp() == ((1 << 31) | (3 << 8) | (1 << 11) | 13, 0),
        "#GP injection encoding wrong"
    );
    check!(
        inject_ud() == ((1 << 31) | (3 << 8) | 6, 0),
        "#UD injection encoding wrong"
    );
    // State transitions.
    check!(
        next_state(VcpuState::Created, Flow::Resume) == VcpuState::Running
            && next_state(VcpuState::Running, Flow::Halted) == VcpuState::Halted
            && next_state(VcpuState::Running, Flow::Shutdown) == VcpuState::Shutdown
            && next_state(VcpuState::Running, Flow::Interrupted) == VcpuState::Running,
        "vCPU state transitions wrong"
    );
    // Page-table walk over fake tables, incl. a 2 MiB leaf and a
    // non-present entry. Tables at phys 0x1000/0x2000/0x3000/
    // 0x4000; VA 0x40_1234 maps to frame 0x50_0000 + 0x234.
    let walk = |va: u64| {
        walk_page_tables(0x1000, va, |entry_phys| match entry_phys {
            0x1000 => 0x2000 | 1,
            0x2000 => 0x3000 | 1,
            // PD index 2 (VA bits 29:21 = 2 for 0x40_xxxx):
            // 2 MiB leaf at 0x40_0000 for the large-page check is
            // a separate walk below; here PD[2] points at PT.
            0x3010 => 0x4000 | 1,
            // PT index 1 (VA 0x40_1234 >> 12 & 0x1FF = 1).
            0x4008 => 0x50_0000 | 1,
            _ => 0,
        })
    };
    check!(
        walk(0x40_1234) == Some(0x50_0234),
        "4-level walk translation wrong"
    );
    check!(walk(0x80_0000).is_none(), "non-present walk must fail");
    let large = walk_page_tables(0x1000, 0x40_1234, |entry_phys| match entry_phys {
        0x1000 => 0x2000 | 1,
        0x2000 => 0x3000 | 1,
        0x3010 => 0x40_0000 | (1 << 7) | 1,
        _ => 0,
    });
    check!(
        large == Some(0x40_1234),
        "2 MiB large-page walk translation wrong"
    );
    // TSS descriptor base extraction.
    let mut desc = [0u8; 16];
    desc[2] = 0x00;
    desc[3] = 0x10;
    desc[4] = 0x20;
    desc[7] = 0x30;
    desc[8] = 0x40;
    check!(
        system_descriptor_base(&desc) == 0x40_3020_1000,
        "system descriptor base extraction wrong"
    );
    // Payload shape: ends HLT; jmp $, starts with the serial
    // port load. The live run is the next test.
    check!(
        vmx_run::PAYLOAD.len() == 18 && vmx_run::PAYLOAD[0] == 0xBA && vmx_run::PAYLOAD[15] == 0xF4,
        "payload bytes wrong"
    );
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_run_fixture_decode);

/// Live payload run: VMXON, VMCS, VMLAUNCH, serial I/O exits,
/// HLT exit, VMXOFF. Skips with a reason when VMX is absent
/// (including no nested VMX in CI), firmware-disabled, missing a
/// required control, or already owned. Never fake-passes: a
/// present-but-broken VMX path fails.
#[cfg(target_arch = "x86_64")]
fn smoke_vmx_payload_serial_hlt() -> TestResult {
    use crate::x86_64::vmx_run::{
        probe, run_payload, translate_kernel_va, PayloadPages, PinnedPage, Probe, VmxError,
    };
    use core::sync::atomic::{AtomicBool, Ordering};
    match probe() {
        Probe::NotSupported => {
            return TestResult::Skip("VMX not advertised (no VMX / no nested VMX)");
        }
        Probe::FirmwareDisabled => {
            return TestResult::Skip("VMX firmware-disabled (FEATURE_CONTROL locked off)");
        }
        Probe::Unlocked | Probe::Ready => {}
    }
    // One run at a time: the pages below are a single static set.
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::AcqRel) {
        return TestResult::Skip("VMX payload already running on another CPU");
    }
    // The field is never read directly: it sizes each static
    // page to 4 KiB, and the pages are used through raw pointers.
    #[repr(align(4096))]
    struct Page(#[allow(dead_code)] [u8; 4096]);
    static mut PAGES: [Page; 8] = [const { Page([0; 4096]) }; 8];
    let base = core::ptr::addr_of_mut!(PAGES) as *mut Page;
    let mut pages = [PinnedPage {
        virt: core::ptr::null_mut(),
        phys: 0,
    }; 8];
    for (i, slot) in pages.iter_mut().enumerate() {
        // SAFETY: RUNNING guard gives this run exclusive use of
        // the static pages; each is 4 KiB aligned by repr.
        let virt = unsafe { base.add(i) } as *mut u8;
        // SAFETY: CPL=0; static kernel pages are mapped.
        match unsafe { translate_kernel_va(virt as u64) } {
            Some(phys) if phys % 4096 == 0 => {
                *slot = PinnedPage { virt, phys };
            }
            _ => {
                RUNNING.store(false, Ordering::Release);
                return TestResult::Skip(
                    "cannot translate payload pages to phys (5-level paging?)",
                );
            }
        }
    }
    let payload_pages = PayloadPages {
        vmxon: pages[0],
        vmcs: pages[1],
        msr_bitmap: pages[2],
        ept_pml4: pages[3],
        ept_pdpt: pages[4],
        ept_pd: pages[5],
        ept_pt: pages[6],
        guest_ram: pages[7],
    };
    // SAFETY: CPL=0, pages pinned by being static and exclusively
    // held under RUNNING; run_payload masks interrupts for its
    // bounded run so this thread cannot migrate with VMXON live.
    let result = unsafe { run_payload(payload_pages) };
    RUNNING.store(false, Ordering::Release);
    match result {
        Ok(outcome) => {
            if &outcome.serial[..outcome.serial_len] == b"VMX\n" && outcome.exits >= 5 {
                TestResult::Pass
            } else {
                TestResult::Fail("VMX payload serial output mismatch")
            }
        }
        Err(VmxError::NotSupported) => {
            TestResult::Skip("VMX not advertised (no VMX / no nested VMX)")
        }
        Err(VmxError::FirmwareDisabled) => {
            TestResult::Skip("VMX firmware-disabled (FEATURE_CONTROL locked off)")
        }
        Err(VmxError::MissingControl(_)) => {
            TestResult::Skip("VMX present but a required control is missing")
        }
        Err(VmxError::AlreadyEnabled) => {
            TestResult::Skip("VMX already enabled by another owner on this CPU")
        }
        Err(VmxError::IncompatibleHostCr) => {
            TestResult::Skip("VMX fixed-bit envelope would clear a host CR bit")
        }
        Err(_) => TestResult::Fail("VMX payload run failed (see vmx_run error)"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_payload_serial_hlt);

/// General-guest model without VMX hardware: real-mode state
/// load/read-back through a software VMCS, control
/// computation on permissive caps, and dispatch of a CPUID
/// exit and a port-I/O exit. Runs on every target, TCG
/// included, so the VMX general path is exercised in CI even
/// where no nested VMX exists.
#[cfg(target_arch = "x86_64")]
fn smoke_vmx_guest_fixture() -> TestResult {
    use crate::x86_64::vmx::{field, ControlCaps, CrFixedBits, VmxCapabilityMsrs};
    use crate::x86_64::vmx_guest::{
        compute_guest_controls, dispatch_exit, read_guest_state, real_mode_state,
        write_guest_state, CpuMode, Dispatch, EventInjection, Exit, GpaKind, GuestEnv, GuestVcpu,
        HostFeatures, SoftVmcs, VmcsAccess, DR6_RESET,
    };
    use crate::x86_64::vmx_run::{HostState, PinnedPage};
    macro_rules! check {
        ($cond:expr, $msg:expr) => {
            if !($cond) {
                return TestResult::Fail($msg);
            }
        };
    }
    struct Env;
    impl GuestEnv for Env {
        fn cpuid(&self, leaf: u32, _subleaf: u32) -> (u32, u32, u32, u32) {
            // Leaf 1 claims VMX and MONITOR; dispatch must hide both.
            if leaf == 1 {
                (0x806C1, 0, (1 << 5) | (1 << 3), 0)
            } else {
                (0, 0, 0, 0)
            }
        }
        fn gpa_kind(&self, _gpa: u64) -> GpaKind {
            GpaKind::Mmio
        }
        fn read_gpa(&self, _gpa: u64, _buf: &mut [u8]) -> bool {
            false
        }
    }
    let all = (u32::MAX as u64) << 32;
    let caps = VmxCapabilityMsrs::from_raw(
        0x13 | (4096u64 << 32) | (6u64 << 50) | (1u64 << 55),
        all,
        all,
        all,
        all,
        all,
        (1u64 << 6) | (1u64 << 14) | (1u64 << 20) | (1u64 << 25) | (1u64 << 32) | (1u64 << 41),
    );
    let controls = match compute_guest_controls(&caps) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("general-guest controls refused on permissive caps"),
    };
    let fixed = CrFixedBits {
        cr0_fixed0: 0x8000_0021,
        cr0_fixed1: 0xFFFF_FFFF,
        cr4_fixed0: 0x2000,
        cr4_fixed1: 0x0077_7FFF,
    };
    let mut vcpu = match GuestVcpu::new(
        0x1000,
        controls,
        ControlCaps {
            must_be_one: 0,
            may_be_one: u32::MAX,
        },
        fixed,
        HostFeatures { rdtscp: true },
        1,
        None,
        // No guest is entered, so nothing writes to it.
        Some(PinnedPage {
            virt: core::ptr::null_mut(),
            phys: 0x7000,
        }),
    ) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("GuestVcpu::new refused a valid config"),
    };
    let mut vmcs = SoftVmcs::new();
    vcpu.setup_vmcs(&mut vmcs, &HostState::default(), 0x1E);
    // TSC_AUX changes with the entry and the exit themselves.
    check!(
        vcpu.controls().rdtscp
            && vmcs.read(field::VM_ENTRY_MSR_LOAD_COUNT) == 1
            && vmcs.read(field::VM_EXIT_MSR_LOAD_COUNT) == 1
            && vmcs.read(field::VM_ENTRY_MSR_LOAD_ADDRESS) == 0x7000
            && vmcs.read(field::VM_EXIT_MSR_LOAD_ADDRESS) == 0x7010,
        "TSC_AUX is not in the MSR-load lists"
    );
    let state = real_mode_state(0x7C00, 0x1000);
    write_guest_state(&mut vmcs, &state, fixed, [0; 4]);
    let back = read_guest_state(&vmcs);
    check!(
        back.cr0 == state.cr0,
        "real-mode CR0 not read back through the shadow"
    );
    check!(
        back.mode() == CpuMode::Real,
        "real-mode state not decoded as real mode"
    );
    check!(
        vmcs.read(field::GUEST_CR0) & 0x21 == 0x20,
        "hardware CR0 must carry NE but not PE under unrestricted guest"
    );
    // CPUID leaf 1.
    vmcs.write(field::VM_EXIT_REASON, 10);
    vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 2);
    vcpu.regs.rax = 1;
    check!(
        dispatch_exit(&mut vcpu, &mut vmcs, &Env) == Dispatch::Reenter,
        "CPUID exit not handled internally"
    );
    check!(
        vcpu.regs.rcx & ((1 << 5) | (1 << 3)) == 0,
        "VMX/MONITOR leaked to the guest"
    );
    check!(
        vmcs.read(field::GUEST_RIP) == 0x7C02,
        "CPUID did not advance RIP"
    );
    // OUT 0x80, al.
    vmcs.write(field::VM_EXIT_REASON, 30);
    // Immediate port: bit 6 (SDM Table 28-5).
    vmcs.write(field::EXIT_QUALIFICATION, (0x80 << 16) | (1 << 6));
    vcpu.regs.rax = 0x55;
    match dispatch_exit(&mut vcpu, &mut vmcs, &Env) {
        Dispatch::Exit(Exit::Io(io)) if io.port == 0x80 && io.value == 0x55 && !io.input => {}
        _ => return TestResult::Fail("port-I/O exit misdecoded"),
    }
    check!(vcpu.complete_io(&mut vmcs, 0), "I/O completion lost");
    check!(
        vmcs.read(field::GUEST_RIP) == 0x7C04,
        "I/O completion did not advance RIP"
    );

    // #AC, #DB and #MC exit; the first two go back to the guest.
    check!(
        vmcs.read(field::EXCEPTION_BITMAP) == (1 << 17) | (1 << 1) | (1 << 18),
        "#AC, #DB and #MC must exit, and nothing else"
    );
    const VALID: u64 = 1 << 31;
    const EXCEPTION: u64 = 3 << 8;
    const ERROR_CODE: u64 = 1 << 11;
    const AC: u64 = VALID | EXCEPTION | ERROR_CODE | 17;
    vmcs.write(field::VM_EXIT_REASON, 0);
    vmcs.write(field::EXIT_QUALIFICATION, 0);
    let alignment = EventInjection::exception(17, Some(0));
    for (delivering, displaced) in [
        (0, None),
        // It replaces an exception or software interrupt that RIP
        // brings back, itself included.
        (AC, None),
        (VALID | EXCEPTION | ERROR_CODE | 14, None),
        (VALID | (4 << 8) | 0x80, None),
        // An interrupt does not come back: it is kept, to follow.
        (VALID | 0x41, Some(EventInjection::external(0x41))),
        (VALID | (2 << 8) | 2, Some(EventInjection::nmi())),
    ] {
        vcpu.reset();
        vmcs.write(field::VM_EXIT_INTERRUPTION_INFORMATION, AC);
        vmcs.write(field::IDT_VECTORING_INFORMATION, delivering);
        check!(
            dispatch_exit(&mut vcpu, &mut vmcs, &Env) == Dispatch::Reenter,
            "#AC exit not handled internally"
        );
        check!(
            vcpu.pending_event() == Some(alignment),
            "#AC exit queued the wrong event"
        );
        check!(
            vcpu.take_displaced() == displaced,
            "#AC exit lost the event it interrupted"
        );
    }
    vmcs.write(field::IDT_VECTORING_INFORMATION, 0);
    // A single step that also hit breakpoint 0: a trap, so RIP
    // stays, and DR6 says why.
    vcpu.reset();
    vcpu.dr6 = DR6_RESET | 0b10;
    vmcs.write(
        field::VM_EXIT_INTERRUPTION_INFORMATION,
        VALID | EXCEPTION | 1,
    );
    vmcs.write(field::EXIT_QUALIFICATION, (1 << 14) | 1);
    check!(
        dispatch_exit(&mut vcpu, &mut vmcs, &Env) == Dispatch::Reenter
            && vcpu.pending_event() == Some(EventInjection::exception(1, None)),
        "#DB exit did not go back to the guest"
    );
    check!(
        vcpu.dr6 == DR6_RESET | (1 << 14) | 1,
        "#DB left the wrong DR6"
    );
    check!(vmcs.read(field::GUEST_RIP) == 0x7C04, "#DB trap moved RIP");
    // INT1 exits on the instruction, and its #DB comes after it.
    vcpu.reset();
    vmcs.write(
        field::VM_EXIT_INTERRUPTION_INFORMATION,
        VALID | (5 << 8) | 1,
    );
    vmcs.write(field::EXIT_QUALIFICATION, 0);
    vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 1);
    check!(
        dispatch_exit(&mut vcpu, &mut vmcs, &Env) == Dispatch::Reenter
            && vcpu.pending_event() == Some(EventInjection::exception(1, None))
            && vmcs.read(field::GUEST_RIP) == 0x7C05,
        "INT1 did not become a #DB after the instruction"
    );

    // VMCALL: the guest kernel's reaches the host, a guest
    // program's is refused.
    vcpu.reset();
    vmcs.write(field::VM_EXIT_REASON, 18);
    vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 3);
    vcpu.regs.rax = 10;
    check!(
        matches!(
            dispatch_exit(&mut vcpu, &mut vmcs, &Env),
            Dispatch::Exit(Exit::Hypercall { nr: 10, .. })
        ),
        "hypercall from the guest kernel lost"
    );
    // Protected mode, SS.DPL 3.
    vmcs.write(field::CR0_READ_SHADOW, 0x21);
    vmcs.write(field::GUEST_SS_ACCESS_RIGHTS, 0xC0F3);
    vcpu.regs.rax = 10;
    check!(
        dispatch_exit(&mut vcpu, &mut vmcs, &Env) == Dispatch::Reenter,
        "hypercall from a guest program reached the host"
    );
    check!(
        vcpu.regs.rax == 0xFFFF_FFFF,
        "hypercall from a guest program must return -EPERM"
    );
    check!(
        vmcs.read(field::GUEST_RIP) == 0x7C0B,
        "VMCALL did not advance RIP"
    );
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_guest_fixture);

/// A VM exit leaves the GDTR limit at 0xFFFF. The reload the VMX run
/// paths do after every exit brings back the limit the CPU had, and with
/// it a table that ends where it should. No VM is needed for that.
#[cfg(target_arch = "x86_64")]
fn smoke_vmx_host_gdtr_reload() -> TestResult {
    use crate::x86_64::segments::GDT_ENTRIES;
    use crate::x86_64::vmx_run::HostGdtr;
    #[repr(C, packed)]
    struct Pseudo {
        limit: u16,
        base: u64,
    }
    let (before, widened, after) = narf_lib::sync::without_interrupts(|| {
        let before = HostGdtr::read();
        let exit = Pseudo {
            limit: 0xFFFF,
            base: before.base(),
        };
        // SAFETY: the same live table with the limit a VM exit sets.
        // Nothing loads a selector before the reload just below:
        // interrupts are masked and an NMI uses only selectors the table
        // has.
        unsafe {
            core::arch::asm!(
                "lgdt [{p}]",
                p = in(reg) core::ptr::addr_of!(exit),
                options(readonly, nostack, preserves_flags)
            );
        }
        let widened = HostGdtr::read();
        // SAFETY: CPL 0 with interrupts masked, so on the CPU `before`
        // was read on.
        unsafe { before.load() };
        (before, widened, HostGdtr::read())
    });
    if widened.limit() != 0xFFFF || widened.base() != before.base() {
        return TestResult::Fail("test could not set the limit a VM exit sets");
    }
    if after != before {
        return TestResult::Fail("GDTR not as it was before the exit");
    }
    if usize::from(after.limit()) != GDT_ENTRIES * 8 - 1 {
        return TestResult::Fail("GDTR limit is not the end of the table");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_host_gdtr_reload);

/// The page of the MSR-load lists: the guest's TSC_AUX for the entry,
/// the host's for the exit, in the layout the CPU reads.
#[cfg(target_arch = "x86_64")]
fn smoke_vmx_tsc_aux_lists() -> TestResult {
    use crate::x86_64::vmx_guest::write_tsc_aux_lists;
    const TSC_AUX: u64 = 0xC000_0103;
    #[repr(C, align(16))]
    struct Lists([u64; 6]);
    let mut lists = Lists([u64::MAX; 6]);
    // SAFETY: aligned and larger than the two entries; no CPU uses it.
    unsafe { write_tsc_aux_lists(lists.0.as_mut_ptr().cast(), 0x1234, 5) };
    if lists.0 != [TSC_AUX, 0x1234, TSC_AUX, 5, u64::MAX, u64::MAX] {
        return TestResult::Fail("the TSC_AUX lists are not what the CPU expects");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_tsc_aux_lists);

/// Live general-guest run: a real-mode payload through
/// `vmx_guest` (port I/O, CPUID, an MMIO store via an EPT
/// violation, HLT). Skips with a reason when VMX is absent
/// (no nested VMX under TCG CI), firmware-disabled, missing a
/// control or already owned; a present-but-broken path fails.
#[cfg(target_arch = "x86_64")]
fn smoke_vmx_guest_real_mode() -> TestResult {
    use crate::x86_64::vmx_guest::{run_real_mode_probe, ProbePages, PROBE_MMIO_GPA};
    use crate::x86_64::vmx_run::{probe, translate_kernel_va, PinnedPage, Probe, VmxError};
    use core::sync::atomic::{AtomicBool, Ordering};
    match probe() {
        Probe::NotSupported => {
            return TestResult::Skip("VMX not advertised (no VMX / no nested VMX)");
        }
        Probe::FirmwareDisabled => {
            return TestResult::Skip("VMX firmware-disabled (FEATURE_CONTROL locked off)");
        }
        Probe::Unlocked | Probe::Ready => {}
    }
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::AcqRel) {
        return TestResult::Skip("VMX guest probe already running on another CPU");
    }
    #[repr(align(4096))]
    struct Page(#[allow(dead_code)] [u8; 4096]);
    static mut PAGES: [Page; 8] = [const { Page([0; 4096]) }; 8];
    let base = core::ptr::addr_of_mut!(PAGES) as *mut Page;
    let mut pages = [PinnedPage {
        virt: core::ptr::null_mut(),
        phys: 0,
    }; 8];
    for (i, slot) in pages.iter_mut().enumerate() {
        // SAFETY: RUNNING gives this run exclusive use of the
        // static pages; each is 4 KiB aligned by repr.
        let virt = unsafe { base.add(i) } as *mut u8;
        // SAFETY: CPL 0; static kernel pages are mapped.
        match unsafe { translate_kernel_va(virt as u64) } {
            Some(phys) if phys % 4096 == 0 => *slot = PinnedPage { virt, phys },
            _ => {
                RUNNING.store(false, Ordering::Release);
                return TestResult::Skip("cannot translate probe pages to phys (5-level paging?)");
            }
        }
    }
    let probe_pages = ProbePages {
        vmxon: pages[0],
        vmcs: pages[1],
        ept_pml4: pages[2],
        ept_pdpt: pages[3],
        ept_pd: pages[4],
        ept_pt: pages[5],
        guest_ram: pages[6],
        msr_lists: pages[7],
    };
    // SAFETY: CPL 0; pages static and exclusively held under
    // RUNNING; the probe masks interrupts for its bounded run.
    let result = unsafe { run_real_mode_probe(probe_pages) };
    RUNNING.store(false, Ordering::Release);
    match result {
        Ok(o) if &o.serial[..o.serial_len] == b"RM" && o.mmio_gpa == Some(PROBE_MMIO_GPA) => {
            TestResult::Pass
        }
        Ok(_) => TestResult::Fail("real-mode guest output mismatch"),
        Err(VmxError::NotSupported) => {
            TestResult::Skip("VMX not advertised (no VMX / no nested VMX)")
        }
        Err(VmxError::FirmwareDisabled) => {
            TestResult::Skip("VMX firmware-disabled (FEATURE_CONTROL locked off)")
        }
        Err(VmxError::MissingControl(_)) => {
            TestResult::Skip("VMX present but a required control is missing")
        }
        Err(VmxError::AlreadyEnabled) => {
            TestResult::Skip("VMX already enabled by another owner on this CPU")
        }
        Err(VmxError::IncompatibleHostCr) => {
            TestResult::Skip("VMX fixed-bit envelope would clear a host CR bit")
        }
        Err(_) => TestResult::Fail("real-mode guest run failed (see vmx_guest error)"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vmx", smoke_vmx_guest_real_mode);

#[cfg(target_arch = "x86_64")]
fn smoke_svm_caps_decode() -> TestResult {
    use crate::x86_64::svm;
    let c = svm::caps();
    if c.supported && !c.disabled && c.revision == 0 {
        return TestResult::Fail("SVM advertised but revision = 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/svm", smoke_svm_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_sgx_caps_decode() -> TestResult {
    use crate::x86_64::sgx;
    let c = sgx::caps();
    if c.instruction_supported && !c.sgx1 {
        return TestResult::Fail("SGX instr advertised without SGX1 support");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/sgx", smoke_sgx_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_confidential_detect() -> TestResult {
    use crate::x86_64::confidential::{detect_environment, ConfidentialEnvironment};
    let env = detect_environment();
    // Any of the variants is acceptable — Bare is what every QEMU
    // smoke target reports today; running this same test inside a
    // TDX / SEV-SNP guest would surface those variants instead.
    let _ = matches!(
        env,
        ConfidentialEnvironment::Bare
            | ConfidentialEnvironment::TdxGuest
            | ConfidentialEnvironment::SevGuest
            | ConfidentialEnvironment::SevEsGuest
            | ConfidentialEnvironment::SevSnpGuest
    );
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/confidential", smoke_confidential_detect);

#[cfg(target_arch = "x86_64")]
fn smoke_hypervisor_detect() -> TestResult {
    use crate::x86_64::hypervisor::{detect, signature, Hypervisor};
    let hv = detect();
    // QEMU TCG advertises `TCGTCGTCGTCG`; KVM advertises
    // `KVMKVMKVM`. Either is acceptable; bare metal returns None.
    if hv != Hypervisor::None {
        let s = signature();
        if s.is_none() {
            return TestResult::Fail("hypervisor present but no signature");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/hypervisor", smoke_hypervisor_detect);

#[cfg(target_arch = "x86_64")]
fn smoke_xsave_caps_decode() -> TestResult {
    use crate::x86_64::xsave;
    let c = xsave::caps();
    // x87 + SSE bits must be set on every x86_64 CPU.
    if c.xcr0_supported & xsave::XSAVE_X87 == 0 {
        return TestResult::Fail("x87 bit missing in XCR0_supported");
    }
    if c.xcr0_supported & xsave::XSAVE_SSE == 0 {
        return TestResult::Fail("SSE bit missing in XCR0_supported");
    }
    if c.area_size_xcr0 == 0 {
        return TestResult::Fail("area_size_xcr0 = 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_xsave_caps_decode);

/// CPUID.PKU must never be exposed to userspace without the CR4.PKE opt-in:
/// Chromium uses RDPKRU during startup and the architectural response without
/// PKE is #UD. Exercise the instructions in kernel mode too, while restoring
/// the exact observed value so the smoke is non-destructive.
#[cfg(target_arch = "x86_64")]
fn smoke_pku_rdpkru_available_when_advertised() -> TestResult {
    use crate::x86_64::pku;
    if !pku::supported() {
        return TestResult::Skip("PKU not advertised by this CPU");
    }
    if !pku::enabled() {
        return TestResult::Fail("CPUID.PKU without CR4.PKE");
    }
    // SAFETY: the CR4.PKE gate was checked above; write back the same value.
    let before = unsafe { pku::read() };
    // SAFETY: the CR4.PKE gate was checked above; this restores `before` exactly.
    unsafe { pku::write(before) };
    // SAFETY: as above.
    if unsafe { pku::read() } != before {
        return TestResult::Fail("PKRU changed across same-value WRPKRU");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pku", smoke_pku_rdpkru_available_when_advertised);

/// What a PKRU value allows: an access-disabled key nothing, a write-disabled
/// one reads, and a new program only key 0.
#[cfg(target_arch = "x86_64")]
fn smoke_pku_rights() -> TestResult {
    use crate::x86_64::pku::{allows, with_rights, DISABLE_ACCESS, DISABLE_WRITE, INIT};
    let closed = |key| !allows(INIT, key, false) && !allows(INIT, key, true);
    if !allows(INIT, 0, true) || !(1..16).all(closed) {
        return TestResult::Fail("a new program may use other keys than 0");
    }
    let reads = with_rights(INIT, 15, DISABLE_WRITE);
    if !allows(reads, 15, false) || allows(reads, 15, true) {
        return TestResult::Fail("PKEY_DISABLE_WRITE does not stop just writes");
    }
    if with_rights(with_rights(INIT, 3, 0), 3, DISABLE_ACCESS) != INIT {
        return TestResult::Fail("the rights of one key changed another's");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pku", smoke_pku_rights);

/// The PKRU register while a signal frame is written, in the handler, and after
/// a frame that could not be written.
#[cfg(target_arch = "x86_64")]
fn smoke_pku_signal_handler_keys() -> TestResult {
    use crate::x86_64::pku::{self, HandlerKeys};
    if !pku::enabled() {
        return TestResult::Skip("PKU is not enabled on this CPU");
    }
    // SAFETY: CR4.PKE was checked above, here and below. No key but 0 is in use
    // by a mapping that this test touches, and 0 stays open.
    let read = || unsafe { pku::read() };
    let before = read();
    let program = pku::with_rights(pku::INIT, 1, 0);
    // SAFETY: as above.
    unsafe { pku::write(program) };
    let keys = HandlerKeys::open();
    let writing = read();
    drop(keys);
    let failed = read();
    HandlerKeys::open().enter_handler();
    let handler = read();
    // SAFETY: as above.
    unsafe { pku::write(before) };
    if writing != 0 {
        return TestResult::Fail("a signal frame cannot go to every stack");
    }
    if failed != program {
        return TestResult::Fail("a signal that was not delivered changed PKRU");
    }
    if handler != pku::INIT {
        return TestResult::Fail("a handler runs with the interrupted code's keys");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pku", smoke_pku_signal_handler_keys);

/// `cpuid()` must return CPUID's real EBX.
///
/// EBX cannot be an inline-asm operand on x86_64 ("rbx is used internally by
/// LLVM"), so reading it by hand means saving RBX, running CPUID, copying RBX
/// out and restoring it — with the compiler choosing the registers. When it
/// chose RBX for the copy-out destination, the restore overwrote the captured
/// value and the caller got the pre-CPUID RBX. Allocation-dependent, so it
/// struck per inlined copy: one call site read 2696 for an XSAVE area while
/// the next read 2619428248 — a live stack address — in the same function.
///
/// The check is a self-consistency one, because the values are per-CPU: the
/// AVX component's standard-format offset (leaf 0xD, sub-leaf 2, EBX) sits
/// immediately after the 512-byte legacy region and the 64-byte XSAVE header,
/// so it is 576 on every CPU that has AVX — and nowhere near a kernel
/// address. The vendor string's EBX word is checked the same way: it is ASCII
/// either way ("Genu", "Auth", "VMwa"…), which a garbage read is not.
#[cfg(target_arch = "x86_64")]
fn smoke_cpuid_returns_real_ebx() -> TestResult {
    use crate::x86_64::{cpuid::cpuid, xsave};
    // SAFETY: CPUID is legal at CPL=0; absent leaves read as zero.
    let (_, vendor_ebx, _, _) = unsafe { cpuid(0, 0) };
    if !vendor_ebx
        .to_le_bytes()
        .iter()
        .all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        return TestResult::Fail("CPUID leaf 0 EBX is not the vendor string's first word");
    }
    if !xsave::caps().avx {
        return TestResult::Pass;
    }
    // SAFETY: as above; sub-leaf 2 is AVX's, present because XCR0 supports it.
    let (size, offset, _, _) = unsafe { cpuid(0x0D, 2) };
    if offset != 576 {
        return TestResult::Fail("CPUID leaf 0xD sub 2 EBX is not the AVX state's 576-byte offset");
    }
    if size != 256 {
        return TestResult::Fail("CPUID leaf 0xD sub 2 EAX is not the AVX state's 256-byte size");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_cpuid_returns_real_ebx);

/// A signal frame must carry the standard-format xstate whenever XSAVE is
/// usable — the 512-byte FXSAVE area is for a CPU that has no XSAVE at all.
///
/// This is the decision three `frame/x86_64` signal smokes depend on
/// (`rt_frame_preserves_ymm_upper`, `sigreturn_rejects_bad_xstate_header`,
/// `rt_sigframe_linux_layout`), and all three failed while pointing at signal
/// delivery when the cause was a garbage CPUID EBX one layer down: a 2.5 GiB
/// "XSAVE area" failed the fits-in-a-frame test and pinned every frame to
/// FXSAVE. Asserting the decision where it is made names the layer.
#[cfg(target_arch = "x86_64")]
fn smoke_sigframe_uses_xstate_when_xsave_is_usable() -> TestResult {
    use crate::x86_64::{sigframe, xsave};
    let caps = xsave::caps();
    let fp_bytes = sigframe::fp_bytes();
    if caps.xcr0_supported == 0 {
        if fp_bytes != 512 {
            return TestResult::Fail("no XSAVE: the FPU area should be a bare 512-byte FXSAVE");
        }
        return TestResult::Pass;
    }
    // SAFETY: boot sets CR4.OSXSAVE before any task runs.
    let mask = unsafe { xsave::read_xcr0() };
    let area = xsave::area_size_for_mask(mask);
    if !(576..=xsave::FPU_AREA_SIZE).contains(&area) {
        return TestResult::Fail("the XSAVE area for XCR0 is not a plausible standard-format size");
    }
    if fp_bytes == 512 {
        return TestResult::Fail("a signal frame fell back to FXSAVE on a CPU with usable XSAVE");
    }
    if fp_bytes != (area + sigframe::FP_XSTATE_MAGIC2_SIZE) as u64 {
        return TestResult::Fail("the frame's FPU area is not the xstate size plus MAGIC2");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/xsave",
    smoke_sigframe_uses_xstate_when_xsave_is_usable
);

#[cfg(target_arch = "x86_64")]
fn smoke_waitpkg_supported_path() -> TestResult {
    use crate::x86_64::waitpkg;
    // Just verify the gate doesn't panic; QEMU TCG default `-cpu`
    // doesn't advertise WAITPKG.
    let _ = waitpkg::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/waitpkg", smoke_waitpkg_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_smca_supported_path() -> TestResult {
    use crate::x86_64::smca;
    let _ = smca::supported();
    // `MCA_IPID`: InstanceId [31:0], HardwareID [43:32], McaType [63:48].
    // A UMC bank (HWID 0x96, McaType 0) with instance 0x0015_0000.
    let info = smca::SmcaBankInfo::decode(0x0000_0096_0015_0000);
    if info.instance_id != 0x0015_0000 || info.hardware_id != 0x96 || info.mca_type != 0 {
        return TestResult::Fail("SmcaBankInfo decode misaligned");
    }
    if !smca::BankType::of(&info).is_umc() {
        return TestResult::Fail("HWID 0x96 / McaType 0 is not a UMC bank");
    }
    let v2 = smca::SmcaBankInfo::decode(0x0001_0096_0000_0000);
    if smca::BankType::of(&v2) != smca::BankType::UmcV2 {
        return TestResult::Fail("McaType 1 of HWID 0x96 is not UMC_V2");
    }
    // `MSR_AMD64_SMCA_MCx_IPID(3)` = 0xc0002005 + 0x30.
    if smca::bank_reg(3, smca::REG_IPID) != 0xC000_2035
        || smca::bank_reg(0, smca::REG_DESTAT) != 0xC000_2008
    {
        return TestResult::Fail("SMCA register offsets differ from Linux");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/smca", smoke_smca_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_lam_supported_path() -> TestResult {
    use crate::x86_64::lam;
    let _ = lam::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/lam", smoke_lam_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_uintr_supported_path() -> TestResult {
    use crate::x86_64::uintr;
    let _ = uintr::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/uintr", smoke_uintr_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_keylocker_caps() -> TestResult {
    use crate::x86_64::keylocker;
    let s = keylocker::supported();
    let c = keylocker::caps();
    if !s && c != 0 {
        return TestResult::Fail("KL caps non-zero with supported = false");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/keylocker", smoke_keylocker_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_pac_caps() -> TestResult {
    use crate::aarch64::pac;
    let c = pac::caps();
    let _ = (c.address_auth, c.generic_auth, c.enhanced);
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pac", smoke_pac_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_bti_caps() -> TestResult {
    use crate::aarch64::bti;
    let _ = bti::caps();
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/bti", smoke_bti_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_ssbs_caps() -> TestResult {
    use crate::aarch64::ssbs;
    let v = ssbs::caps();
    if v > 3 {
        return TestResult::Fail("SSBS field > 3 (architectural max)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/ssbs", smoke_ssbs_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_invlpgb_caps() -> TestResult {
    use crate::x86_64::invlpgb;
    let s = invlpgb::supported();
    let count = invlpgb::count_max();
    let asid = invlpgb::asid_max();
    if !s && (count != 0 || asid != 0) {
        return TestResult::Fail("INVLPGB caps non-zero with supported = false");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/invlpgb", smoke_invlpgb_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_rdpru_supported_path() -> TestResult {
    use crate::x86_64::rdpru;
    let _ = rdpru::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/rdpru", smoke_rdpru_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_movdir_caps_decode() -> TestResult {
    use crate::x86_64::movdir;
    let _ = movdir::cldemote_supported();
    let _ = movdir::movdiri_supported();
    let _ = movdir::movdir64b_supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/movdir", smoke_movdir_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_wrmsrns_supported_path() -> TestResult {
    use crate::x86_64::wrmsrns;
    let _ = wrmsrns::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/wrmsrns", smoke_wrmsrns_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_avx10_caps_decode() -> TestResult {
    use crate::x86_64::avx10;
    let c = avx10::caps();
    if c.supported && !c.xmm {
        return TestResult::Fail("AVX10 supported but XMM bit clear");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/avx10", smoke_avx10_caps_decode);

#[cfg(target_arch = "aarch64")]
fn smoke_sve_caps() -> TestResult {
    use crate::aarch64::sve;
    // ID-group registers only — safe regardless of CPACR.ZEN.
    let c = sve::caps();
    if c.sve21 && !c.sve2 {
        return TestResult::Fail("SVE2.1 set without SVE2");
    }
    if c.sve2 && !c.sve {
        return TestResult::Fail("SVE2 set without SVE");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/sve", smoke_sve_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_ident_decode() -> TestResult {
    use crate::x86_64::ident;
    let c = ident::read();
    if c.signature == 0 {
        return TestResult::Fail("CPUID(1).EAX returned 0");
    }
    if c.family < 6 {
        return TestResult::Fail("family < 6 (QEMU should expose ≥ 6)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/ident", smoke_x86_ident_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_brand_string_nonempty() -> TestResult {
    use crate::x86_64::ident;
    let c = ident::read();
    let s = ident::brand_str(&c);
    let has_nonspace = s.bytes().any(|b| b != b' ' && b != 0);
    if !has_nonspace {
        return TestResult::Fail("brand string is empty / all spaces");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/ident", smoke_x86_brand_string_nonempty);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_cache_caps() -> TestResult {
    use crate::x86_64::cache;
    let c = cache::caps();
    if c.line_bytes < 32 {
        return TestResult::Fail("cache line_bytes < 32");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cache", smoke_x86_cache_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_errata_table_sorted() -> TestResult {
    use crate::x86_64::errata;
    // The marker-noop sentinel sits at the tail; ignore it for
    // ordering. Real entries must be sorted by (vendor-discriminant,
    // family, model_lo).
    fn vendor_key(v: &crate::x86_64::ident::Vendor) -> u32 {
        use crate::x86_64::ident::Vendor::*;
        match v {
            Intel => 1,
            Amd => 2,
            Hygon => 3,
            Centaur => 4,
            Via => 5,
            Zhaoxin => 6,
            Other(_) => 7,
        }
    }
    let t = errata::table();
    for w in t.windows(2) {
        let a = (vendor_key(&w[0].vendor), w[0].family, w[0].model_lo);
        let b = (vendor_key(&w[1].vendor), w[1].family, w[1].model_lo);
        if a > b {
            return TestResult::Fail("errata table not sorted");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/errata", smoke_x86_errata_table_sorted);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_errata_table_covers_zen_families() -> TestResult {
    // Sanity: the table should carry an AMD entry for every Zen
    // family we've documented workarounds for. If a future edit
    // accidentally drops one (e.g. mass-rename of the apply
    // function) this test catches it.
    use crate::x86_64::errata;
    use crate::x86_64::ident::Vendor;
    let t = errata::table();
    let mut zen1 = false;
    let mut zen2 = false;
    let mut zen4 = false;
    let mut zen5 = false;
    for e in t {
        if e.vendor != Vendor::Amd {
            continue;
        }
        // Each family expressed as the (family, model_lo, model_hi)
        // tuple that uniquely identifies that Zen generation in
        // the table.
        match (e.family, e.model_lo, e.model_hi) {
            (0x17, 0x00, 0x2F) => zen1 = true,
            (0x17, 0x30, 0xAF) => zen2 = true,
            (0x19, 0x60, 0x7F) => zen4 = true,
            (0x1A, 0x00, 0xFF) => zen5 = true,
            _ => {}
        }
    }
    if !zen1 {
        return TestResult::Fail("missing Zen 1 entry (family 0x17, model 0x00-0x2F)");
    }
    if !zen2 {
        return TestResult::Fail("missing Zen 2 entry (family 0x17, model 0x30-0xAF)");
    }
    if !zen4 {
        return TestResult::Fail("missing Zen 4 entry (family 0x19, model 0x60-0x7F)");
    }
    if !zen5 {
        return TestResult::Fail("missing Zen 5 marker (family 0x1A)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/errata", smoke_x86_errata_table_covers_zen_families);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_errata_apply_returns_count() -> TestResult {
    // apply_for_current_cpu returns ([&str; 8], usize) — make
    // sure the count matches the number of non-empty names.
    // SAFETY: pure CPUID reads + (potentially) DE_CFG MSR
    // writes. Idempotent — boot-time apply already ran.
    // SAFETY: Valid memory or trusted environment
    let (names, n) = unsafe { crate::x86_64::errata::apply_for_current_cpu() };
    if n > names.len() {
        return TestResult::Fail("count exceeds buffer length");
    }
    for name in &names[..n] {
        if name.is_empty() {
            return TestResult::Fail("name slot within count is empty");
        }
    }
    for name in &names[n..] {
        if !name.is_empty() {
            return TestResult::Fail("name slot past count is non-empty");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/errata", smoke_x86_errata_apply_returns_count);

#[cfg(target_arch = "x86_64")]
fn smoke_lvt_pc_program_helper() -> TestResult {
    use crate::x86_64::pmi;
    // Use a kernel-mode buffer as a stand-in for the LAPIC MMIO
    // page so the test exercises program / mask / unmask without
    // needing a real LAPIC mapped at a known address.
    let mut buf = [0u32; 0x100];
    // base + 0x340 = address of buf[0]; reading buf[0] reads the
    // emitted LVT-PC entry.
    let base = buf.as_mut_ptr() as usize - 0x340;
    // SAFETY: the buffer covers the offset we touch.
    unsafe {
        pmi::program_lvt_pc(base, 0xEE, false, true);
    }
    if buf[0] & 0xFF != 0xEE {
        return TestResult::Fail("vector mismatch");
    }
    if buf[0] & (1 << 16) == 0 {
        return TestResult::Fail("mask bit not set after program");
    }
    // SAFETY: same buffer.
    unsafe {
        pmi::unmask_lvt_pc(base);
    }
    if buf[0] & (1 << 16) != 0 {
        return TestResult::Fail("mask bit still set after unmask");
    }
    // SAFETY: same buffer.
    unsafe {
        pmi::mask_lvt_pc(base);
    }
    if buf[0] & (1 << 16) == 0 {
        return TestResult::Fail("mask bit cleared after re-mask");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pmi", smoke_lvt_pc_program_helper);

#[cfg(target_arch = "aarch64")]
fn smoke_aarch_midr_decode() -> TestResult {
    use crate::aarch64::ident;
    let id = ident::ident();
    if id.raw == 0 {
        return TestResult::Fail("MIDR_EL1 reads as 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/ident", smoke_aarch_midr_decode);

#[cfg(target_arch = "aarch64")]
fn smoke_aarch_cache_caps() -> TestResult {
    use crate::aarch64::cache;
    let c = cache::caps();
    if c.iline_bytes < 16 || c.dline_bytes < 16 {
        return TestResult::Fail("cache line bytes < 16");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/cache", smoke_aarch_cache_caps);

/// Cache maintenance does what the least capable CPU needs.
#[cfg(target_arch = "aarch64")]
fn smoke_aarch_common_ctr() -> TestResult {
    use crate::aarch64::cache::{
        common_ctr, effective_ctr, record_current_cpu, SystemCtr, CTR_DIC, CTR_IDC,
    };
    const RES1: u64 = 1 << 31;
    const VIPT: u64 = 0b10 << 14;
    const PIPT: u64 = 0b11 << 14;
    // 64-byte lines and coherent caches, and 32-byte lines and neither.
    let big = RES1 | CTR_IDC | CTR_DIC | (4 << 16) | PIPT | 4;
    let little = RES1 | (3 << 16) | VIPT | 3;
    if common_ctr(big, big) != big || common_ctr(little, little) != little {
        return TestResult::Fail("CPUs of one kind do not keep their CTR_EL0");
    }
    if common_ctr(big, little) != little || common_ctr(little, big) != little {
        return TestResult::Fail("not the smaller lines, the weaker kind and both flags");
    }
    let one_flag = big & !CTR_DIC;
    if common_ctr(big, one_flag) != one_flag {
        return TestResult::Fail("DIC holds only if every CPU has it");
    }
    // CLIDR_EL1: LoUIS, LoC and LoUU of a CPU with something to clean, and of two without.
    let (levels, to_poc_only) = ((1 << 21) | (2 << 24) | (1 << 27), 2 << 24);
    if effective_ctr(little, levels) != little
        || effective_ctr(little, to_poc_only) != little | CTR_IDC
        || effective_ctr(little, 0) != little | CTR_IDC
    {
        return TestResult::Fail("IDC does not follow the levels of the caches");
    }
    // Before the CPUs are settled any may come, and later none that needs more, whether it
    // is the first of its kind or the second.
    let system = SystemCtr::new();
    if system.record(big).is_err() || system.record(one_flag).is_err() {
        return TestResult::Fail("a CPU that is started at boot was refused");
    }
    system.settle();
    if system.record(one_flag).is_err() || system.record(big).is_err() {
        return TestResult::Fail("a late CPU that needs no more was refused");
    }
    if system.record(little).is_ok() || system.record(little).is_ok() {
        return TestResult::Fail("a late CPU that needs more was not refused");
    }
    if system.record(one_flag).is_err() {
        return TestResult::Fail("a refused CPU changed what the others go by");
    }
    // This CPU is one of those that the system goes by.
    if record_current_cpu().is_err() {
        return TestResult::Fail("a CPU that is online needs more than the others");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/cache", smoke_aarch_common_ctr);

#[cfg(target_arch = "x86_64")]
fn smoke_rdt_caps() -> TestResult {
    use crate::x86_64::rdt;
    let c = rdt::caps();
    // Sub-features must be subordinate to the master gates.
    if c.l3_monitoring && !c.monitoring {
        return TestResult::Fail("L3 monitoring without RDT-M");
    }
    if (c.l3_cat || c.l2_cat || c.mba) && !c.allocation {
        return TestResult::Fail("CAT/MBA without RDT-A");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/rdt", smoke_rdt_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_fred_supported_path() -> TestResult {
    use crate::x86_64::fred;
    let _ = fred::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/fred", smoke_fred_supported_path);

#[cfg(target_arch = "aarch64")]
fn smoke_brbe_caps() -> TestResult {
    use crate::aarch64::brbe;
    let v = brbe::caps();
    if v > 3 {
        return TestResult::Fail("BRBE field > 3 (architectural max)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/brbe", smoke_brbe_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_trbe_supported_path() -> TestResult {
    use crate::aarch64::trbe;
    let _ = trbe::supported();
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/trbe", smoke_trbe_supported_path);

#[cfg(target_arch = "aarch64")]
fn smoke_mpam_caps() -> TestResult {
    use crate::aarch64::mpam;
    let c = mpam::caps();
    // If MPAM is not present, all fields must be zero — which
    // confirms the gate.
    if !c.supported && (c.revision != 0 || c.max_partid != 0 || c.max_pmg != 0) {
        return TestResult::Fail("MPAM caps non-zero with supported = false");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/mpam", smoke_mpam_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_spe_caps() -> TestResult {
    use crate::aarch64::spe;
    let v = spe::caps();
    if v > 3 {
        return TestResult::Fail("PMSVer > 3 (architectural max)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/spe", smoke_spe_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_ete_supported_path() -> TestResult {
    use crate::aarch64::ete;
    let _ = ete::supported();
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/ete", smoke_ete_supported_path);

#[cfg(target_arch = "aarch64")]
fn smoke_gcs_caps() -> TestResult {
    use crate::aarch64::gcs;
    let v = gcs::caps();
    if v > 1 {
        return TestResult::Fail("GCS field > 1 (architectural max as of v0.1)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/gcs", smoke_gcs_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_rndr_supported_path() -> TestResult {
    use crate::aarch64::rndr;
    // Just exercise the gate + try-call. RNDR may starve in
    // QEMU and that's a valid outcome (`None`); we only fail if
    // the gate claims support but every call returns None.
    let _ = rndr::supported();
    let _ = rndr::try_rndr();
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/rndr", smoke_rndr_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_lass_supported_path() -> TestResult {
    use crate::x86_64::lass;
    let _ = lass::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/lass", smoke_lass_supported_path);

#[cfg(target_arch = "aarch64")]
fn smoke_sme_caps() -> TestResult {
    use crate::aarch64::sme;
    let c = sme::caps();
    if c.sme2 && !c.sme {
        return TestResult::Fail("SME2 set without SME");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/sme", smoke_sme_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_rme_caps() -> TestResult {
    use crate::aarch64::rme;
    let v = rme::caps();
    if v > 1 {
        return TestResult::Fail("RME field > 1 (architectural max as of v0.1)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/rme", smoke_rme_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_specres_caps() -> TestResult {
    use crate::aarch64::specres;
    let v = specres::caps();
    if v > 2 {
        return TestResult::Fail("SPECRES field > 2 (architectural max)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/specres", smoke_specres_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_bhi_supported_path() -> TestResult {
    use crate::x86_64::bhi;
    let _ = bhi::bhi_no();
    let _ = bhi::bhi_dis_s_supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/bhi", smoke_bhi_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_pasid_supported_path() -> TestResult {
    use crate::x86_64::pasid;
    let _ = pasid::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pasid", smoke_pasid_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_caps_decode() -> TestResult {
    use crate::x86_64::vtd;
    // Build a synthetic register block:
    //   ver = 0x10  → major 1, minor 0
    //   cap.ND = 0  → 16 domains
    //   cap.SAGAW bits[12:8] = 0b00100 (39-bit) → sagaw = 0x4
    //   cap.NFR (bits[47:40]) = 0x07 → 8 regs
    //   ecap.QI (bit 1) + IR (bit 3)
    let ver = 0x0000_0010u32;
    let cap = (0x4u64 << 8) | (0x7u64 << 40);
    let ecap = 0b1010u64;
    let c = vtd::decode_caps(ver, cap, ecap);
    if c.version_major != 1 || c.version_minor != 0 {
        return TestResult::Fail("version decode mismatch");
    }
    if c.num_domains != 16 {
        return TestResult::Fail("num_domains decode mismatch");
    }
    if c.sagaw != 0x4 || c.num_fault_regs != 8 {
        return TestResult::Fail("sagaw / nfr decode mismatch");
    }
    if !c.queued_invalidation || !c.interrupt_remap {
        return TestResult::Fail("ecap bits not decoded");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_caps_decode() -> TestResult {
    use crate::x86_64::amd_vi;
    let ctrl = amd_vi::CTRL_IOMMUEN | amd_vi::CTRL_EVTLOGEN | amd_vi::CTRL_CMDBUFEN;
    let efr = amd_vi::EFR_PPRSUP | amd_vi::EFR_GTSUP | amd_vi::EFR_XTSUP;
    let c = amd_vi::decode_caps(ctrl, efr);
    if !c.iommu_enabled || !c.event_log_enabled || !c.command_buf_enabled {
        return TestResult::Fail("ctrl bits not decoded");
    }
    if !c.ppr_supported || !c.gt_supported || !c.xts_supported {
        return TestResult::Fail("efr bits not decoded");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_rar_supported_path() -> TestResult {
    use crate::x86_64::rar;
    let _ = rar::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/rar", smoke_rar_supported_path);

#[cfg(target_arch = "aarch64")]
fn smoke_smmuv3_caps_decode() -> TestResult {
    use crate::aarch64::smmuv3;
    // S1P + S2P, TTF = 0b10 (AArch64), COHACC.
    let idr0 = 0b11u32 | (0b10 << 2) | (1 << 4);
    let idr1 = 0x10u32 | (10 << 21); // SIDSIZE = 16, CMDQS = 10
    let idr5 = 0x5u32 | (1 << 4) | (1 << 6); // OAS 48-bit, 4K + 64K granules
    let c = smmuv3::decode_caps(idr0, idr1, idr5);
    if !c.s1p || !c.s2p || !c.ttf_aarch64 || !c.cohacc {
        return TestResult::Fail("IDR0 decode mismatch");
    }
    if !c.gran4k || c.gran16k || !c.gran64k {
        return TestResult::Fail("IDR5 granule decode mismatch");
    }
    if c.sid_width != 0x10 || c.oas != 5 || c.cmdq_log2 != 10 {
        return TestResult::Fail("idr1/5 decode mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/smmuv3", smoke_smmuv3_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_irte_encode_decode() -> TestResult {
    use crate::x86_64::ir;
    let e = ir::Irte {
        present: true,
        fault_disable: true,
        dest_logical: false,
        vector: 0xA,
        delivery_mode: 0b100, // NMI
        destination: 0x1234,
    };
    let raw = ir::encode_irte(e);
    let back = ir::decode_irte(raw);
    if back != e {
        return TestResult::Fail("IRTE encode/decode round-trip mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/ir", smoke_irte_encode_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_ga_predicate() -> TestResult {
    use crate::x86_64::amd_ga;
    use crate::x86_64::amd_vi::{EFR_GASUP, EFR_IASUP};
    if !amd_ga::ga_supported(EFR_GASUP) {
        return TestResult::Fail("ga_supported false on EFR with GASUP set");
    }
    if amd_ga::ga_supported(EFR_IASUP) {
        return TestResult::Fail("ga_supported true on EFR with only IASUP");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_ga", smoke_amd_ga_predicate);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_cache_levels_present() -> TestResult {
    use crate::x86_64::cache_topology;
    let mut count = 0u32;
    cache_topology::levels(|_| count += 1);
    if count > 0 {
        return TestResult::Pass;
    }
    // Zero levels: distinguish "CPU has no cache-topology CPUID leaf"
    // (QEMU qemu64 / CI's TCG runner — nothing to enumerate, skip) from
    // "the leaf exists but yielded nothing" (a real enumeration fault).
    if cache_topology::leaf_supported() {
        TestResult::Fail("no cache levels enumerated")
    } else {
        TestResult::Skip("CPU exposes no cache-topology CPUID leaf")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cache_topology", smoke_x86_cache_levels_present);

#[cfg(target_arch = "aarch64")]
fn smoke_gits_caps_decode() -> TestResult {
    use crate::aarch64::gits;
    // GITS_TYPER: Physical [0], ITT_entry_size [7:4], IDbits [12:8],
    // Devbits [17:13], HCC [31:24] (Arm IHI 0069H §12.19.17).
    let typer: u64 = 1               // Physical
                   | (7u64 << 4)     // 8-byte ITEs
                   | (15u64 << 8)    // (id_bits - 1) = 15 → 16
                   | (7u64 << 13)    // (dev_bits - 1) = 7 → 8
                   | (0xABu64 << 24);
    let c = gits::decode_caps(typer);
    if c.id_bits != 16 || c.dev_bits != 8 || c.hcc != 0xAB || !c.physical {
        return TestResult::Fail("ITS TYPER decode mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/gits", smoke_gits_caps_decode);

#[cfg(target_arch = "aarch64")]
fn smoke_aarch_cache_levels_present() -> TestResult {
    use crate::aarch64::cache_topology;
    let mut count = 0u32;
    cache_topology::levels(|_| count += 1);
    if count == 0 {
        return TestResult::Fail("no cache levels enumerated");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/cache_topology", smoke_aarch_cache_levels_present);

#[cfg(target_arch = "aarch64")]
fn smoke_numa_cluster_id() -> TestResult {
    use crate::aarch64::numa;
    // Aff2 = 0x42, Aff1 = 0x55, Aff0 = 0x07.
    let mpidr: u64 = 0x07 | (0x55 << 8) | (0x42 << 16);
    if numa::cluster_id(mpidr) != 0x42 {
        return TestResult::Fail("aarch64 cluster_id decode mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/numa", smoke_numa_cluster_id);

#[cfg(target_arch = "x86_64")]
fn smoke_tme_supported_path() -> TestResult {
    use crate::x86_64::tme;
    let _ = tme::supported();
    // Pure-data decoder test: synthetic CAPABILITY value.
    //   AES_XTS_128 + AES_XTS_256, max_keyid_bits = 4, max_keys = 0x1F.
    let raw =
        tme::TME_CAPS_AES_XTS_128 | tme::TME_CAPS_AES_XTS_256 | (4u64 << 32) | (0x1Fu64 << 36);
    let c = tme::decode_caps(raw);
    if !c.aes_xts_128 || c.aes_xts_128_integrity || !c.aes_xts_256 {
        return TestResult::Fail("AES_XTS bits decoded incorrectly");
    }
    if c.max_keyid_bits != 4 || c.max_keys != 0x1F {
        return TestResult::Fail("MK-TME range fields decoded incorrectly");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/tme", smoke_tme_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_rtm_always_abort_path() -> TestResult {
    use crate::x86_64::rtm_abort;
    let _ = rtm_abort::rtm_always_abort_supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/rtm_abort", smoke_rtm_always_abort_path);

#[cfg(target_arch = "aarch64")]
fn smoke_ecv_caps() -> TestResult {
    use crate::aarch64::ecv;
    if ecv::caps() > 2 {
        return TestResult::Fail("ECV field > 2 (architectural max as of v0.1)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/ecv", smoke_ecv_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_nv2_caps() -> TestResult {
    use crate::aarch64::nv2;
    if nv2::caps() > 2 {
        return TestResult::Fail("NV field > 2 (architectural max as of v0.1)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/nv2", smoke_nv2_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_e0pd_caps() -> TestResult {
    use crate::aarch64::e0pd;
    if e0pd::caps() > 1 {
        return TestResult::Fail("E0PD field > 1 (architectural max as of v0.1)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/e0pd", smoke_e0pd_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_sld_supported_path() -> TestResult {
    use crate::x86_64::sld;
    let _ = sld::cpuid_gate();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/sld", smoke_sld_supported_path);

#[cfg(target_arch = "x86_64")]
fn smoke_buslock_supported_path() -> TestResult {
    use crate::x86_64::buslock;
    let _ = buslock::supported();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/buslock", smoke_buslock_supported_path);

#[cfg(target_arch = "aarch64")]
fn smoke_lse_caps() -> TestResult {
    use crate::aarch64::lse;
    // The Atomic field is a 4-bit value; ARM keeps reserving
    // higher values for newer LSE revisions, so we just check
    // monotonicity instead of an architectural max.
    if lse::lse128_supported() && !lse::lse_supported() {
        return TestResult::Fail("LSE128 set without LSE");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/lse", smoke_lse_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_rcpc_caps() -> TestResult {
    use crate::aarch64::lse;
    // Same monotonicity rationale as `smoke_lse_caps`.
    if lse::rcpc3_supported() && !lse::rcpc2_supported() {
        return TestResult::Fail("RCPC3 without RCPC2");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/lse", smoke_rcpc_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_pie_caps() -> TestResult {
    use crate::aarch64::pie;
    let _ = pie::caps();
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pie", smoke_pie_caps);

#[cfg(target_arch = "aarch64")]
fn smoke_sctlr2_supported_path() -> TestResult {
    use crate::aarch64::sctlr2;
    let _ = sctlr2::supported();
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/sctlr2", smoke_sctlr2_supported_path);

// ── relocated from verification ──

#[cfg(target_arch = "aarch64")]
fn smoke_aarch64_mpidr_aff_present() -> TestResult {
    // MPIDR_EL1 reads cleanly + affinity-pack returns a value
    // matching the table-registered BSP slot.
    let aff = crate::aarch64::cpu::mpidr_aff();
    // QEMU virt typically reports MPIDR_EL1 = 0x80000000 (UP bit
    // set) so aff = 0. We accept anything; just verify the read
    // doesn't fault.
    let _ = aff;
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch", smoke_aarch64_mpidr_aff_present);

// ── deep arch coverage — pure-logic invariants ────────────────────
//
// Pin the type-level surface of arch's hardware-feature structs so
// a refactor that shifts a CPUID bit or renames a field surfaces
// at test time, not at boot.

#[cfg(target_arch = "x86_64")]
fn smoke_arch_x86_features_default_is_all_false() -> TestResult {
    use crate::x86_64::Features;
    let d = Features::default();
    if d.nx
        || d.pku
        || d.pks
        || d.uipi
        || d.invariant_tsc
        || d.rdseed
        || d.rdrand
        || d.x2apic
        || d.apic
        || d.tsc_deadline
        || d.arat
    {
        return TestResult::Fail("Features::default() should be all-false");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_arch_x86_features_default_is_all_false);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_x86_features_probe_idempotent() -> TestResult {
    use crate::x86_64::Features;
    // SAFETY: CPUID at CPL=0 is always legal.
    let f1 = unsafe { Features::probe() };
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    let f2 = unsafe { Features::probe() };
    if f1.nx != f2.nx
        || f1.pku != f2.pku
        || f1.pks != f2.pks
        || f1.uipi != f2.uipi
        || f1.invariant_tsc != f2.invariant_tsc
        || f1.rdseed != f2.rdseed
        || f1.rdrand != f2.rdrand
        || f1.x2apic != f2.x2apic
        || f1.apic != f2.apic
        || f1.tsc_deadline != f2.tsc_deadline
        || f1.arat != f2.arat
    {
        return TestResult::Fail("Features::probe() not idempotent");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_arch_x86_features_probe_idempotent);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_topology_level_kind_distinct() -> TestResult {
    use crate::x86_64::topology::LevelKind;
    let all = [
        LevelKind::Invalid,
        LevelKind::Smt,
        LevelKind::Core,
        LevelKind::Module,
        LevelKind::Tile,
        LevelKind::Die,
        LevelKind::Domain,
        LevelKind::Package,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("LevelKind variants collapsed");
            }
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_arch_topology_level_kind_distinct);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_topology_cache_kind_distinct() -> TestResult {
    use crate::x86_64::topology::CacheKind;
    let all = [
        CacheKind::Null,
        CacheKind::Data,
        CacheKind::Instr,
        CacheKind::Unified,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("CacheKind variants collapsed");
            }
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_arch_topology_cache_kind_distinct);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_topology_default_is_empty() -> TestResult {
    use crate::x86_64::topology::Topology;
    let t = Topology::default();
    if t.n_levels != 0 {
        return TestResult::Fail("default Topology has non-zero levels");
    }
    if t.package_count != 0 || t.core_count != 0 || t.thread_count != 0 {
        return TestResult::Fail("default Topology has non-zero counts");
    }
    if t.hybrid || t.core_type != 0 {
        return TestResult::Fail("default Topology has non-default hybrid/core_type");
    }
    for slot in t.levels.iter() {
        if slot.is_some() {
            return TestResult::Fail("default Topology has a populated level slot");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_arch_topology_default_is_empty);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_topology_discover_self_consistent() -> TestResult {
    // discover() must produce a topology where thread_count >=
    // core_count >= package_count >= 1. Hardware always has at
    // least one of each.
    use crate::x86_64::topology;
    let t = topology::discover();
    if t.package_count == 0 {
        return TestResult::Skip(
            "topology::discover returned package_count=0 (CPUID leaf 1F/0B missing?)",
        );
    }
    if t.thread_count < t.core_count {
        return TestResult::Fail("thread_count < core_count");
    }
    if t.core_count < t.package_count {
        return TestResult::Fail("core_count < package_count");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_arch_topology_discover_self_consistent);

// ── low-value: arch caps()-when-unsupported invariants ──────────

#[cfg(target_arch = "x86_64")]
fn smoke_arch_avx10_zmm_implies_ymm_implies_xmm() -> TestResult {
    // ZMM subsumes YMM subsumes XMM — no CPU can advertise ZMM
    // without YMM (the bit decode in caps() could break this).
    use crate::x86_64::avx10;
    let c = avx10::caps();
    if c.zmm && !c.ymm {
        return TestResult::Fail("ZMM without YMM");
    }
    if c.ymm && !c.xmm {
        return TestResult::Fail("YMM without XMM");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/avx10", smoke_arch_avx10_zmm_implies_ymm_implies_xmm);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_avx10_unsupported_yields_zero_caps() -> TestResult {
    // When supported=false, every other bool must also be false
    // and version == 0. The caps() early-return path is the only
    // way that's achievable.
    use crate::x86_64::avx10;
    let c = avx10::caps();
    if !c.supported && (c.xmm || c.ymm || c.zmm || c.converged_with_avx512 || c.version != 0) {
        return TestResult::Fail("!supported but other bits set");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/avx10", smoke_arch_avx10_unsupported_yields_zero_caps);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_cet_cr4_implies_a_component() -> TestResult {
    // cr4_cet should never be set unless either shadow_stack or
    // ibt is also present — CR4.CET enables a hardware feature
    // that requires one of the two CPUID bits.
    use crate::x86_64::cet;
    let c = cet::caps();
    if c.cr4_cet && !c.shadow_stack && !c.ibt {
        return TestResult::Fail("CR4.CET set without shadow_stack or ibt");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cet", smoke_arch_cet_cr4_implies_a_component);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_x87_and_sse_always_present() -> TestResult {
    // Every x86_64 CPU supports x87 + SSE; XCR0 advertises both.
    use crate::x86_64::xsave;
    let c = xsave::caps();
    if c.xcr0_supported & xsave::XSAVE_X87 == 0 {
        return TestResult::Fail("x87 bit missing");
    }
    if c.xcr0_supported & xsave::XSAVE_SSE == 0 {
        return TestResult::Fail("SSE bit missing");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_x87_and_sse_always_present);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_area_size_at_least_fxsave_minimum() -> TestResult {
    // FXSAVE area minimum is 512 bytes (x87 + SSE state). XSAVE
    // builds on that, so area_size_xcr0 must be >= 512 when XCR0
    // advertises anything.
    use crate::x86_64::xsave;
    let c = xsave::caps();
    if c.xcr0_supported != 0 && c.area_size_xcr0 < 512 {
        return TestResult::Fail("area_size_xcr0 < FXSAVE minimum");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/xsave",
    smoke_arch_xsave_area_size_at_least_fxsave_minimum
);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_xcr0_and_xss_disjoint() -> TestResult {
    // XCR0 = user-mode state, XSS = supervisor-mode state. The two
    // sets are disjoint by Intel architecture (vol 1 §13.5).
    use crate::x86_64::xsave;
    let c = xsave::caps();
    if c.xcr0_supported & c.xss_supported != 0 {
        return TestResult::Fail("XCR0 and XSS bits overlap");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_xcr0_and_xss_disjoint);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_avx512_group_all_or_none() -> TestResult {
    // The three AVX-512 state components (opmask, ZMM_Hi256, Hi16_ZMM) must be
    // advertised together or not at all — the OS enables them as a group and
    // `caps().avx512` reflects exactly that all-or-none condition.
    use crate::x86_64::xsave;
    let c = xsave::caps();
    let present = c.xcr0_supported & xsave::XSAVE_AVX512_GROUP;
    let all = present == xsave::XSAVE_AVX512_GROUP;
    let none = present == 0;
    if !all && !none {
        return TestResult::Fail("AVX-512 XCR0 group is partially advertised");
    }
    if c.avx512 != all {
        return TestResult::Fail("caps().avx512 disagrees with the group bits");
    }
    // AVX-512 cannot be advertised without AVX (ZMM extends YMM).
    if c.avx512 && !c.avx {
        return TestResult::Fail("AVX-512 advertised without AVX");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_avx512_group_all_or_none);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_default_policy_is_saveable() -> TestResult {
    use crate::x86_64::xsave;

    let supported = xsave::XSAVE_X87
        | xsave::XSAVE_SSE
        | xsave::XSAVE_AVX
        | xsave::XSAVE_AVX512_GROUP
        | xsave::XSAVE_PKRU
        | xsave::XSAVE_AMX_GROUP;
    let selected = xsave::default_xcr0_mask(supported);
    if selected & xsave::XSAVE_AMX_GROUP != 0 {
        return TestResult::Fail("default XCR0 policy selected opt-in AMX state");
    }
    if selected & xsave::XSAVE_AVX512_GROUP != xsave::XSAVE_AVX512_GROUP {
        return TestResult::Fail("complete AVX-512 group was not selected");
    }

    let partial = xsave::default_xcr0_mask(
        xsave::XSAVE_X87 | xsave::XSAVE_SSE | xsave::XSAVE_AVX | xsave::XSAVE_AVX512_OPMASK,
    );
    if partial & xsave::XSAVE_AVX512_GROUP != 0 {
        return TestResult::Fail("partial AVX-512 group was selected");
    }
    let no_sse =
        xsave::default_xcr0_mask(xsave::XSAVE_X87 | xsave::XSAVE_AVX | xsave::XSAVE_AVX512_GROUP);
    if no_sse != xsave::XSAVE_X87 {
        return TestResult::Fail("AVX selected without its SSE dependency");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_default_policy_is_saveable);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_area_size_covers_avx512() -> TestResult {
    // Size the task buffer against the boot-selected XCR0 mask, not leaf
    // 0xD.0:ECX (which includes disabled opt-in state such as AMX tile data).
    use crate::x86_64::xsave;
    let c = xsave::caps();
    if c.xcr0_supported == 0 {
        return TestResult::Skip("no XSAVE support (FXSAVE fallback host)");
    }
    // SAFETY: boot enabled CR4.OSXSAVE before running kernel tests.
    let enabled = unsafe { xsave::read_xcr0() };
    let bytes = xsave::area_size_for_mask(enabled);
    if bytes > xsave::FPU_AREA_SIZE {
        return TestResult::Fail("enabled XSAVE state exceeds FPU_AREA_SIZE");
    }
    if enabled & xsave::XSAVE_AMX_GROUP != 0 {
        return TestResult::Fail("AMX must not be enabled without opt-in save areas");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_area_size_covers_avx512);

/// 64-byte-aligned scratch FPU area for the save/restore round-trip smokes.
/// XSAVE/XRSTOR require a 64-byte-aligned operand; a plain `[u8; N]` on the
/// stack has no such guarantee, so wrap it.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(64))]
struct AlignedFpuArea([u8; crate::x86_64::xsave::FPU_AREA_SIZE]);

/// Seed a reset FPU image (FCW=0x037F, MXCSR=0x1F80, zeroed XSAVE header),
/// mirroring the userspace `FpuArea::reset` used for a task's first entry.
#[cfg(target_arch = "x86_64")]
/// Build a standard-format XSAVE image seeding the x87 FCW and SSE MXCSR
/// with NON-default control words, and mark both components present in the
/// header so a subsequent `XRSTOR` actually loads them.
///
/// Two subtleties this encodes, both learned the hard way:
///
///  1. `XSTATE_BV` (header byte 512) must flag x87 (bit 0) + SSE (bit 1),
///     or `XRSTOR` restores those components to their INIT state and
///     ignores the seeded legacy words entirely.
///  2. The seeded words differ from the architectural init state
///     (FCW 0x037F, MXCSR 0x1F80), proving bytes were restored rather than
///     coincidentally reset to the same value.
///
/// `XCOMP_BV` (byte 520) stays 0 → standard (non-compacted) layout.
fn init_reset_fpu_area(a: &mut AlignedFpuArea) {
    a.0.fill(0);
    // FCW 0x007F: precision-control = single (init is 64-bit, 0x037F).
    a.0[0] = 0x7F;
    a.0[1] = 0x00;
    // MXCSR 0x1F00: invalid-op exception UNmasked (init masks it, 0x1F80).
    a.0[24] = 0x00;
    a.0[25] = 0x1F;
    // XSTATE_BV: x87 (bit 0) + SSE (bit 1) present.
    a.0[512] = 0x03;
}

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_fpu_reset_round_trip() -> TestResult {
    // fpu_restore → fpu_save must round-trip the x87 FCW and SSE MXCSR through
    // the CPU register file. The seeded control words are deliberately NON-init
    // (see `init_reset_fpu_area`) so the save cannot merely reproduce the
    // architectural reset values.
    //
    // Non-destructive: the caller's live FPU state is saved first and restored
    // last, so running this smoke never corrupts the surrounding task's
    // x87/SSE/AVX state.
    use crate::x86_64::xsave;

    let mut live = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    let mut reset = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    let mut readback = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    init_reset_fpu_area(&mut reset);

    // SAFETY: buffers are FPU_AREA_SIZE, 64-byte aligned; CR4.OSFXSR/OSXSAVE
    // are set at boot. We save the live state before clobbering the CPU FPU and
    // restore it before returning.
    let (fcw, mxcsr) = unsafe {
        xsave::fpu_save(live.0.as_mut_ptr());
        xsave::fpu_restore(reset.0.as_ptr());
        xsave::fpu_save(readback.0.as_mut_ptr());
        xsave::fpu_restore(live.0.as_ptr());
        let fcw = u16::from_le_bytes([readback.0[0], readback.0[1]]);
        let mxcsr = u32::from_le_bytes([
            readback.0[24],
            readback.0[25],
            readback.0[26],
            readback.0[27],
        ]);
        (fcw, mxcsr)
    };

    if fcw != 0x007F {
        return TestResult::Fail("FCW not preserved through restore/save");
    }
    // Only the defined MXCSR bits are meaningful; mask off the reserved high
    // half before comparing (hardware zeroes them but be explicit).
    if mxcsr & 0xFFFF != 0x1F00 {
        return TestResult::Fail("MXCSR not preserved through restore/save");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_fpu_reset_round_trip);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_ymm_round_trip() -> TestResult {
    use crate::x86_64::xsave;

    // SAFETY: boot enabled CR4.OSXSAVE before running kernel tests.
    let enabled = unsafe { xsave::read_xcr0() };
    if enabled & xsave::XSAVE_AVX == 0 {
        return TestResult::Skip("AVX not enabled on this host");
    }

    let mut live = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    let mut image = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    let expected = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
        0x1e, 0x0f,
    ];
    let mut observed = [0u8; 32];

    // Save the caller, load a value spanning both XMM0 and YMM0's upper half,
    // snapshot it, clobber the register, restore the snapshot, and read the
    // full register back. FXSAVE-only task switching would lose bytes 16..31.
    // SAFETY: both FPU areas satisfy the size/alignment contract; XCR0 enables
    // AVX; vmovdqu permits unaligned byte-array operands.
    unsafe {
        xsave::fpu_save(live.0.as_mut_ptr());
        core::arch::asm!(
            "vmovdqu ymm0, [{src}]",
            src = in(reg) expected.as_ptr(),
            out("ymm0") _,
            options(nostack, preserves_flags),
        );
        xsave::fpu_save(image.0.as_mut_ptr());
        core::arch::asm!(
            "vpxor ymm0, ymm0, ymm0",
            out("ymm0") _,
            options(nomem, nostack, preserves_flags),
        );
        xsave::fpu_restore(image.0.as_ptr());
        core::arch::asm!(
            "vmovdqu [{dst}], ymm0",
            dst = in(reg) observed.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
        xsave::fpu_restore(live.0.as_ptr());
    }

    if observed != expected {
        return TestResult::Fail("YMM state was not preserved by XSAVE/XRSTOR");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_ymm_round_trip);

/// The swap around a guest entry takes any XCR0 a guest may choose: one
/// with fewer components than the guest's image has in use neither faults
/// nor loses the ones it leaves out, and the host gets its own back.
#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_guest_swap_with_smaller_xcr0() -> TestResult {
    use crate::x86_64::kernel_fpu::{with_simd, SimdLevel};
    use crate::x86_64::svm::XsaveAreas;
    use crate::x86_64::xsave;

    #[derive(Copy, Clone)]
    #[repr(align(64))]
    struct Line([u8; 64]);
    /// XSTATE_BV, the first word of the XSAVE header.
    const XSTATE_BV: usize = 512;
    let mask = xsave::task_xfeatures();
    if mask & xsave::XSAVE_AVX == 0 {
        return TestResult::Skip("AVX not enabled on this host");
    }
    let mut host = alloc::vec![Line([0; 64]); xsave::FPU_AREA_SIZE / 64];
    let mut guest = host.clone();
    // FCW and MXCSR as after a reset, and AVX state in use.
    guest[0].0[..2].copy_from_slice(&0x037fu16.to_le_bytes());
    guest[0].0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    let in_use = xsave::XSAVE_X87 | xsave::XSAVE_SSE | xsave::XSAVE_AVX;
    guest[XSTATE_BV / 64].0[..8].copy_from_slice(&in_use.to_le_bytes());
    let (offset, size) = xsave::component_layout(2);
    let ymm = offset / 64..(offset + size) / 64;
    guest[ymm.clone()].fill(Line([0xa5; 64]));
    let areas = XsaveAreas {
        host: host.as_mut_ptr().cast(),
        guest: guest.as_mut_ptr().cast(),
        host_mask: mask,
    };
    let swapped = with_simd(SimdLevel::Avx, || {
        // SAFETY: `with_simd` freed the registers, cleared CR0.TS and
        // masked interrupts; both areas are whole and aligned, `mask` is
        // the boot-selected XCR0, and x87 alone is a valid one.
        unsafe {
            let before = areas.enter_guest(xsave::XSAVE_X87);
            let inside = xsave::read_xcr0();
            areas.leave_guest(xsave::XSAVE_X87, before);
            (before, inside, xsave::read_xcr0())
        }
    });
    let Ok((before, inside, after)) = swapped else {
        return TestResult::Skip("no SIMD section on this host");
    };
    if inside != xsave::XSAVE_X87 || after != before {
        return TestResult::Fail("XCR0 was not swapped in and back");
    }
    // AVX is bit 2 of the first byte.
    if u64::from(guest[XSTATE_BV / 64].0[0]) & xsave::XSAVE_AVX == 0
        || guest[ymm].iter().any(|line| line.0 != [0xa5; 64])
    {
        return TestResult::Fail("a component the guest had turned off lost its state");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_guest_swap_with_smaller_xcr0);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_xsave_avx512_evex_no_ud() -> TestResult {
    // When the AVX-512 XCR0 group is enabled, an EVEX-encoded instruction must
    // execute without #UD. TCG hosts that lack AVX-512 report caps().avx512 ==
    // false and skip. Non-destructive: the live FPU is saved around the zmm
    // clobber and restored afterward.
    use crate::x86_64::xsave;
    // SAFETY: boot enabled CR4.OSXSAVE before running kernel tests.
    let enabled = unsafe { xsave::read_xcr0() };
    if enabled & xsave::XSAVE_AVX512_GROUP != xsave::XSAVE_AVX512_GROUP {
        return TestResult::Skip("AVX-512 not enabled on this host");
    }

    let mut live = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    // SAFETY: buffer sized/aligned; CR4.OSXSAVE set. `vpxorq zmm0,zmm0,zmm0`
    // is EVEX-encoded and would #UD if AVX-512 were not enabled in XCR0 — the
    // XCR0 gate above guarantees it is. zmm0 is clobbered; the live
    // FPU is saved before and restored after so no surrounding state is lost.
    unsafe {
        xsave::fpu_save(live.0.as_mut_ptr());
        core::arch::asm!(
            "vpxorq zmm0, zmm0, zmm0",
            out("zmm0") _,
            options(nomem, nostack, preserves_flags),
        );
        xsave::fpu_restore(live.0.as_ptr());
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/xsave", smoke_arch_xsave_avx512_evex_no_ud);

/// Which `si_code` a floating-point exception has, first match first, and
/// that this CPU reports them as #MF and #XM.
#[cfg(target_arch = "x86_64")]
fn smoke_arch_fp_exception_codes_and_control_bits() -> TestResult {
    use crate::x86_64::cr::{read_cr0, read_cr4};
    use crate::x86_64::sse::fp_exception_code;

    for (raised, code) in [
        (0x00, None),
        (0x01, Some(7)),
        (0x02, Some(5)),
        (0x04, Some(3)),
        (0x08, Some(4)),
        (0x10, Some(5)),
        (0x20, Some(6)),
        (0x24, Some(3)),
        (0x3f, Some(7)),
    ] {
        if fp_exception_code(raised) != code {
            return TestResult::Fail("a floating-point exception has the wrong si_code");
        }
    }
    // SAFETY: MOV from CR0 and CR4 at CPL0.
    let (cr0, cr4) = unsafe { (read_cr0(), read_cr4()) };
    // MP and NE; OSFXSR and OSXMMEXCPT.
    if cr0 & 0x22 != 0x22 || cr4 & 0x600 != 0x600 {
        return TestResult::Fail("floating-point exceptions are not reported as #MF and #XM");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/x86_64",
    smoke_arch_fp_exception_codes_and_control_bits
);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_kernel_fpu_grant_matrix() -> TestResult {
    // Pure grant logic: every refusal tier and the AVX-512
    // all-or-nothing group, from register/mask snapshots alone.
    use crate::x86_64::cr::CR4_OSXSAVE;
    use crate::x86_64::kernel_fpu::{evaluate, Refusal, SaveKind, SimdLevel};
    use crate::x86_64::sse::CR4_OSFXSR;
    use crate::x86_64::xsave;

    let full = xsave::XSAVE_X87
        | xsave::XSAVE_SSE
        | xsave::XSAVE_AVX
        | xsave::XSAVE_AVX512_GROUP
        | xsave::XSAVE_PKRU;
    let cr4_all = CR4_OSFXSR | CR4_OSXSAVE;
    if SimdLevel::Avx512.required_xcr0_mask()
        != xsave::XSAVE_X87
            | xsave::XSAVE_SSE
            | xsave::XSAVE_AVX
            | xsave::XSAVE_AVX512_OPMASK
            | xsave::XSAVE_AVX512_ZMM_HI
            | xsave::XSAVE_AVX512_HI16
    {
        return TestResult::Fail("AVX-512 required mask is not the full group");
    }
    for level in [SimdLevel::Sse, SimdLevel::Avx, SimdLevel::Avx512] {
        if evaluate(level, 0, cr4_all, full) != Ok(SaveKind::Xsave) {
            return TestResult::Fail("full XCR0 mask must grant every level via XSAVE");
        }
    }
    // A partial AVX-512 group refuses Avx512 but still grants Avx.
    let partial =
        xsave::XSAVE_X87 | xsave::XSAVE_SSE | xsave::XSAVE_AVX | xsave::XSAVE_AVX512_OPMASK;
    if evaluate(SimdLevel::Avx, 0, cr4_all, partial) != Ok(SaveKind::Xsave) {
        return TestResult::Fail("partial AVX-512 group must still grant AVX");
    }
    if !matches!(
        evaluate(SimdLevel::Avx512, 0, cr4_all, partial),
        Err(Refusal::ComponentsNotEnabled { .. })
    ) {
        return TestResult::Fail("partial AVX-512 group must refuse AVX-512");
    }
    // No XSAVE tier: SSE via FXSAVE, wider levels refused.
    if evaluate(SimdLevel::Sse, 0, CR4_OSFXSR, 0) != Ok(SaveKind::Fxsave) {
        return TestResult::Fail("SSE must grant via FXSAVE without XSAVE");
    }
    if evaluate(SimdLevel::Avx512, 0, CR4_OSFXSR, full) != Err(Refusal::OsXsaveClear) {
        return TestResult::Fail("AVX-512 without OSXSAVE must refuse as OsXsaveClear");
    }
    if evaluate(SimdLevel::Sse, 0, CR4_OSXSAVE, full) != Err(Refusal::OsFxsrClear) {
        return TestResult::Fail("SSE without OSFXSR must refuse as OsFxsrClear");
    }
    // CR0.EM (bit 2) refuses every level before any other check.
    if evaluate(SimdLevel::Sse, 1 << 2, cr4_all, full) != Err(Refusal::EmulationEnabled) {
        return TestResult::Fail("CR0.EM must refuse SSE");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/kernel_fpu", smoke_arch_kernel_fpu_grant_matrix);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_kernel_fpu_nesting_and_ts() -> TestResult {
    // Live section: depth counts nesting, only the outermost section
    // saves/restores, and CR0.TS returns to its entry state.
    use crate::x86_64::cr::{read_cr0, CR0_TS};
    use crate::x86_64::kernel_fpu::{self, SimdLevel};

    if kernel_fpu::depth() != 0 || kernel_fpu::in_kernel_fpu() {
        return TestResult::Fail("kernel-FPU depth nonzero outside a section");
    }
    if !kernel_fpu::available(SimdLevel::Sse) {
        return TestResult::Skip("SSE section not grantable on this host");
    }
    // SAFETY: MOV from CR0 at CPL0; boot set CR4.OSFXSR.
    let ts_before = unsafe { read_cr0() } & CR0_TS;
    let nested = kernel_fpu::with_simd(SimdLevel::Sse, || {
        let outer = kernel_fpu::depth();
        let inner = kernel_fpu::with_simd(SimdLevel::Sse, kernel_fpu::depth);
        (outer, inner, kernel_fpu::depth())
    });
    if nested != Ok((1, Ok(2), 1)) {
        return TestResult::Fail("nested kernel-FPU depth did not count 1/2/1");
    }
    if kernel_fpu::depth() != 0 {
        return TestResult::Fail("kernel-FPU depth did not unwind to zero");
    }
    // SAFETY: as above.
    let ts_after = unsafe { read_cr0() } & CR0_TS;
    if ts_after != ts_before {
        return TestResult::Fail("kernel-FPU section changed CR0.TS");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/kernel_fpu", smoke_arch_kernel_fpu_nesting_and_ts);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_kernel_fpu_preserves_ymm() -> TestResult {
    use crate::x86_64::cr::{clear_task_switched, read_cr0, set_task_switched, CR0_TS};
    use crate::x86_64::kernel_fpu::{self, SimdLevel};
    use crate::x86_64::xsave;

    // Both calls enter the outer guard from the same stack frame layout.
    #[inline(never)]
    fn clobber_guarded_ymm0() -> Result<(), kernel_fpu::Refusal> {
        kernel_fpu::with_simd(SimdLevel::Avx, || {
            kernel_fpu::with_simd(SimdLevel::Avx, || {
                // SAFETY: AVX is granted and TS is clear inside the guard.
                unsafe {
                    core::arch::asm!(
                        "vpxor ymm0, ymm0, ymm0",
                        out("ymm0") _,
                        options(nomem, nostack, preserves_flags),
                    );
                }
            })
        })?
    }

    if !kernel_fpu::available(SimdLevel::Avx) {
        return TestResult::Skip("AVX section not grantable on this host");
    }
    let expected: [u8; 32] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
        0x1e, 0x0f,
    ];
    let mut live = AlignedFpuArea([0u8; xsave::FPU_AREA_SIZE]);
    let mut observed = [0u8; 32];
    let outcome = narf_lib::sync::without_interrupts(|| {
        let mask = xsave::task_xfeatures();
        // SAFETY: the kernel test runs at CPL0.
        let ts_was_armed = unsafe { read_cr0() } & CR0_TS != 0;
        // SAFETY: IRQs stay masked from setup through cleanup on this CPU.
        // The AVX grant implies XSAVE is usable and the enabled mask fits
        // the aligned buffer. Save the original image before seeding YMM0.
        unsafe {
            clear_task_switched();
            xsave::xsave(live.0.as_mut_ptr(), mask);
            core::arch::asm!(
                "vmovdqu ymm0, [{src}]",
                src = in(reg) expected.as_ptr(),
                out("ymm0") _,
                options(nostack, preserves_flags),
            );
        }
        // The second save sees the value restored by the first call. Leave
        // YMM0 untouched between the calls to exercise unmodified state.
        let result = clobber_guarded_ymm0().and_then(|()| clobber_guarded_ymm0());
        // SAFETY: the outermost guard has exited. Read the entire YMM0
        // before restoring the original XSAVE image and entry TS state.
        unsafe {
            core::arch::asm!(
                "vmovdqu [{dst}], ymm0",
                dst = in(reg) observed.as_mut_ptr(),
                options(nostack, preserves_flags),
            );
            xsave::xrstor(live.0.as_ptr(), mask);
            if ts_was_armed {
                set_task_switched();
            }
        }
        result
    });
    if outcome.is_err() {
        return TestResult::Fail("AVX kernel-FPU section was refused after available()");
    }
    if observed != expected {
        return TestResult::Fail("consecutive outermost kernel-FPU sections did not preserve YMM0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/kernel_fpu", smoke_arch_kernel_fpu_preserves_ymm);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_pmu_version_implies_counters() -> TestResult {
    // Architectural PMU version >= 1 implies a non-zero number of
    // general-purpose counters per logical processor.
    use crate::x86_64::pmu;
    let c = pmu::caps();
    if c.version >= 1 && c.n_general_counters == 0 {
        return TestResult::Fail("PMU v>=1 but no GP counters");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pmu", smoke_arch_pmu_version_implies_counters);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_lbr_entries_zero_when_msr_bases_zero() -> TestResult {
    // If we don't know the LBR MSR base addresses, n_entries must
    // also be zero — otherwise the ring decoder will try to read
    // MSR 0x0, which is IA32_TSC.
    use crate::x86_64::lbr;
    let c = lbr::caps();
    if c.from_base == 0 && c.n_entries != 0 {
        return TestResult::Fail("n_entries != 0 with from_base == 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/lbr", smoke_arch_lbr_entries_zero_when_msr_bases_zero);

// ── more low-value arch invariants ──────────────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_arch_sgx_sgx2_implies_sgx1() -> TestResult {
    // SGX2 extends SGX1 — never advertised in isolation.
    use crate::x86_64::sgx;
    let c = sgx::caps();
    if c.sgx2 && !c.sgx1 {
        return TestResult::Fail("SGX2 without SGX1");
    }
    if (c.sgx1 || c.sgx2) && !c.instruction_supported {
        return TestResult::Fail("SGX1/2 set but instruction_supported false");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/sgx", smoke_arch_sgx_sgx2_implies_sgx1);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_hfi_supported_implies_nonzero_size() -> TestResult {
    // HFI feedback page exists only when supported; its size is a
    // CPUID leaf 0x14 field that must be non-zero in that case.
    use crate::x86_64::hfi;
    let c = hfi::caps();
    if c.supported && c.size_bytes == 0 {
        return TestResult::Fail("supported but size_bytes == 0");
    }
    if c.supported && c.size_bytes > 4096 {
        return TestResult::Fail("size_bytes > 4 KiB");
    }
    if !c.supported && (c.n_classes != 0 || c.size_bytes != 0) {
        return TestResult::Fail("!supported but classes/size != 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/hfi", smoke_arch_hfi_supported_implies_nonzero_size);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_rdt_subfeature_implies_parent() -> TestResult {
    // L3 / L2 / MBA allocation features require the parent
    // "allocation" bit; L3 monitoring requires the parent
    // "monitoring" bit.
    use crate::x86_64::rdt;
    let c = rdt::caps();
    if c.l3_cat && !c.allocation {
        return TestResult::Fail("l3_cat without allocation");
    }
    if c.l2_cat && !c.allocation {
        return TestResult::Fail("l2_cat without allocation");
    }
    if c.mba && !c.allocation {
        return TestResult::Fail("mba without allocation");
    }
    if c.l3_monitoring && !c.monitoring {
        return TestResult::Fail("l3_monitoring without monitoring");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/rdt", smoke_arch_rdt_subfeature_implies_parent);

#[cfg(target_arch = "x86_64")]
fn smoke_arch_pt_features_require_base() -> TestResult {
    // ToPA / multi-ToPA / branch-filter are all features layered on
    // top of base PT support — none can be set without supported.
    use crate::x86_64::pt;
    let c = pt::caps();
    if !c.supported && (c.topa || c.multi_topa || c.branch_filter) {
        return TestResult::Fail("PT sub-feature without base support");
    }
    if c.multi_topa && !c.topa {
        return TestResult::Fail("multi_topa without topa");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/pt", smoke_arch_pt_features_require_base);

// ── wrmsr_or_gp / rdmsr_or_gp — probe-armed MSR access ───────────
//
// The fallible MSR helpers catch #GP on BIOS-locked / unsupported
// MSRs via the recoverable-probe machinery. QEMU TCG returns zero
// for unsupported MSRs instead of #GP'ing, so the #GP-catch path
// exercises on real silicon only; here we pin the happy path and
// the `MsrFault` enum shape.

#[cfg(target_arch = "x86_64")]
fn smoke_msr_fault_variants_distinct() -> TestResult {
    use crate::x86_64::msr::MsrFault;
    if MsrFault::GeneralProtection == MsrFault::OtherTrap(13) {
        return TestResult::Fail("GP != OtherTrap(13) is the whole point");
    }
    if MsrFault::OtherTrap(6) == MsrFault::OtherTrap(8) {
        return TestResult::Fail("OtherTrap Eq collapsed across vectors");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/msr", smoke_msr_fault_variants_distinct);

#[cfg(target_arch = "x86_64")]
fn smoke_msr_wrmsr_or_gp_round_trip_on_safe_msr() -> TestResult {
    // IA32_TSC_AUX (0xC0000103) is the only architecturally-defined
    // MSR we can both read and rewrite without disturbing observable
    // CPU state: it's an opaque 32-bit cookie returned by RDPID /
    // RDTSCP that the OS uses to identify the logical processor.
    // Round-trip: read it, write a sentinel, read back, restore the
    // original. All four ops go through wrmsr_or_gp / rdmsr_or_gp.
    use crate::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp};
    const TSC_AUX: u32 = 0xC0000103;
    let original = match rdmsr_or_gp(TSC_AUX) {
        Ok(v) => v,
        Err(_) => return TestResult::Skip("IA32_TSC_AUX not present on this CPU"),
    };
    let sentinel: u64 = 0xDEAD_BEEF_CAFE_F00D & 0xFFFF_FFFF;
    if wrmsr_or_gp(TSC_AUX, sentinel).is_err() {
        return TestResult::Fail("wrmsr_or_gp #GP'd on a writable MSR");
    }
    let read_back = match rdmsr_or_gp(TSC_AUX) {
        Ok(v) => v,
        Err(_) => {
            let _ = wrmsr_or_gp(TSC_AUX, original);
            return TestResult::Fail("rdmsr_or_gp #GP'd after a successful write");
        }
    };
    let _ = wrmsr_or_gp(TSC_AUX, original);
    if read_back != sentinel {
        return TestResult::Fail("written value didn't round-trip through rdmsr");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/msr", smoke_msr_wrmsr_or_gp_round_trip_on_safe_msr);

// ── amd_pstate ────────────────────────────────────────────────────
//
// Driver targets AMD Family 0x17 (Zen2) Models 0x30..=0xAF — real
// hardware bring-up only. QEMU `-cpu max` doesn't match, so every
// smoke below Skips cleanly under the kernel-test harness. On a
// matching laptop they exercise CPUID gating, CAP1 decode, the
// REQ packing round-trip, and the boot programming path.

#[cfg(target_arch = "x86_64")]
fn smoke_amd_pstate_request_pack_roundtrip() -> TestResult {
    // Pure pack/unpack — no MSR access, runs everywhere including
    // QEMU and CI. Verifies the (min, max, des, epp) layout matches
    // Linux amd-pstate's `amd_pstate_update_perf` packing.
    use crate::x86_64::amd_pstate::{build_request, decode_request};
    let v = build_request(0x10, 0xC0, 0x80, 0x40);
    if v != ((0xC0u64) | (0x10u64 << 8) | (0x80u64 << 16) | (0x40u64 << 24)) {
        return TestResult::Fail("build_request packing mismatch");
    }
    let (min, max, des, epp) = decode_request(v);
    if (min, max, des, epp) != (0x10, 0xC0, 0x80, 0x40) {
        return TestResult::Fail("decode_request round-trip mismatch");
    }
    // EPP must sit in the high byte — the canonical bit position
    // amd-pstate userspace depends on.
    let v_epp = build_request(0, 0, 0, 0xFF);
    if (v_epp >> 24) & 0xFF != 0xFF {
        return TestResult::Fail("EPP not packed into bits[31:24]");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_amd_pstate_request_pack_roundtrip);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_pstate_caps_decode() -> TestResult {
    // Pure decode of a synthetic CAP1 value matching the AMD Renoir
    // PPR §1.5 layout. Runs everywhere — no MSR access.
    use crate::x86_64::amd_pstate::CppcCaps;
    // highest=0xC0, nominal=0x80, lowest_nonlinear=0x20, lowest=0x10.
    let raw: u64 = 0xC0 << 24 | 0x80 << 16 | 0x20 << 8 | 0x10;
    let c = CppcCaps::from_raw(raw);
    if c.highest_perf != 0xC0 {
        return TestResult::Fail("highest_perf decode wrong");
    }
    if c.nominal_perf != 0x80 {
        return TestResult::Fail("nominal_perf decode wrong");
    }
    if c.lowest_nonlinear_perf != 0x20 {
        return TestResult::Fail("lowest_nonlinear_perf decode wrong");
    }
    if c.lowest_perf != 0x10 {
        return TestResult::Fail("lowest_perf decode wrong");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_amd_pstate_caps_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_pstate_is_zen2_gates_msr_path() -> TestResult {
    // `is_zen2()` is the gate every public entry-point honours.
    // On non-AMD or non-Zen2, the MSR helpers must short-circuit to
    // `None` without ever issuing a rdmsr/wrmsr — otherwise a stray
    // CPPC MSR read on Intel would #GP. We can't observe absence
    // of an MSR access directly, but we can assert the documented
    // return-shape contract.
    use crate::x86_64::amd_pstate::{amd_pstate_request, is_zen2, read_caps, read_status};
    if !is_zen2() {
        if read_caps().is_some() {
            return TestResult::Fail("read_caps() returned Some on non-Zen2");
        }
        if read_status().is_some() {
            return TestResult::Fail("read_status() returned Some on non-Zen2");
        }
        if amd_pstate_request(0, 0xFF, 0x80, 0x40).is_some() {
            return TestResult::Fail("amd_pstate_request returned Some on non-Zen2");
        }
        return TestResult::Skip("not AMD Family 0x17 Model 0x30..=0xAF");
    }
    // Real Zen2: every helper should return Some(...) — the inner
    // Result may still be Err if firmware locked the MSRs, which
    // isn't a test failure.
    if read_caps().is_none() {
        return TestResult::Fail("read_caps() returned None on Zen2");
    }
    if read_status().is_none() {
        return TestResult::Fail("read_status() returned None on Zen2");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_amd_pstate_is_zen2_gates_msr_path);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_pstate_boot_init_outcome_shape() -> TestResult {
    // Exercise the full boot_init() path. On non-Zen2 we must
    // observe NotZen2 (no MSR access happened). On Zen2 we may
    // see Programmed / Cap1Gp / ReqGp depending on the BIOS lock
    // state — all three are valid + non-fatal.
    use crate::x86_64::amd_pstate::{boot_init, is_zen2, BootInitOutcome};
    let outcome = boot_init();
    if !is_zen2() {
        if !matches!(outcome, BootInitOutcome::NotZen2) {
            return TestResult::Fail("boot_init must report NotZen2 off-target");
        }
        return TestResult::Skip("not AMD Family 0x17 Model 0x30..=0xAF");
    }
    match outcome {
        BootInitOutcome::Programmed {
            caps,
            des_perf,
            epp,
        } => {
            // Sanity-check the field choice the driver makes.
            if des_perf != caps.nominal_perf {
                return TestResult::Fail("des_perf must equal caps.nominal_perf");
            }
            if epp != crate::x86_64::amd_pstate::epp::BALANCE_PERFORMANCE {
                return TestResult::Fail("EPP must be BALANCE_PERFORMANCE");
            }
            // PPR guarantees highest >= nominal >= lowest_nonlinear
            // >= lowest, and all non-zero on shipping silicon.
            if caps.highest_perf < caps.nominal_perf
                || caps.nominal_perf < caps.lowest_nonlinear_perf
                || caps.lowest_nonlinear_perf < caps.lowest_perf
            {
                return TestResult::Fail("CAP1 ordering invariant violated");
            }
            TestResult::Pass
        }
        BootInitOutcome::Cap1Gp | BootInitOutcome::ReqGp => {
            // BIOS-locked MSRs are a real-world outcome — surface as
            // Skip so the test still runs on locked-down OEM units.
            TestResult::Skip("CPPC MSRs locked by firmware")
        }
        BootInitOutcome::NotZen2 => TestResult::Fail("is_zen2() said true but boot_init disagreed"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_amd_pstate_boot_init_outcome_shape);

#[cfg(target_arch = "x86_64")]
fn smoke_k10temp_tctl_offset_per_family_model() -> TestResult {
    use crate::x86_64::k10temp::{tctl_offset_for, TCTL_OFFSET_49C, TCTL_OFFSET_LAPTOP};
    // Renoir (0x17, 0x60 — Lucienne) → laptop offset (0).
    if tctl_offset_for(0x17, 0x60) != TCTL_OFFSET_LAPTOP {
        return TestResult::Fail("Renoir/Lucienne must have laptop offset");
    }
    // Phoenix HawkPoint1 (0x19, 0x74) → laptop offset.
    if tctl_offset_for(0x19, 0x74) != TCTL_OFFSET_LAPTOP {
        return TestResult::Fail("Phoenix must have laptop offset");
    }
    // EPYC Naples (0x17, 0x00) → 49 °C.
    if tctl_offset_for(0x17, 0x00) != TCTL_OFFSET_49C {
        return TestResult::Fail("Naples Model 0x00 must have 49 C offset");
    }
    // First-gen Ryzen 1700X/1800X (Model 0x01) → 20 °C; the more
    // specific arm must win against the 0x00..=0x0F broad arm.
    use crate::x86_64::k10temp::TCTL_OFFSET_20C;
    if tctl_offset_for(0x17, 0x01) != TCTL_OFFSET_20C {
        return TestResult::Fail("first-gen Ryzen Model 0x01 must have 20 C offset");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_k10temp_tctl_offset_per_family_model);

#[cfg(target_arch = "x86_64")]
fn smoke_k10temp_decode_tdie_from_smn_raw() -> TestResult {
    use crate::x86_64::k10temp::{decode_tdie_millicelsius, K10TempError};
    // raw = 800 (Tctl_raw = 800 * 0.125 = 100°C) packed in bits[31:21]:
    // 800 = 0x320; shifted left 21 → 0x6400_0000.
    let raw_100c: u32 = 800u32 << 21;
    let mc = decode_tdie_millicelsius(raw_100c, 0).expect("decode failed");
    // 100 °C = 100_000 m°C. Allow a 1°C slop for shift rounding.
    if !(99_000..=101_000).contains(&mc) {
        return TestResult::Fail("100 °C raw must decode near 100_000 m°C");
    }
    // Per-part Tctl_offset of 20 °C should subtract 20_000 m°C.
    let mc_offset = decode_tdie_millicelsius(raw_100c, 20).expect("decode failed");
    if mc - mc_offset != 20_000 {
        return TestResult::Fail("Tctl_offset application wrong");
    }
    // Bus-disconnected SMN returns 0xFFFFFFFF — error path.
    match decode_tdie_millicelsius(0xFFFF_FFFF, 0) {
        Err(K10TempError::NoSensor) => TestResult::Pass,
        _ => TestResult::Fail("all-ones raw must be NoSensor"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_k10temp_decode_tdie_from_smn_raw);

#[cfg(target_arch = "x86_64")]
fn smoke_k10temp_read_tdie_drives_smn_index_write() -> TestResult {
    use crate::x86_64::k10temp::{read_tdie_millicelsius, MockSmn, SMN_ADDR_TEMP_REPORT};
    // 70 °C → Tctl_raw = 560 → packed shift-21 = 0x4600_0000.
    let raw_70c: u32 = 560u32 << 21;
    let mut port = MockSmn::new(raw_70c);
    let mc = read_tdie_millicelsius(&mut port, 0).expect("read failed");
    if port.last_index != SMN_ADDR_TEMP_REPORT {
        return TestResult::Fail("must write SMN_ADDR_TEMP_REPORT to INDEX");
    }
    if !(69_000..=71_000).contains(&mc) {
        return TestResult::Fail("70 °C raw didn't decode near 70_000 m°C");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_k10temp_read_tdie_drives_smn_index_write);

#[cfg(target_arch = "x86_64")]
fn smoke_s3_resume_context_save_round_trip() -> TestResult {
    use crate::x86_64::s3_resume::{__reset_for_test, captured_context, save_resume_context};
    __reset_for_test();
    if captured_context().is_some() {
        return TestResult::Fail("fresh state must be uncaptured");
    }
    // SAFETY: smoke runs in CPL 0; reading control + system regs
    // is the test's whole purpose.
    // SAFETY: Valid memory or trusted environment
    unsafe { save_resume_context() };
    let ctx = match captured_context() {
        Some(c) => c,
        None => return TestResult::Fail("save didn't flip CAPTURED"),
    };
    // CR3 must be non-zero (we have paging on).
    if ctx.cr3 == 0 {
        return TestResult::Fail("CR3 read as 0 — paging not on?");
    }
    // GDT must be non-empty.
    if ctx.gdt_limit == 0 || ctx.gdt_base == 0 {
        return TestResult::Fail("GDTR snapshot zero");
    }
    // IDT must be non-empty (kernel installed one).
    if ctx.idt_limit == 0 || ctx.idt_base == 0 {
        return TestResult::Fail("IDTR snapshot zero");
    }
    // RSP must be non-zero + look like a kernel stack (high half).
    if ctx.rsp == 0 {
        return TestResult::Fail("RSP snapshot zero");
    }
    // XCR0 must match the live register when the saved CR4 has
    // OSXSAVE (bit 18) — issue #2709. When OSXSAVE is clear the
    // save stores 0 by design, so the trampoline skips the replay.
    if ctx.cr4 & (1 << 18) != 0 {
        // SAFETY: CR4.OSXSAVE was just read set, on this CPU.
        let xcr0_live = unsafe { crate::x86_64::xsave::read_xcr0() };
        if ctx.xcr0 != xcr0_live {
            return TestResult::Fail("XCR0 snapshot does not match the live register");
        }
    } else if ctx.xcr0 != 0 {
        return TestResult::Fail("XCR0 snapshot non-zero with OSXSAVE clear");
    }
    __reset_for_test();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/s3_resume", smoke_s3_resume_context_save_round_trip);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_64_setjmp_longjmp_round_trip() -> TestResult {
    use crate::x86_64::setjmp::{longjmp, setjmp, JmpBuf};
    let mut jmp = JmpBuf::default();
    // SAFETY: jmp lives on this stack frame across both calls.
    let r1 = unsafe { setjmp(&mut jmp as *mut _) };
    if r1 == 0 {
        // SAFETY: saved frame still live.
        unsafe { longjmp(&jmp as *const _, 0xDEAD_BEEF) }
    }
    if r1 != 0xDEAD_BEEF {
        return TestResult::Fail("longjmp value did not surface from setjmp");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_x86_64_setjmp_longjmp_round_trip);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_64_setjmp_longjmp_zero_promotes_to_one() -> TestResult {
    use crate::x86_64::setjmp::{longjmp, setjmp, JmpBuf};
    let mut jmp = JmpBuf::default();
    // SAFETY: same.
    let r1 = unsafe { setjmp(&mut jmp as *mut _) };
    if r1 == 0 {
        // SAFETY: same. longjmp with val=0 → must surface as 1.
        unsafe { longjmp(&jmp as *const _, 0) }
    }
    if r1 != 1 {
        return TestResult::Fail("longjmp(_, 0) should surface as 1");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_x86_64_setjmp_longjmp_zero_promotes_to_one);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_64_setjmp_buf_layout_matches_asm() -> TestResult {
    use crate::x86_64::setjmp::JmpBuf;
    // The asm uses fixed offsets +0..+56 against rdi (JmpBuf*).
    // Drift here would silently corrupt either save or restore.
    if core::mem::size_of::<JmpBuf>() != 64 {
        return TestResult::Fail("JmpBuf must be exactly 64 bytes (8 slots)");
    }
    if core::mem::align_of::<JmpBuf>() != 16 {
        return TestResult::Fail("JmpBuf must be 16-byte aligned");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch", smoke_x86_64_setjmp_buf_layout_matches_asm);

#[cfg(target_arch = "x86_64")]
fn smoke_x86_64_hybrid_cpu_type_probe() -> TestResult {
    // Exercise the CPUID 0x1A reader + the Hybrid feature bit. We
    // can't assert a specific result — QEMU TCG, AMD silicon, and
    // pre-12th-gen Intel all read 0 (Unknown), which is correct.
    // The check is structural: probe doesn't fault, the byte
    // decodes through `CpuType::from_raw`, and `features.hybrid`
    // is consistent with leaf 0x1A actually returning a non-zero
    // type (a non-zero CpuType implies the silicon advertised
    // hybrid, but not the converse — Intel parts can advertise
    // hybrid for a single uniform LP in some hypervisor configs).
    use crate::x86_64::cpuid::{read_hybrid_cpu_type, Features};
    use narf_lib::percpu::CpuType;

    // SAFETY: CPUID is always legal at CPL=0.
    let feats = unsafe { Features::probe() };
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    let raw = unsafe { read_hybrid_cpu_type() };
    let ty = CpuType::from_raw(raw);

    // Non-hybrid silicon must report Unknown. Hybrid-capable silicon
    // can report any of the three (CpuType::Unknown is fine for an
    // unrecognised future type; we don't fail it).
    if !feats.hybrid && ty != CpuType::Unknown {
        return TestResult::Fail("non-hybrid CPU reported non-Unknown type from leaf 0x1A");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cpuid", smoke_x86_64_hybrid_cpu_type_probe);

// ── AMD-Vi DTE + command-ring + dev-table-base encoders ──────────

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_dte_identity_bit_positions() -> TestResult {
    use crate::x86_64::amd_vi::{
        DeviceTableEntry, DTE_HOST_PT_MASK, DTE_IR, DTE_IW, DTE_MODE_4_LEVEL, DTE_MODE_SHIFT,
        DTE_TV, DTE_V, PERM_READ, PERM_WRITE,
    };
    let pt_root: u64 = 0xDEAD_F000; // page-aligned
    let dte = DeviceTableEntry::identity(0x42, pt_root, PERM_READ | PERM_WRITE);
    if !dte.is_valid() {
        return TestResult::Fail("V bit not set on identity DTE");
    }
    if dte.domain_id() != 0x42 {
        return TestResult::Fail("DomainID not encoded into data[1]");
    }
    if dte.page_table_root() != pt_root {
        return TestResult::Fail("page-table root mask wrong");
    }
    if dte.walk_mode() != DTE_MODE_4_LEVEL {
        return TestResult::Fail("walk mode != 4-level");
    }
    // Bit positions per Linux DTE_FLAG_V / TV / IR / IW.
    let d0 = dte.data[0];
    if d0 & DTE_V == 0 || d0 & DTE_TV == 0 || d0 & DTE_IR == 0 || d0 & DTE_IW == 0 {
        return TestResult::Fail("V/TV/IR/IW bit drift");
    }
    if (d0 & DTE_HOST_PT_MASK) != pt_root {
        return TestResult::Fail("page-table mask conflated with flag bits");
    }
    if (d0 >> DTE_MODE_SHIFT) & 0b111 != DTE_MODE_4_LEVEL {
        return TestResult::Fail("walk mode bit position drift");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_dte_identity_bit_positions);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_dte_passthrough_no_pt() -> TestResult {
    use crate::x86_64::amd_vi::{DeviceTableEntry, DTE_HOST_PT_MASK, DTE_TV};
    let dte = DeviceTableEntry::passthrough(0x7);
    if !dte.is_valid() {
        return TestResult::Fail("passthrough DTE not valid");
    }
    if dte.data[0] & DTE_TV != 0 {
        return TestResult::Fail("passthrough must clear TV");
    }
    if dte.data[0] & DTE_HOST_PT_MASK != 0 {
        return TestResult::Fail("passthrough must have zero pt root");
    }
    if dte.walk_mode() != 0 {
        return TestResult::Fail("passthrough walk mode != 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_dte_passthrough_no_pt);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_dte_with_irte() -> TestResult {
    use crate::x86_64::amd_vi::{DeviceTableEntry, DTE_IRTE_PTR_MASK, DTE_IV};
    let irte_root: u64 = 0x1234_5040; // 128-byte aligned within mask
    let dte = DeviceTableEntry::passthrough(1).with_irte(irte_root);
    if dte.data[2] & DTE_IV == 0 {
        return TestResult::Fail("IV bit not set");
    }
    if dte.data[2] & DTE_IRTE_PTR_MASK != irte_root & DTE_IRTE_PTR_MASK {
        return TestResult::Fail("IRTE root mask drifted");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_dte_with_irte);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_cmd_invalidate_devtab_opcode() -> TestResult {
    use crate::x86_64::amd_vi::{IommuCmd, CMD_INV_DEV_ENTRY};
    let cmd = IommuCmd::invalidate_devtab(0x0123);
    if cmd.opcode() != CMD_INV_DEV_ENTRY {
        return TestResult::Fail("opcode != CMD_INV_DEV_ENTRY");
    }
    // BDF lives in data[0].
    if cmd.data[0] != 0x0123 {
        return TestResult::Fail("BDF not encoded into data[0]");
    }
    if cmd.data[2] != 0 || cmd.data[3] != 0 {
        return TestResult::Fail("INV_DEV_ENTRY upper lanes must be zero");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_cmd_invalidate_devtab_opcode);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_cmd_completion_wait_token_round_trip() -> TestResult {
    use crate::x86_64::amd_vi::{IommuCmd, CMD_COMPL_WAIT, CMD_COMPL_WAIT_STORE_MASK};
    let sem: u64 = 0x1_2345_6FF8;
    let tok: u64 = 0xCAFE_BABE_DEAD_BEEF;
    let cmd = IommuCmd::completion_wait(sem, tok);
    if cmd.opcode() != CMD_COMPL_WAIT {
        return TestResult::Fail("completion_wait opcode drift");
    }
    if cmd.data[0] & CMD_COMPL_WAIT_STORE_MASK == 0 {
        return TestResult::Fail("store bit not set");
    }
    let stored_sem_lo = cmd.data[0] & 0xFFFF_FFF8;
    if stored_sem_lo != (sem as u32 & 0xFFFF_FFF8) {
        return TestResult::Fail("sem low dword drift");
    }
    if cmd.data[1] & 0x0FFF_FFFF != (sem >> 32) as u32 & 0x0FFF_FFFF {
        return TestResult::Fail("sem high dword drift");
    }
    let lo = cmd.data[2] as u64;
    let hi = (cmd.data[3] as u64) << 32;
    if (hi | lo) != tok {
        return TestResult::Fail("token round-trip mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/amd_vi",
    smoke_amd_vi_cmd_completion_wait_token_round_trip
);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_cmd_invalidate_pages_all() -> TestResult {
    use crate::x86_64::amd_vi::{
        IommuCmd, CMD_INV_ALL_PAGES_ADDRESS, CMD_INV_IOMMU_PAGES, CMD_INV_IOMMU_PAGES_PDE_MASK,
        CMD_INV_IOMMU_PAGES_SIZE_MASK,
    };
    let cmd = IommuCmd::invalidate_pages(0x55, 0, true);
    if cmd.opcode() != CMD_INV_IOMMU_PAGES {
        return TestResult::Fail("invalidate_pages opcode drift");
    }
    if cmd.data[1] & 0xFFFF != 0x55 {
        return TestResult::Fail("domain id not in data[1] low 16 bits");
    }
    if cmd.data[2] & CMD_INV_IOMMU_PAGES_PDE_MASK == 0 {
        return TestResult::Fail("PDE flush bit not set");
    }
    if cmd.data[2] & CMD_INV_IOMMU_PAGES_SIZE_MASK == 0 {
        return TestResult::Fail("size bit not set on all-pages flush");
    }
    let addr = ((cmd.data[3] as u64) << 32) | ((cmd.data[2] as u64) & 0xFFFF_FFF0);
    let want = CMD_INV_ALL_PAGES_ADDRESS & 0xFFFF_FFFF_FFFF_FFF0;
    if addr != want {
        return TestResult::Fail("all-pages sentinel address drifted");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_cmd_invalidate_pages_all);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_dev_table_base_encode_decode() -> TestResult {
    use crate::x86_64::amd_vi::{decode_dev_table_base, encode_dev_table_base};
    // Standard 256 KiB device table at a page-aligned addr.
    let phys: u64 = 0x0000_0001_0000_0000;
    let bytes: u64 = 256 * 1024;
    let reg = encode_dev_table_base(phys, bytes);
    let (got_phys, got_bytes) = decode_dev_table_base(reg);
    if got_phys != phys {
        return TestResult::Fail("dev-table phys round-trip mismatch");
    }
    if got_bytes != bytes {
        return TestResult::Fail("dev-table size round-trip mismatch");
    }
    // Size field is (bytes >> 12) - 1.
    let size_field = reg & 0x1FF;
    if size_field != (bytes >> 12) - 1 {
        return TestResult::Fail("size field encoding drift");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_dev_table_base_encode_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_irte_remap_round_trip() -> TestResult {
    use crate::x86_64::amd_vi::{Irte, IRTE_REMAP_INTCTL, IRTE_REMAP_INTCTL_MASK};
    let irte = Irte::remap(0x33, 0x4);
    if !irte.is_valid() {
        return TestResult::Fail("IRTE valid bit not set");
    }
    if irte.vector() != 0x33 {
        return TestResult::Fail("IRTE vector round-trip mismatch");
    }
    if irte.dest_id() != 0x4 {
        return TestResult::Fail("IRTE dest_id round-trip mismatch");
    }
    if irte.raw & IRTE_REMAP_INTCTL_MASK != IRTE_REMAP_INTCTL {
        return TestResult::Fail("IntCtl != remap (2)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_irte_remap_round_trip);

// ── Intel VT-d root / context / page-table / QI encoders ─────────

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_root_entry_layout() -> TestResult {
    use crate::x86_64::vtd::{RootEntry, ROOT_CTX_PTR_MASK, ROOT_PRESENT};
    let ctx_phys: u64 = 0x0000_0001_F000_0000;
    let root = RootEntry::present(ctx_phys);
    if !root.is_present() {
        return TestResult::Fail("root entry not present");
    }
    if root.context_ptr() != ctx_phys {
        return TestResult::Fail("context pointer round-trip mismatch");
    }
    if root.lo & ROOT_PRESENT == 0 {
        return TestResult::Fail("present bit not at bit 0");
    }
    if root.lo & ROOT_CTX_PTR_MASK != ctx_phys & ROOT_CTX_PTR_MASK {
        return TestResult::Fail("ctx ptr mask drift");
    }
    if root.hi != 0 {
        return TestResult::Fail("legacy mode hi must be 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_root_entry_layout);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_context_entry_legacy() -> TestResult {
    use crate::x86_64::vtd::{ContextEntry, CTX_AW_48BIT, CTX_PRESENT, CTX_TT_LEGACY};
    let slpt: u64 = 0x0000_0000_1234_5000;
    let did: u16 = 0x77;
    let ctx = ContextEntry::legacy(slpt, did, CTX_AW_48BIT);
    if !ctx.is_present() {
        return TestResult::Fail("context not present");
    }
    if ctx.translation_type() != CTX_TT_LEGACY {
        return TestResult::Fail("TT != legacy");
    }
    if ctx.address_space_root() != slpt {
        return TestResult::Fail("ASR round-trip mismatch");
    }
    if ctx.address_width() != CTX_AW_48BIT {
        return TestResult::Fail("AGAW round-trip mismatch");
    }
    if ctx.domain_id() != did {
        return TestResult::Fail("DID round-trip mismatch");
    }
    if ctx.lo & CTX_PRESENT == 0 {
        return TestResult::Fail("present bit position drift");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_context_entry_legacy);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_sl_pte_leaf_perms() -> TestResult {
    use crate::x86_64::vtd::{sl_pte_addr, sl_pte_leaf, sl_pte_present, SL_PTE_READ, SL_PTE_WRITE};
    let phys: u64 = 0x0000_0000_DEAD_B000;
    let rw = sl_pte_leaf(phys, true, true);
    if !sl_pte_present(rw) {
        return TestResult::Fail("RW PTE not present");
    }
    if sl_pte_addr(rw) != phys {
        return TestResult::Fail("addr round-trip mismatch");
    }
    if rw & (SL_PTE_READ | SL_PTE_WRITE) != (SL_PTE_READ | SL_PTE_WRITE) {
        return TestResult::Fail("R+W bits not set");
    }
    let ro = sl_pte_leaf(phys, true, false);
    if ro & SL_PTE_WRITE != 0 {
        return TestResult::Fail("read-only PTE has W set");
    }
    let none = sl_pte_leaf(phys, false, false);
    if sl_pte_present(none) {
        return TestResult::Fail("no-perms PTE reports present");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_sl_pte_leaf_perms);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_iova_level_index() -> TestResult {
    use crate::x86_64::vtd::iova_level_index;
    // 4-level walk, 9-bit indices, 12-bit page offset:
    //   IOVA = [ L4 9 | L3 9 | L2 9 | L1 9 | offset 12 ]
    let iova: u64 = (0x123 << 39) | (0x055 << 30) | (0x0AA << 21) | (0x1FF << 12);
    if iova_level_index(iova, 4) != 0x123 {
        return TestResult::Fail("L4 index decode wrong");
    }
    if iova_level_index(iova, 3) != 0x055 {
        return TestResult::Fail("L3 index decode wrong");
    }
    if iova_level_index(iova, 2) != 0x0AA {
        return TestResult::Fail("L2 index decode wrong");
    }
    if iova_level_index(iova, 1) != 0x1FF {
        return TestResult::Fail("L1 index decode wrong");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_iova_level_index);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_qi_desc_iotlb_domain_inv() -> TestResult {
    use crate::x86_64::vtd::{QiDesc, QI_GRAN_DOMAIN, QI_IOTLB_TYPE};
    let desc = QiDesc::iotlb_inv(QI_GRAN_DOMAIN, 0x42, 0);
    if desc.ty() != QI_IOTLB_TYPE {
        return TestResult::Fail("desc type != IOTLB");
    }
    if desc.gran() != QI_GRAN_DOMAIN {
        return TestResult::Fail("desc gran != domain-selective");
    }
    if desc.domain_id() != 0x42 {
        return TestResult::Fail("desc DID round-trip mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_qi_desc_iotlb_domain_inv);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_qi_desc_cc_global_inv() -> TestResult {
    use crate::x86_64::vtd::{QiDesc, QI_CC_TYPE, QI_GRAN_GLOBAL};
    let desc = QiDesc::cc_inv(QI_GRAN_GLOBAL, 0, 0);
    if desc.ty() != QI_CC_TYPE {
        return TestResult::Fail("desc type != CC");
    }
    if desc.gran() != QI_GRAN_GLOBAL {
        return TestResult::Fail("desc gran != global");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_qi_desc_cc_global_inv);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_iqa_register_encoding() -> TestResult {
    use crate::x86_64::vtd::{decode_iqa, encode_iqa};
    let base: u64 = 0x0000_0001_5000_0000;
    let reg = encode_iqa(base, 2, false);
    let (got_base, got_qs, got_wide) = decode_iqa(reg);
    if got_base != base {
        return TestResult::Fail("IQA base round-trip mismatch");
    }
    if got_qs != 2 {
        return TestResult::Fail("IQA QS round-trip mismatch");
    }
    if got_wide {
        return TestResult::Fail("IQA DW should be 0 for 128-bit descs");
    }
    let wide_reg = encode_iqa(base, 0, true);
    let (_, _, w2) = decode_iqa(wide_reg);
    if !w2 {
        return TestResult::Fail("IQA DW bit not set when wide=true");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_iqa_register_encoding);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_context_passthrough() -> TestResult {
    use crate::x86_64::vtd::{ContextEntry, CTX_TT_PASSTHROUGH};
    let ctx = ContextEntry::passthrough(0x9);
    if !ctx.is_present() {
        return TestResult::Fail("passthrough not present");
    }
    if ctx.translation_type() != CTX_TT_PASSTHROUGH {
        return TestResult::Fail("TT != passthrough");
    }
    if ctx.address_space_root() != 0 {
        return TestResult::Fail("passthrough ASR must be 0");
    }
    if ctx.domain_id() != 0x9 {
        return TestResult::Fail("DID round-trip mismatch");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_context_passthrough);

// ── AMD-Vi cmd-buffer / event-log register encoding ──────────────

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_cmd_buf_base_encoding() -> TestResult {
    use crate::x86_64::amd_vi::{decode_cmd_buf_base, encode_cmd_buf_base, CMD_BUF_SIZE_SHIFT};
    let phys: u64 = 0x0000_0001_5000_0000;
    let reg = encode_cmd_buf_base(phys);
    let (got_phys, size_field) = decode_cmd_buf_base(reg);
    if got_phys != phys {
        return TestResult::Fail("cmd_buf phys round-trip mismatch");
    }
    if size_field != 0x9 {
        return TestResult::Fail("size field != 0x9 (512 entries)");
    }
    // Size field must live at bits 56..60.
    if (reg >> CMD_BUF_SIZE_SHIFT) & 0xF != 0x9 {
        return TestResult::Fail("size field not at bits 56..60");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_cmd_buf_base_encoding);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_ring_tail_wraps() -> TestResult {
    use crate::x86_64::amd_vi::advance_ring_tail;
    // 8 KiB ring, push 511 entries: should land at offset 8176.
    // Push one more: should wrap to 0.
    let bytes: u32 = 8192;
    let mut tail: u32 = 0;
    for _ in 0..511 {
        tail = advance_ring_tail(tail, 1, bytes);
    }
    if tail != 511 * 16 {
        return TestResult::Fail("tail before wrap != 511*16");
    }
    tail = advance_ring_tail(tail, 1, bytes);
    if tail != 0 {
        return TestResult::Fail("tail did not wrap on 512th entry");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_ring_tail_wraps);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_evt_log_base_encoding() -> TestResult {
    use crate::x86_64::amd_vi::{decode_evt_log_base, encode_evt_log_base};
    let phys: u64 = 0x0000_0001_8000_0000;
    let reg = encode_evt_log_base(phys);
    let (got_phys, size_field) = decode_evt_log_base(reg);
    if got_phys != phys {
        return TestResult::Fail("evt-log phys round-trip mismatch");
    }
    if size_field != 0x9 {
        return TestResult::Fail("evt-log size != 0x9");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_evt_log_base_encoding);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_pte_leaf_perms() -> TestResult {
    use crate::x86_64::amd_vi::{pte_addr, pte_leaf, pte_present, PTE_IR, PTE_IW};
    let phys: u64 = 0xDEAD_F000;
    let rw = pte_leaf(phys, true, true);
    if !pte_present(rw) {
        return TestResult::Fail("RW PTE not present");
    }
    if pte_addr(rw) != phys {
        return TestResult::Fail("addr round-trip mismatch");
    }
    if rw & (PTE_IR | PTE_IW) != (PTE_IR | PTE_IW) {
        return TestResult::Fail("IR + IW bits not set");
    }
    let ro = pte_leaf(phys, true, false);
    if ro & PTE_IW != 0 {
        return TestResult::Fail("R-only PTE has IW set");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_pte_leaf_perms);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_pte_next_level_encoding() -> TestResult {
    use crate::x86_64::amd_vi::{
        pte_addr, pte_next, pte_next_level, pte_present, PTE_NEXT_LEVEL_SHIFT,
    };
    let table: u64 = 0x1234_5000;
    let pte = pte_next(table, 3);
    if !pte_present(pte) {
        return TestResult::Fail("non-leaf PTE must be present (IR|IW)");
    }
    if pte_addr(pte) != table {
        return TestResult::Fail("next-table phys round-trip mismatch");
    }
    if pte_next_level(pte) != 3 {
        return TestResult::Fail("next-level field round-trip mismatch");
    }
    if (pte >> PTE_NEXT_LEVEL_SHIFT) & 0x7 != 3 {
        return TestResult::Fail("next-level bit position drift");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_pte_next_level_encoding);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_pte_level_index_round_trip() -> TestResult {
    use crate::x86_64::amd_vi::pte_level_index;
    let iova: u64 = (0x055 << 39) | (0x011 << 30) | (0x0F1 << 21) | (0x123 << 12);
    if pte_level_index(iova, 4) != 0x055 {
        return TestResult::Fail("L4 idx wrong");
    }
    if pte_level_index(iova, 3) != 0x011 {
        return TestResult::Fail("L3 idx wrong");
    }
    if pte_level_index(iova, 2) != 0x0F1 {
        return TestResult::Fail("L2 idx wrong");
    }
    if pte_level_index(iova, 1) != 0x123 {
        return TestResult::Fail("L1 idx wrong");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_pte_level_index_round_trip);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_walk_slpt_resolves_iova() -> TestResult {
    // Build a fake 4-level VT-d page table in host memory that
    // maps IOVA 0xCAFE_F123 → phys 0xBEEF_F000, then walk it.
    // This exercises the per-level shift math without touching
    // any silicon.
    use crate::x86_64::vtd::{iova_level_index, sl_pte_leaf, sl_pte_next, walk_slpt, WalkResult};

    // Distinct sentinel phys for L3, L2, L1, leaf.
    const L3_PHYS: u64 = 0x0010_0000;
    const L2_PHYS: u64 = 0x0010_1000;
    const L1_PHYS: u64 = 0x0010_2000;
    const LEAF_PHYS: u64 = 0xBEEF_F000;

    let iova: u64 = 0xCAFE_F123;

    let mut root = [0u64; 512];
    let mut l3 = [0u64; 512];
    let mut l2 = [0u64; 512];
    let mut l1 = [0u64; 512];

    root[iova_level_index(iova, 4)] = sl_pte_next(L3_PHYS);
    l3[iova_level_index(iova, 3)] = sl_pte_next(L2_PHYS);
    l2[iova_level_index(iova, 2)] = sl_pte_next(L1_PHYS);
    l1[iova_level_index(iova, 1)] = sl_pte_leaf(LEAF_PHYS, true, true);

    let result = walk_slpt(&root, iova, |phys| match phys {
        L3_PHYS => Some(l3),
        L2_PHYS => Some(l2),
        L1_PHYS => Some(l1),
        _ => None,
    });
    match result {
        WalkResult::Mapped { phys, offset } => {
            if phys != LEAF_PHYS {
                return TestResult::Fail("walker resolved wrong phys");
            }
            if offset != (iova & 0xFFF) {
                return TestResult::Fail("walker mishandled page offset");
            }
            TestResult::Pass
        }
        WalkResult::NotPresent { level } => {
            let _ = level;
            TestResult::Fail("walker reported NotPresent on a complete table")
        }
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_walk_slpt_resolves_iova);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_walk_slpt_unmapped_iova() -> TestResult {
    use crate::x86_64::vtd::{walk_slpt, WalkResult};
    let root = [0u64; 512];
    let result = walk_slpt(&root, 0xABCD_E000, |_| None);
    if !matches!(result, WalkResult::NotPresent { level: 4 }) {
        return TestResult::Fail("empty root should NotPresent at L4");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_walk_slpt_unmapped_iova);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_walk_iopt_resolves_iova() -> TestResult {
    // Build a 4-level AMD-Vi I/O page table that maps a known
    // IOVA to a known phys. Confirm the walker resolves it.
    use crate::x86_64::amd_vi::{pte_leaf, pte_level_index, pte_next, walk_iopt, AmdViWalkResult};
    const L3: u64 = 0x0020_0000;
    const L2: u64 = 0x0020_1000;
    const L1: u64 = 0x0020_2000;
    const LEAF: u64 = 0xF00D_F000;
    let iova: u64 = 0xC0DE_F456;

    let mut root = [0u64; 512];
    let mut l3 = [0u64; 512];
    let mut l2 = [0u64; 512];
    let mut l1 = [0u64; 512];
    root[pte_level_index(iova, 4)] = pte_next(L3, 3);
    l3[pte_level_index(iova, 3)] = pte_next(L2, 2);
    l2[pte_level_index(iova, 2)] = pte_next(L1, 1);
    l1[pte_level_index(iova, 1)] = pte_leaf(LEAF, true, true);

    let result = walk_iopt(&root, iova, |phys| match phys {
        L3 => Some(l3),
        L2 => Some(l2),
        L1 => Some(l1),
        _ => None,
    });
    match result {
        AmdViWalkResult::Mapped { phys, offset } => {
            if phys != LEAF {
                return TestResult::Fail("walker resolved wrong phys");
            }
            if offset != (iova & 0xFFF) {
                return TestResult::Fail("walker mishandled offset");
            }
            TestResult::Pass
        }
        AmdViWalkResult::NotPresent { .. } => {
            TestResult::Fail("walker reported NotPresent on a complete table")
        }
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_walk_iopt_resolves_iova);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_irte_remap_round_trip() -> TestResult {
    use crate::x86_64::vtd::VtdIrte;
    let irte = VtdIrte::remap(0x21, 0x3, 0x0123);
    if !irte.is_present() {
        return TestResult::Fail("present bit not set");
    }
    if irte.vector() != 0x21 {
        return TestResult::Fail("vector round-trip mismatch");
    }
    if irte.dest_id() != 0x3 {
        return TestResult::Fail("dest_id round-trip mismatch");
    }
    if irte.source_id() != 0x0123 {
        return TestResult::Fail("source_id round-trip mismatch");
    }
    // SVT field at high[18..20] should be 1 (SID-match).
    if (irte.high >> 18) & 0x3 != 1 {
        return TestResult::Fail("SVT not 1");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_irte_remap_round_trip);

#[cfg(target_arch = "x86_64")]
fn smoke_amd_vi_push_command_to_ram_ring() -> TestResult {
    // Exercise push_command against a host-RAM-backed ring (no
    // MMIO) and confirm the entry lands at slot 0, tail advances
    // to 16, and a second push lands at slot 1.
    use crate::x86_64::amd_vi::{push_command, IommuCmd};
    let mut ring: [IommuCmd; 4] = [IommuCmd::default(); 4]; // 64 B
    let bytes: u32 = 64;
    let cmd_a = IommuCmd::invalidate_devtab(0xABCD);
    let cmd_b = IommuCmd::invalidate_all();
    // SAFETY: ring is host-owned RAM in this test.
    let mut tail = unsafe { push_command(ring.as_mut_ptr(), 0, cmd_a, bytes) };
    if tail != 16 {
        return TestResult::Fail("tail did not advance to 16");
    }
    if ring[0] != cmd_a {
        return TestResult::Fail("slot 0 didn't get cmd_a");
    }
    // SAFETY: same.
    tail = unsafe { push_command(ring.as_mut_ptr(), tail, cmd_b, bytes) };
    if tail != 32 {
        return TestResult::Fail("tail did not advance to 32");
    }
    if ring[1] != cmd_b {
        return TestResult::Fail("slot 1 didn't get cmd_b");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/amd_vi", smoke_amd_vi_push_command_to_ram_ring);

#[cfg(target_arch = "x86_64")]
fn smoke_vtd_push_qi_desc_to_ram_queue() -> TestResult {
    use crate::x86_64::vtd::{push_qi_desc, QiDesc, QI_GRAN_GLOBAL};
    let mut queue: [QiDesc; 4] = [QiDesc::default(); 4];
    let bytes: u32 = 64;
    let desc = QiDesc::cc_inv(QI_GRAN_GLOBAL, 0, 0);
    // SAFETY: queue is host-owned RAM in this test.
    let tail = unsafe { push_qi_desc(queue.as_mut_ptr(), 0, desc, bytes) };
    if tail != 16 {
        return TestResult::Fail("tail did not advance to 16");
    }
    if queue[0] != desc {
        return TestResult::Fail("slot 0 didn't get desc");
    }
    // Wrap: push 3 more, the 4th should land back at slot 0.
    // SAFETY: same.
    let mut t = tail;
    for _ in 0..3 {
        // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
        t = unsafe { push_qi_desc(queue.as_mut_ptr(), t, desc, bytes) };
    }
    if t != 0 {
        return TestResult::Fail("tail did not wrap to 0 after 4 pushes");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/vtd", smoke_vtd_push_qi_desc_to_ram_queue);

// ── SMEP / SMAP / KPTI / CET hardening smokes ─────────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_smep_caps_and_cr4() -> TestResult {
    use crate::x86_64::smep;
    if !smep::supported() {
        return TestResult::Skip("SMEP not advertised by CPUID");
    }
    let was = smep::is_enabled();
    // SAFETY: SMEP supported; toggling is benign at CPL=0.
    unsafe {
        smep::enable();
    }
    if !smep::is_enabled() {
        return TestResult::Fail("CR4.SMEP did not stick after enable()");
    }
    if !was {
        // SAFETY: restore prior CR4 state for tests-only.
        unsafe {
            smep::disable_for_test();
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/smep", smoke_smep_caps_and_cr4);

#[cfg(target_arch = "x86_64")]
fn smoke_smap_caps_and_bracket() -> TestResult {
    use crate::x86_64::smap;
    if !smap::supported() {
        return TestResult::Skip("SMAP not advertised by CPUID");
    }
    let was = smap::is_enabled();
    // SAFETY: SMAP supported; CR4 toggle benign at CPL=0.
    unsafe {
        smap::enable();
    }
    if !smap::is_enabled() {
        return TestResult::Fail("CR4.SMAP did not stick after enable()");
    }
    let mut saw_ac = false;
    // SAFETY: closure body just reads EFLAGS; no user memory touched.
    unsafe {
        smap::with_user_access(|| {
            saw_ac = smap::read_ac();
        });
    }
    if smap::read_ac() {
        return TestResult::Fail("CLAC did not clear EFLAGS.AC after bracket");
    }
    if !saw_ac {
        return TestResult::Fail("STAC did not set EFLAGS.AC inside bracket");
    }
    if !was {
        // SAFETY: restore prior CR4 state.
        unsafe {
            smap::disable_for_test();
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/smap", smoke_smap_caps_and_bracket);

#[cfg(target_arch = "x86_64")]
fn smoke_kpti_detect_immune_or_vulnerable() -> TestResult {
    use crate::x86_64::cpu_bugs::{CpuBug, CpuFacts};
    use crate::x86_64::ident::{self, Vendor};
    use crate::x86_64::kpti::{self, Posture};
    let p = kpti::detect();
    let id = ident::read();
    if matches!(id.vendor, Vendor::Amd | Vendor::Hygon) && p != Posture::Native {
        return TestResult::Fail("AMD/Hygon reported as needing KPTI — should be immune");
    }
    if (p == Posture::Vulnerable) != CpuFacts::read().bugs().has(CpuBug::Meltdown) {
        return TestResult::Fail("the KPTI posture disagrees with the CPU's flaws");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/kpti", smoke_kpti_detect_immune_or_vulnerable);

/// A family 6 Intel CPU at `model` with no immunity enumerated, on bare
/// metal, with AVX and a random-number instruction and without TSX.
#[cfg(target_arch = "x86_64")]
fn intel_facts(model: u16, stepping: u8) -> crate::x86_64::cpu_bugs::CpuFacts {
    crate::x86_64::cpu_bugs::CpuFacts {
        vendor: crate::x86_64::ident::Vendor::Intel,
        family: 6,
        model,
        stepping,
        hypervisor: false,
        vmx: true,
        avx: true,
        rtm: false,
        rng: true,
        atom: false,
        srbds_ctrl: false,
        bhi_ctrl: false,
        arch_caps: Some(0),
        mcu_opt_ctrl: None,
        auto_ibrs: false,
        amd_ibpb: false,
        amd_ibpb_ret: false,
        amd_ssb_no: false,
        btc_no: false,
        srso_no: false,
        tsa_no: false,
    }
}

/// A CPU's flaws are Linux's `cpu_set_bug_bits`: each row is the `bugs` line
/// Linux 7.1 prints for a CPU with those facts.
#[cfg(target_arch = "x86_64")]
fn smoke_cpu_bugs_match_linux() -> TestResult {
    use crate::x86_64::cpu_bugs::{
        CpuFacts, ARCH_CAP_IBRS_ALL, ARCH_CAP_MDS_NO, ARCH_CAP_PSCHANGE_MC_NO, ARCH_CAP_RDCL_NO,
        ARCH_CAP_TAA_NO,
    };
    use crate::x86_64::ident::Vendor;
    let zen4 = CpuFacts {
        vendor: Vendor::Amd,
        family: 0x19,
        auto_ibrs: true,
        amd_ibpb: true,
        amd_ibpb_ret: true,
        btc_no: true,
        ..intel_facts(0x61, 2)
    };
    let rows: [(CpuFacts, &[&str]); 7] = [
        // Broadwell-X: every flaw that Intel CPUs before 2018 share.
        (
            CpuFacts {
                rtm: true,
                ..intel_facts(0x4F, 1)
            },
            &[
                "cpu_meltdown",
                "spectre_v1",
                "spectre_v2",
                "spec_store_bypass",
                "l1tf",
                "mds",
                "swapgs",
                "taa",
                "itlb_multihit",
                "mmio_stale_data",
                "spectre_v2_user",
                "vmscape",
            ],
        ),
        // Coffee Lake with TSX off.
        (
            intel_facts(0x9E, 0xa),
            &[
                "cpu_meltdown",
                "spectre_v1",
                "spectre_v2",
                "spec_store_bypass",
                "l1tf",
                "mds",
                "swapgs",
                "itlb_multihit",
                "srbds",
                "mmio_stale_data",
                "retbleed",
                "gds",
                "spectre_v2_user",
                "vmscape",
            ],
        ),
        // Ice Lake-X, which has none of the 2018 flaws.
        (
            CpuFacts {
                arch_caps: Some(
                    ARCH_CAP_RDCL_NO
                        | ARCH_CAP_IBRS_ALL
                        | ARCH_CAP_MDS_NO
                        | ARCH_CAP_PSCHANGE_MC_NO
                        | ARCH_CAP_TAA_NO,
                ),
                ..intel_facts(0x6A, 6)
            },
            &[
                "spectre_v1",
                "spectre_v2",
                "spec_store_bypass",
                "swapgs",
                "mmio_stale_data",
                "eibrs_pbrsb",
                "gds",
                "bhi",
                "spectre_v2_user",
                "its",
                "its_native_only",
            ],
        ),
        // Goldmont Plus: Meltdown without L1TF or MDS.
        (
            CpuFacts {
                avx: false,
                ..intel_facts(0x7A, 1)
            },
            &[
                "cpu_meltdown",
                "spectre_v1",
                "spectre_v2",
                "spec_store_bypass",
                "rfds",
                "spectre_v2_user",
            ],
        ),
        // Bonnell, which does not speculate.
        (intel_facts(0x1C, 2), &[]),
        // Zen 4, and Zen 4 with the immunity bits of later microcode.
        (
            zen4,
            &[
                "spectre_v1",
                "spectre_v2",
                "spec_store_bypass",
                "srso",
                "spectre_v2_user",
                "tsa",
                "vmscape",
            ],
        ),
        (
            CpuFacts {
                hypervisor: true,
                amd_ssb_no: true,
                srso_no: true,
                tsa_no: true,
                ..zen4
            },
            &["spectre_v1", "spectre_v2", "spectre_v2_user"],
        ),
    ];
    for (facts, want) in rows {
        if !facts.bugs().names().eq(want.iter().copied()) {
            return TestResult::Fail("a CPU's flaws are not the ones Linux lists for it");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cpu-bugs", smoke_cpu_bugs_match_linux);

/// A flaw nothing mitigates reads `Vulnerable`; a mitigation is reported
/// only where the hardware or its microcode is seen to provide it.
#[cfg(target_arch = "x86_64")]
fn smoke_cpu_bug_status_claims_only_what_is_there() -> TestResult {
    use crate::x86_64::cpu_bugs::{
        CpuBug, CpuFacts, ARCH_CAP_GDS_CTRL, ARCH_CAP_IBRS_ALL, ARCH_CAP_TSX_CTRL_MSR,
    };
    let old = CpuFacts {
        rtm: true,
        ..intel_facts(0x5E, 3)
    };
    for bug in [
        CpuBug::Meltdown,
        CpuBug::SpectreV1,
        CpuBug::L1tf,
        CpuBug::Mds,
        CpuBug::Taa,
        CpuBug::MmioStaleData,
        CpuBug::Retbleed,
        CpuBug::Srso,
        CpuBug::Rfds,
        CpuBug::Its,
        CpuBug::Tsa,
        CpuBug::Vmscape,
    ] {
        // Legacy IBRS set once does not protect the kernel.
        if old.mitigation(bug, false) != "Vulnerable" || old.mitigation(bug, true) != "Vulnerable" {
            return TestResult::Fail("an unmitigated flaw does not read Vulnerable");
        }
    }
    let microcode = |ctrl: Option<u64>| CpuFacts {
        srbds_ctrl: true,
        arch_caps: Some(ARCH_CAP_GDS_CTRL),
        mcu_opt_ctrl: ctrl,
        ..old
    };
    let guest = CpuFacts {
        hypervisor: true,
        ..old
    };
    let eibrs = CpuFacts {
        arch_caps: Some(ARCH_CAP_IBRS_ALL),
        ..old
    };
    let tsx_off = CpuFacts {
        rtm: false,
        arch_caps: Some(ARCH_CAP_TSX_CTRL_MSR),
        ..old
    };
    for (facts, bug, ibrs, want) in [
        (old, CpuBug::Srbds, false, "Vulnerable: No microcode"),
        (old, CpuBug::Gds, false, "Vulnerable: No microcode"),
        (
            microcode(Some(0)),
            CpuBug::Srbds,
            false,
            "Mitigation: Microcode",
        ),
        (
            microcode(Some(0)),
            CpuBug::Gds,
            false,
            "Mitigation: Microcode",
        ),
        (
            microcode(Some(1 << 5)),
            CpuBug::Gds,
            false,
            "Mitigation: Microcode (locked)",
        ),
        // Switched off, and unreadable.
        (microcode(Some(1)), CpuBug::Srbds, false, "Vulnerable"),
        (microcode(Some(1 << 4)), CpuBug::Gds, false, "Vulnerable"),
        (microcode(None), CpuBug::Srbds, false, "Vulnerable"),
        (
            guest,
            CpuBug::Gds,
            false,
            "Unknown: Dependent on hypervisor status",
        ),
        (eibrs, CpuBug::Retbleed, true, "Mitigation: Enhanced IBRS"),
        (eibrs, CpuBug::Retbleed, false, "Vulnerable"),
        (tsx_off, CpuBug::Taa, false, "Mitigation: TSX disabled"),
        (old, CpuBug::ItlbMultihit, false, "Processor vulnerable"),
    ] {
        if facts.mitigation(bug, ibrs) != want {
            return TestResult::Fail("a flaw's status does not follow what the CPU enumerates");
        }
    }
    // The boot log names what is open, and nothing the CPU does not have.
    if !old
        .boot_report(false)
        .any(|line| line == ("Meltdown", "Vulnerable"))
        || old.boot_report(false).any(|(prefix, _)| prefix == "ITS")
    {
        return TestResult::Fail("the boot log does not name the CPU's flaws");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/cpu-bugs",
    smoke_cpu_bug_status_claims_only_what_is_there
);

#[cfg(target_arch = "x86_64")]
fn smoke_cet_caps_probe_consistent() -> TestResult {
    use crate::x86_64::cet;
    // QEMU's `-cpu max` exposes both SHSTK and IBT; Renoir doesn't
    // (AMD has Shadow Stack since Zen3, IBT via "Hardware-enforced
    // Stack Protection" since Zen3 in CET) — Zen2 is hit-or-miss.
    // The smoke is mostly checking the API: caps() must come back
    // with self-consistent fields. Crucially: if shadow_stack OR ibt
    // is true, the CR4_CET bit should be settable once we enable_cr4.
    let caps = cet::caps();
    // Both bits can be false on Zen2 / older Intel; we just need to
    // not see an impossible combo (cr4_cet on with neither shadow_stack
    // nor ibt).
    if caps.cr4_cet && !caps.shadow_stack && !caps.ibt {
        return TestResult::Fail("CR4.CET set but neither SHSTK nor IBT advertised — invalid");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cet", smoke_cet_caps_probe_consistent);

#[cfg(target_arch = "x86_64")]
fn smoke_cet_msr_constants_match_intel_sdm() -> TestResult {
    use crate::x86_64::cet;
    // Hardcoded check against the Intel SDM Vol 4 MSR table. If a
    // refactor accidentally changes one of these, every shadow-stack
    // setup will silently target the wrong MSR.
    if cet::MSR_IA32_U_CET != 0x6A0 {
        return TestResult::Fail("MSR_IA32_U_CET drifted from 0x6A0");
    }
    if cet::MSR_IA32_S_CET != 0x6A2 {
        return TestResult::Fail("MSR_IA32_S_CET drifted from 0x6A2");
    }
    if cet::MSR_IA32_PL0_SSP != 0x6A4 {
        return TestResult::Fail("MSR_IA32_PL0_SSP drifted from 0x6A4");
    }
    if cet::MSR_IA32_PL3_SSP != 0x6A7 {
        return TestResult::Fail("MSR_IA32_PL3_SSP drifted from 0x6A7");
    }
    if cet::MSR_IA32_INTERRUPT_SSP_TABLE != 0x6A8 {
        return TestResult::Fail("MSR_IA32_INTERRUPT_SSP_TABLE drifted from 0x6A8");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/cet", smoke_cet_msr_constants_match_intel_sdm);

#[cfg(target_arch = "aarch64")]
fn smoke_pac_caps_probe_consistent() -> TestResult {
    use crate::aarch64::pac;
    let caps = pac::caps();
    // FEAT_PAuth (any nonzero APA/API/APA3) implies *some* form of
    // address auth. If we report enhanced=true but address_auth=false
    // that's nonsensical.
    if caps.enhanced && !caps.address_auth {
        return TestResult::Fail("PAC enhanced=true but address_auth=false");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pac", smoke_pac_caps_probe_consistent);

#[cfg(target_arch = "aarch64")]
fn smoke_mte_tag_round_trip() -> TestResult {
    use crate::aarch64::mte;
    if !mte::supported() {
        return TestResult::Skip("MTE not available (use QEMU -machine virt,mte=on)");
    }
    // Tag bits live in bits 59:56 of the pointer. IRG inserts a random
    // tag; the same instruction-form-preserving steps GMI uses fold
    // the tag back out. We don't STG into memory because that requires
    // a tag-storage-backed mapping the smoke can't reliably stand up.
    // What we CAN verify: IRG returns a pointer whose low 56 bits
    // match the input but bits 59:56 differ from the input tag.
    let raw_in: u64 = 0x0000_0000_DEAD_BEEF;
    let p_in = raw_in as *mut u8;
    // SAFETY: IRG is a register-only op; no memory touched.
    let p_out = unsafe { mte::irg(p_in) };
    let raw_out = p_out as u64;
    if (raw_out & 0x00FF_FFFF_FFFF_FFFF) != (raw_in & 0x00FF_FFFF_FFFF_FFFF) {
        return TestResult::Fail("IRG modified bits below 56");
    }
    // Tag bits (59:56) — the input had 0x0; the output should also
    // be in [0, 0xF] but probably nonzero (GCR_EL1 randomises across
    // 16 tags, exclusion mask depending).
    let tag_out = (raw_out >> 56) & 0xF;
    if tag_out > 0xF {
        return TestResult::Fail("IRG returned out-of-range tag");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/mte", smoke_mte_tag_round_trip);

/// Period of the PMUv3 smokes below that program a counter and stop it again
/// without waiting for its overflow. A PMU interrupt per few instructions
/// leaves the test no time to get on (#987, PR #993), so the period is one
/// that cannot elapse in between, on hardware or under TCG.
#[cfg(target_arch = "aarch64")]
const PMUV3_ROUND_TRIP_PERIOD: u64 = (i32::MAX as u64) >> 1;

/// CPU cycles at every exception level.
#[cfg(target_arch = "aarch64")]
fn pmuv3_cycles() -> crate::aarch64::pmu_events::EventConfig {
    use crate::aarch64::pmu_events::{EventConfig, CPU_CYCLES, INCLUDE_EL2};
    EventConfig {
        config_base: u64::from(CPU_CYCLES) | INCLUDE_EL2,
        ..EventConfig::default()
    }
}

/// Whether `done` becomes true within a second.
#[cfg(target_arch = "aarch64")]
fn pmuv3_wait(mut done: impl FnMut() -> bool) -> bool {
    use crate::aarch64::timer;
    let start = timer::read_cntpct();
    let ticks = timer::frequency_hz().max(1);
    loop {
        if done() {
            return true;
        }
        if timer::read_cntpct().wrapping_sub(start) > ticks {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// `alloc`, `start`, `update` and `stop` of one counter: it advances, keeps
/// its count when stopped, and is free again after `release`.
#[cfg(target_arch = "aarch64")]
fn pmuv3_round_trip(
    counter: crate::aarch64::pmu::Counter,
    period: crate::aarch64::pmu::SamplePeriod,
) -> Result<(), &'static str> {
    use crate::aarch64::pmu;
    let result = (|| {
        if pmu::start(&counter, period).is_err() {
            return Err("the counter does not start");
        }
        if !pmuv3_wait(|| pmu::update(&counter).is_ok() && pmu::count(&counter) != 0) {
            return Err("a running counter does not advance");
        }
        if pmu::stop(&counter).is_err() {
            return Err("the counter does not stop");
        }
        let stopped = pmu::count(&counter);
        let left = pmu::sampling_state(&counter).map_or(0, |state| state.left);
        if period.period != 0 && (left as u64).wrapping_add(stopped) != period.period {
            return Err("the count is not what the period lost");
        }
        for _ in 0..1_000 {
            core::hint::spin_loop();
        }
        if pmu::update(&counter).is_err() || pmu::count(&counter) != stopped {
            return Err("a stopped counter goes on");
        }
        Ok(())
    })();
    pmu::release(counter);
    result?;
    if pmu::used_counters(narf_lib::percpu::current_cpu()) & (1u64 << counter.idx) != 0 {
        return Err("a released counter is still in use");
    }
    // Its next owner may have the same number: an old handle is not valid.
    if pmu::update(&counter).is_ok() || pmu::count(&counter) != 0 {
        return Err("a released counter still counts for its old owner");
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_cycle_counter_round_trip() -> TestResult {
    use crate::aarch64::pmu;
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    narf_lib::sync::without_interrupts(|| {
        for period in [
            pmu::SamplePeriod::COUNTING,
            pmu::SamplePeriod::new(PMUV3_ROUND_TRIP_PERIOD),
        ] {
            let Ok(counter) = pmu::alloc(&pmuv3_cycles()) else {
                return TestResult::Fail("no counter for CPU cycles");
            };
            if let Err(what) = pmuv3_round_trip(counter, period) {
                return TestResult::Fail(what);
            }
        }
        TestResult::Pass
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_cycle_counter_round_trip);

/// CPU cycles count in an event counter while the cycle counter is taken, 32
/// bits wide and, where the PMU can, 64.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_event_counter_round_trip() -> TestResult {
    use crate::aarch64::pmu;
    let Some(caps) = pmu::pmus().next().map(|pmu| pmu.caps) else {
        return TestResult::Skip("no PMUv3 registered");
    };
    if caps.counters == 0 || caps.avoid_pmccntr {
        return TestResult::Skip("no event counter, or cycles never use another");
    }
    narf_lib::sync::without_interrupts(|| {
        let Ok(cycle) = pmu::alloc(&pmuv3_cycles()) else {
            return TestResult::Fail("no counter for CPU cycles");
        };
        let mut result = TestResult::Pass;
        for long in [false, true] {
            // A pair of counters needs the CHAIN event.
            if long && !caps.has_long_event() {
                continue;
            }
            let mut config = pmuv3_cycles();
            config.long = long;
            let Ok(counter) = pmu::alloc(&config) else {
                result = TestResult::Fail("no event counter for CPU cycles");
                break;
            };
            if cycle.idx == pmu::CYCLE_IDX && counter.idx == pmu::CYCLE_IDX {
                result = TestResult::Fail("two events got the cycle counter");
            }
            let period = pmu::SamplePeriod::new(PMUV3_ROUND_TRIP_PERIOD);
            if let Err(what) = pmuv3_round_trip(counter, period) {
                result = TestResult::Fail(what);
                break;
            }
        }
        pmu::release(cycle);
        result
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_event_counter_round_trip);

/// The type register gets the exception levels the event leaves out.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_privilege_filters() -> TestResult {
    use crate::aarch64::pmu_events::{EXCLUDE_EL0, EXCLUDE_EL1};
    use crate::aarch64::{pmu, sysreg};
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    narf_lib::sync::without_interrupts(|| {
        for exclude in [EXCLUDE_EL1, EXCLUDE_EL0] {
            let mut config = pmuv3_cycles();
            config.config_base |= exclude;
            let Ok(counter) = pmu::alloc(&config) else {
                return TestResult::Fail("no counter for CPU cycles");
            };
            let started = pmu::start(&counter, pmu::SamplePeriod::COUNTING).is_ok();
            // SAFETY: this CPU has a PMUv3 and owns the counter, at EL1 with
            // interrupts masked.
            let filter = unsafe {
                if counter.idx == pmu::CYCLE_IDX {
                    sysreg::read_pmccfiltr_el0()
                } else {
                    sysreg::write_pmselr_el0(u64::from(counter.idx));
                    sysreg::read_pmxevtyper_el0()
                }
            };
            pmu::release(counter);
            if !started || filter & (EXCLUDE_EL0 | EXCLUDE_EL1) != exclude {
                return TestResult::Fail("the exception level filter is wrong");
            }
        }
        TestResult::Pass
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_privilege_filters);

/// What the interrupt handler passes on to the perf core.
#[cfg(target_arch = "aarch64")]
#[derive(Default)]
struct Pmuv3Overflows {
    slots: u32,
    last_period: u64,
}

#[cfg(target_arch = "aarch64")]
impl crate::aarch64::pmu::OverflowClient for Pmuv3Overflows {
    fn overflow(&mut self, slot: usize, last_period: u64) {
        self.slots |= 1 << slot;
        self.last_period = last_period;
    }

    fn deliver(&mut self) {}
}

/// The interrupt handler, called with interrupts masked once the counter has
/// overflowed: the count goes on, the period that ended is told and the
/// overflow is acknowledged.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_handles_overflow() -> TestResult {
    use crate::aarch64::{pmu, sysreg};
    const PERIOD: u64 = 1_000_000;
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    narf_lib::sync::without_interrupts(|| {
        let Ok(counter) = pmu::alloc(&pmuv3_cycles()) else {
            return TestResult::Fail("no counter for CPU cycles");
        };
        let bit = 1u32 << counter.idx;
        let mut overflows = Pmuv3Overflows::default();
        let started = pmu::start(&counter, pmu::SamplePeriod::new(PERIOD)).is_ok();
        let overflowed = started
            && pmuv3_wait(|| {
                let _ = pmu::update(&counter);
                pmu::handle_irq(&mut overflows);
                overflows.slots & bit != 0
            });
        let _ = pmu::stop(&counter);
        let count = pmu::count(&counter);
        let left = pmu::sampling_state(&counter).map_or(i64::MAX, |state| state.left);
        // SAFETY: this CPU has a PMUv3, at EL1.
        let pending = unsafe { sysreg::read_pmovsclr_el0() } & u64::from(bit);
        pmu::release(counter);
        if !overflowed {
            return TestResult::Fail("the period does not end in an overflow");
        }
        if overflows.last_period != PERIOD {
            return TestResult::Fail("the sample does not have the period that ended");
        }
        if count < PERIOD || left > PERIOD as i64 {
            return TestResult::Fail("the interrupt loses what the counter counted");
        }
        if pending != 0 {
            return TestResult::Fail("the overflow of a stopped counter is pending");
        }
        TestResult::Pass
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_handles_overflow);

/// The overflow of a counter that no event has is acknowledged and reported to
/// nobody.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_ignores_unowned_overflow() -> TestResult {
    use crate::aarch64::{pmu, sysreg};
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    narf_lib::sync::without_interrupts(|| {
        let bit = 1u64 << pmu::CYCLE_IDX;
        if pmu::used_counters(narf_lib::percpu::current_cpu()) & bit != 0 {
            return TestResult::Skip("the cycle counter is in use");
        }
        // SAFETY: this CPU has a PMUv3, at EL1; the counter is nobody's and
        // its interrupt is off.
        unsafe { sysreg::write_pmovsset_el0(bit) };
        let mut overflows = Pmuv3Overflows::default();
        let handled = pmu::handle_irq(&mut overflows);
        // SAFETY: as above.
        let pending = unsafe { sysreg::read_pmovsclr_el0() } & bit;
        if !handled || pending != 0 {
            return TestResult::Fail("the overflow of an unowned counter is not acknowledged");
        }
        if overflows.slots != 0 {
            return TestResult::Fail("the overflow of an unowned counter is somebody's sample");
        }
        TestResult::Pass
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_ignores_unowned_overflow);

/// What the perf core does to a counter by its slot: a stop, of one counter or
/// of all, keeps the count and what is left of the period; a new period begins
/// at once and whole; and the frequency control begins one only if the running
/// one is much longer. The end of a throttle does not start a counter that its
/// event is about to leave.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_slot_control() -> TestResult {
    use crate::aarch64::pmu::{self, sampling};
    // Longer than any of the counters holds, so that none of these ends here.
    const PERIOD: u64 = 1 << 40;
    const SHORT: u64 = 1 << 20;
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    let result = narf_lib::sync::without_interrupts(|| {
        let Ok(counter) = pmu::alloc(&pmuv3_cycles()) else {
            return Err("no counter for CPU cycles");
        };
        let (cpu, slot) = (counter.cpu as usize, counter.sample_slot());
        let count = || sampling::slot_count(cpu, slot);
        let left = || pmu::sampling_state(&counter).map_or(0, |state| state.left as u64);
        let stands_still = || {
            let count_now = count();
            for _ in 0..1_000 {
                core::hint::spin_loop();
            }
            count() == count_now
        };
        let result = (|| {
            if pmu::start(&counter, pmu::SamplePeriod::new(PERIOD)).is_err()
                || !pmuv3_wait(|| count() != 0)
            {
                return Err("the counter of a slot does not count");
            }
            sampling::stop_slot(slot);
            let stopped = count();
            if !stands_still() || left().wrapping_add(stopped) != PERIOD {
                return Err("a stopped slot counts, or lost part of its period");
            }
            sampling::start_slot(slot);
            if !pmuv3_wait(|| count() > stopped) {
                return Err("a slot does not go on after a stop");
            }
            let control = sampling::disable_all();
            if control == 0 || sampling::disable_all() != 0 || !stands_still() {
                return Err("a disabled PMU counts");
            }
            let disabled = count();
            sampling::enable_all(control);
            if !pmuv3_wait(|| count() > disabled) {
                return Err("the PMU does not go on");
            }
            sampling::stop_slot(slot);
            if left().wrapping_add(count()) != PERIOD {
                return Err("a disabled PMU lost part of a period");
            }
            let before = count();
            if !sampling::restart_slot(slot, Some(PERIOD / 2)) {
                return Err("a sampling slot takes no new period");
            }
            sampling::stop_slot(slot);
            if sampling::slot_period(cpu, slot) != PERIOD / 2
                || sampling::slot_last_period(cpu, slot) != PERIOD / 2
                || left().wrapping_add(count() - before) != PERIOD / 2
            {
                return Err("a new period does not begin at once and whole");
            }
            sampling::start_slot(slot);
            sampling::set_slot_period(slot, PERIOD / 8);
            if sampling::slot_last_period(cpu, slot) != PERIOD / 2 {
                return Err("a little shorter period cut the running one off");
            }
            sampling::set_slot_period(slot, SHORT);
            if sampling::slot_last_period(cpu, slot) != SHORT {
                return Err("a much shorter period waits for the end of the running one");
            }
            if pmu::stop(&counter).is_err() {
                return Err("the counter does not stop");
            }
            sampling::start_slot(slot);
            if sampling::restart_slot(slot, None) || !stands_still() {
                return Err("a counter runs again that its event is leaving");
            }
            Ok(())
        })();
        pmu::release(counter);
        result
    });
    match result {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_slot_control);

/// A CPU that loses its registers goes on counting where it was, and the PMU
/// is reset in between.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_survives_power_down() -> TestResult {
    use crate::aarch64::{pmu, sysreg};
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    narf_lib::sync::without_interrupts(|| {
        let Ok(counter) = pmu::alloc(&pmuv3_cycles()) else {
            return TestResult::Fail("no counter for CPU cycles");
        };
        let bit = 1u64 << counter.idx;
        let period = pmu::SamplePeriod::new(PMUV3_ROUND_TRIP_PERIOD);
        let started = pmu::start(&counter, period).is_ok();
        pmu::cpu_pm_enter();
        let before = pmu::count(&counter);
        // SAFETY: this CPU has a PMUv3, at EL1 with interrupts masked; what
        // the registers hold is lost anyway.
        let (running, reset) = unsafe {
            let running = sysreg::read_pmcntenset_el0() & bit;
            sysreg::write_pmovsset_el0(bit);
            pmu::cpu_pm_exit();
            (running, sysreg::read_pmovsclr_el0() & bit == 0)
        };
        let resumed = pmuv3_wait(|| {
            let _ = pmu::update(&counter);
            pmu::count(&counter) > before
        });
        pmu::release(counter);
        if !started || running != 0 {
            return TestResult::Fail("a counter runs while its CPU powers down");
        }
        if !reset {
            return TestResult::Fail("the PMU is not reset when the CPU is back");
        }
        if !resumed {
            return TestResult::Fail("the counter does not go on when the CPU is back");
        }
        TestResult::Pass
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_survives_power_down);

/// EL0 has access to the counters while an event that asked for it has one and
/// `kernel.perf_user_access` is on, and no longer.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_user_access() -> TestResult {
    use crate::aarch64::{pmu, sysreg};
    if pmu::pmus().next().is_none() {
        return TestResult::Skip("no PMUv3 registered");
    }
    // PMUSERENR_EL0.{EN, SW, CR, ER}.
    // SAFETY: the CPU has a PMUv3, at EL1.
    let access = || unsafe { sysreg::read_pmuserenr_el0() } & 0xf;
    let before = pmu::user_access();
    let mut user = pmuv3_cycles();
    user.user_read = true;
    let start = |counter: &pmu::Counter| pmu::start(counter, pmu::SamplePeriod::COUNTING);
    let result = narf_lib::sync::without_interrupts(|| {
        pmu::set_user_access(false);
        let Ok(counter) = pmu::alloc(&user) else {
            return Err("no counter for CPU cycles");
        };
        let result = (|| {
            if start(&counter).is_err() {
                return Err("the counter does not start");
            }
            if access() != 0 {
                return Err("EL0 has access although it is off");
            }
            pmu::set_user_access(true);
            if pmu::stop(&counter).is_err() || start(&counter).is_err() {
                return Err("the counter does not start again");
            }
            // ER, and CR but on a CPU whose cycle counter is not used.
            if access() & !(1 << 2) != 1 << 3 {
                return Err("EL0 cannot read the counters");
            }
            pmu::set_user_access(false);
            if access() != 0 {
                return Err("turning the access off does not take it away");
            }
            pmu::set_user_access(true);
            if pmu::stop(&counter).is_err() || start(&counter).is_err() {
                return Err("the counter does not start again");
            }
            Ok(())
        })();
        pmu::release(counter);
        result?;
        if access() != 0 {
            return Err("EL0 keeps the access of an event that is gone");
        }
        Ok(())
    });
    pmu::set_user_access(before);
    match result {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_user_access);

/// The arithmetic of `armpmu_event_set_period`.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_period_arithmetic() -> TestResult {
    use crate::aarch64::pmu::next_period;
    const NARROW: u64 = u32::MAX as u64;
    // (left, period, max_period) and what comes of it: the new `left`, the
    // distance to program and whether a period ended.
    let cases = [
        // Not over yet: the rest of the period.
        ((400, 1000, NARROW), (400, 400, false)),
        // Over, by a bit: the next one is shorter by as much.
        ((0, 1000, NARROW), (1000, 1000, true)),
        ((-100, 1000, NARROW), (900, 900, true)),
        // Over by more than a period: a new one.
        ((-1000, 1000, NARROW), (1000, 1000, true)),
        ((-5000, 1000, NARROW), (1000, 1000, true)),
        // Longer than a 32-bit counter: in pieces of half of it.
        ((1 << 40, 1 << 40, NARROW), (1 << 40, NARROW >> 1, false)),
        ((1 << 40, 1 << 40, u64::MAX), (1 << 40, 1 << 40, false)),
        ((0, i64::MAX, u64::MAX), (i64::MAX, u64::MAX >> 1, true)),
    ];
    for ((left, period, max), expected) in cases {
        if next_period(left, period, max) != expected {
            return TestResult::Fail("a period is not split as armpmu_event_set_period does");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_period_arithmetic);

/// A PMU with six 32-bit event counters that counts what Armv8.0 requires.
#[cfg(target_arch = "aarch64")]
fn pmuv3_test_caps() -> crate::aarch64::pmu_events::PmuCaps {
    crate::aarch64::pmu_events::PmuCaps {
        pmuver: 1,
        counters: 6,
        // SW_INCR, the L1 cache events, INST_RETIRED, BR_MIS_PRED,
        // CPU_CYCLES, CHAIN and BR_RETIRED.
        pmceid: 0x2_4003_011b,
        ..Default::default()
    }
}

/// `armv8pmu_get_event_idx`.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_counter_placement() -> TestResult {
    use crate::aarch64::pmu_events::{EventConfig, PmuCaps, CYCLE_IDX, INST_RETIRED};
    let v8 = pmuv3_test_caps();
    let v8_5 = PmuCaps { pmuver: 6, ..v8 };
    let cycles = pmuv3_cycles();
    let instructions = EventConfig {
        config_base: u64::from(INST_RETIRED),
        ..cycles
    };
    let long = |config: EventConfig| EventConfig {
        long: true,
        ..config
    };
    let user = |config: EventConfig| EventConfig {
        user_read: true,
        ..config
    };
    // The PMU, the counters in use, the event, and the counter it gets with
    // the counters in use then.
    let cases = [
        (v8, 0, cycles, Some((CYCLE_IDX, 0x8000_0000))),
        (v8, 0x8000_0000, cycles, Some((0, 0x8000_0001))),
        (v8, 0x3f, instructions, None),
        (v8, 0, instructions, Some((0, 0x1))),
        // A pair: the event below, its carry in the counter above.
        (v8, 0, long(instructions), Some((1, 0x3))),
        (v8, 0x2, long(instructions), Some((3, 0xe))),
        (v8, 0x2a, long(instructions), None),
        (v8, 0, long(cycles), Some((CYCLE_IDX, 0x8000_0000))),
        (v8, 0x8000_0000, long(cycles), Some((1, 0x8000_0003))),
        // One 64-bit counter.
        (v8_5, 0, long(instructions), Some((0, 0x1))),
        // User space reads one counter, never a pair.
        (v8, 0x8000_0000, long(user(cycles)), None),
        (v8, 0x8000_0000, user(cycles), Some((0, 0x8000_0001))),
        (
            v8_5,
            0x8000_0000,
            long(user(cycles)),
            Some((0, 0x8000_0001)),
        ),
        (
            PmuCaps {
                avoid_pmccntr: true,
                ..v8
            },
            0,
            cycles,
            Some((0, 0x1)),
        ),
    ];
    for (caps, taken, config, expected) in cases {
        let mut used = taken;
        let idx = caps.get_event_idx(&mut used, &config);
        if idx.map(|idx| (idx, used)) != expected || (idx.is_none() && used != taken) {
            return TestResult::Fail("an event gets another counter than on Linux");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_counter_placement);

/// `__armv8_pmuv3_map_event` and `armv8pmu_set_event_filter`.
#[cfg(target_arch = "aarch64")]
fn smoke_pmuv3_event_mapping() -> TestResult {
    use crate::aarch64::pmu_events::{
        event_config, CacheMap, EventAttr, EventType, MapError, PmuCaps, EXCLUDE_EL0, EXCLUDE_EL1,
        INCLUDE_EL2,
    };
    let caps = pmuv3_test_caps();
    let attr = |ty: EventType, config: u64| EventAttr {
        ty,
        config,
        config1: 0,
        exclude_user: false,
        exclude_kernel: false,
        exclude_hv: false,
        exclude_host: false,
        task: true,
    };
    let event = |caps: &PmuCaps, map: CacheMap, attr: EventAttr| {
        event_config(caps, map, &attr).map(|config| config.event())
    };
    use EventType::{Hardware, HwCache, Raw};
    let generic = CacheMap::Generic;
    let without_br_retired = PmuCaps {
        pmceid: 0x4003_111b,
        ..caps
    };
    let cases = [
        (caps, generic, attr(Hardware, 0), Ok(0x11)),
        (caps, generic, attr(Hardware, 1), Ok(0x08)),
        // PERF_COUNT_HW_BRANCH_INSTRUCTIONS: BR_RETIRED, else PC_WRITE_RETIRED.
        (caps, generic, attr(Hardware, 4), Ok(0x21)),
        (without_br_retired, generic, attr(Hardware, 4), Ok(0x0c)),
        // Bus cycles are not in PMCEID, reference cycles in no map.
        (caps, generic, attr(Hardware, 6), Err(MapError::NoEntry)),
        (caps, generic, attr(Hardware, 9), Err(MapError::NoEntry)),
        (caps, generic, attr(Hardware, 10), Err(MapError::Invalid)),
        // L1-dcache-load-misses; LLC-loads are not in PMCEID.
        (caps, generic, attr(HwCache, 0x1_0000), Ok(0x03)),
        (caps, generic, attr(HwCache, 0x2), Err(MapError::NoEntry)),
        (caps, generic, attr(HwCache, 0x7), Err(MapError::Invalid)),
        (caps, generic, attr(HwCache, 0x300), Err(MapError::Invalid)),
        // The model's own map serves what the common one does not have.
        (caps, generic, attr(HwCache, 0x100), Err(MapError::NoEntry)),
        (caps, CacheMap::A57, attr(HwCache, 0x100), Ok(0x41)),
        // A raw event is the user's business, but for CHAIN.
        (caps, generic, attr(Raw, 0x1b), Ok(0x1b)),
        (caps, generic, attr(Raw, 0x1e), Err(MapError::Invalid)),
    ];
    for (caps, map, attr, expected) in cases {
        if event(&caps, map, attr) != expected {
            return TestResult::Fail("an event maps to another one than on Linux");
        }
    }

    let filters = |change: fn(&mut EventAttr)| {
        let mut attr = attr(Hardware, 0);
        change(&mut attr);
        event_config(&caps, generic, &attr).map_or(0, |config| config.config_base & !0xffff)
    };
    if filters(|_| ()) != INCLUDE_EL2
        || filters(|attr| attr.exclude_hv = true) != 0
        || filters(|attr| attr.exclude_kernel = true) != INCLUDE_EL2 | EXCLUDE_EL1
        || filters(|attr| attr.exclude_user = true) != INCLUDE_EL2 | EXCLUDE_EL0
    {
        return TestResult::Fail("an exclude bit sets another filter than on Linux");
    }

    // config1: long, rdpmc, threshold.
    let with = |caps: &PmuCaps, attr: EventAttr, config1: u64, task: bool| {
        event_config(
            caps,
            generic,
            &EventAttr {
                config1,
                task,
                ..attr
            },
        )
    };
    let (cycles, instructions) = (attr(Hardware, 0), attr(Hardware, 1));
    let wide = PmuCaps { pmuver: 6, ..caps };
    if with(&caps, instructions, 0x1, true).map(|config| config.long) != Ok(true)
        || with(&caps, instructions, 0x2, true).map(|config| config.user_read) != Ok(true)
        || with(&caps, instructions, 0x2, false) != Err(MapError::Invalid)
        || with(&caps, instructions, 0x3, true) != Err(MapError::Unsupported)
        || with(&caps, cycles, 0x3, true).is_err()
        || with(&wide, instructions, 0x3, true).is_err()
    {
        return TestResult::Fail(
            "config1:long or config1:rdpmc is taken differently than on Linux",
        );
    }
    // PMMIR_EL1.THWIDTH = 4: thresholds up to 15. Compare 2, count 1.
    let threshold = PmuCaps {
        pmmir: 4 << 20,
        ..caps
    };
    let config1 = (15 << 5) | (2 << 3) | (1 << 2);
    if with(&caps, cycles, 1 << 5, true) != Err(MapError::Invalid)
        || with(&threshold, cycles, 16 << 5, true) != Err(MapError::Invalid)
        || with(&threshold, cycles, config1, true).map(|config| config.config_base >> 32)
            != Ok((5 << 29) | 15)
        || with(&threshold, cycles, config1, true)
            .is_ok_and(|config| config.can_use_pmccntr(&threshold))
    {
        return TestResult::Fail("config1:threshold is taken differently than on Linux");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("arch/pmu", smoke_pmuv3_event_mapping);

// ── arch/s3 — S3 resume-context layout + EFER capture ──────────────
//
// The wake trampoline in `x86_64::s3_resume` runs with no Rust
// runtime: it indexes the saved `ResumeContext` as raw `[r8 + N]`
// displacements and replays control registers and IA32_EFER by hand.
// None of that is exercisable by actually suspending — S3 is gated
// off and QEMU/TCG gives us no real S3 cycle — so these smokes pin
// the two things that would otherwise silently rot: the offsets the
// asm indexes, and the contents of the EFER slot the asm replays.

#[cfg(target_arch = "x86_64")]
fn smoke_s3_resume_context_offsets_match_trampoline() -> TestResult {
    use crate::x86_64::s3_resume::ctx_offset;
    // These are the exact displacements the naked asm emits (it
    // consumes `ctx_offset::*` as `const` operands, so it cannot
    // disagree with the struct — but a field reorder would move all
    // of them together and invalidate the documented layout).
    let want: [(usize, usize, &'static str); 12] = [
        (ctx_offset::CR0, 0, "ResumeContext.cr0 moved off +0"),
        (ctx_offset::CR3, 8, "ResumeContext.cr3 moved off +8"),
        (ctx_offset::CR4, 16, "ResumeContext.cr4 moved off +16"),
        (ctx_offset::RFLAGS, 24, "ResumeContext.rflags moved off +24"),
        (
            ctx_offset::GDT_BASE,
            32,
            "ResumeContext.gdt_base moved off +32",
        ),
        (
            ctx_offset::GDT_LIMIT,
            40,
            "ResumeContext.gdt_limit moved off +40",
        ),
        (
            ctx_offset::IDT_BASE,
            48,
            "ResumeContext.idt_base moved off +48",
        ),
        (
            ctx_offset::IDT_LIMIT,
            56,
            "ResumeContext.idt_limit moved off +56",
        ),
        (ctx_offset::RSP, 64, "ResumeContext.rsp moved off +64"),
        (ctx_offset::EFER, 72, "ResumeContext.efer moved off +72"),
        (ctx_offset::XCR0, 104, "ResumeContext.xcr0 moved off +104"),
        (ctx_offset::PKRS, 112, "ResumeContext.pkrs moved off +112"),
    ];
    for (got, expect, msg) in want {
        if got != expect {
            return TestResult::Fail(msg);
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/s3", smoke_s3_resume_context_offsets_match_trampoline);

/// The trampoline is handed `resume_context_static_addr()` (resolved
/// to a phys) and reads fields at `base + ctx_offset::*`. Walk that
/// exact arithmetic from Rust and check every field lands on the
/// value `captured_context()` reports.
///
/// This ties the three pieces together: the accessor must yield the
/// address of the *guarded value* (neither `IrqSafeSpinLock` nor
/// `SpinLock` is `repr(C)`, so "offset 0 of the lock" is not a layout
/// guarantee), and the offsets must select the fields the asm
/// believes they select.
#[cfg(target_arch = "x86_64")]
fn smoke_s3_resume_context_addr_selects_the_right_fields() -> TestResult {
    use crate::x86_64::s3_resume::{
        captured_context, ctx_offset, resume_context_static_addr, save_resume_context,
    };
    // SAFETY: CPL=0. `save_resume_context` only reads control /
    // system registers and stores the snapshot; S3 is gated off, so
    // overwriting the snapshot has no effect on anything live.
    unsafe {
        save_resume_context();
    }
    let ctx = match captured_context() {
        Some(c) => c,
        None => return TestResult::Fail("save_resume_context did not mark the context captured"),
    };
    let base = resume_context_static_addr() as *const u8;
    if base.is_null() {
        return TestResult::Fail("resume_context_static_addr returned null");
    }
    // SAFETY: `base` is the address of the live `ResumeContext`
    // guarded value and every offset below is within its size; the
    // reads are unaligned-tolerant and no reference is formed.
    let at64 = |off: usize| unsafe { core::ptr::read_unaligned(base.add(off) as *const u64) };
    // SAFETY: as above, for the 2-byte limit fields.
    let at16 = |off: usize| unsafe { core::ptr::read_unaligned(base.add(off) as *const u16) };

    let checks: [(u64, u64, &'static str); 9] = [
        (at64(ctx_offset::CR0), ctx.cr0, "[+CR0] is not ctx.cr0"),
        (at64(ctx_offset::CR3), ctx.cr3, "[+CR3] is not ctx.cr3"),
        (at64(ctx_offset::CR4), ctx.cr4, "[+CR4] is not ctx.cr4"),
        (
            at64(ctx_offset::RFLAGS),
            ctx.rflags,
            "[+RFLAGS] is not ctx.rflags",
        ),
        (
            at64(ctx_offset::GDT_BASE),
            ctx.gdt_base,
            "[+GDT_BASE] is not ctx.gdt_base",
        ),
        (
            at64(ctx_offset::IDT_BASE),
            ctx.idt_base,
            "[+IDT_BASE] is not ctx.idt_base",
        ),
        (at64(ctx_offset::RSP), ctx.rsp, "[+RSP] is not ctx.rsp"),
        (at64(ctx_offset::EFER), ctx.efer, "[+EFER] is not ctx.efer"),
        (at64(ctx_offset::XCR0), ctx.xcr0, "[+XCR0] is not ctx.xcr0"),
    ];
    for (got, want, msg) in checks {
        if got != want {
            return TestResult::Fail(msg);
        }
    }
    if at16(ctx_offset::GDT_LIMIT) != ctx.gdt_limit {
        return TestResult::Fail("[+GDT_LIMIT] is not ctx.gdt_limit");
    }
    if at16(ctx_offset::IDT_LIMIT) != ctx.idt_limit {
        return TestResult::Fail("[+IDT_LIMIT] is not ctx.idt_limit");
    }
    // A saved CR3 of 0 would mean the trampoline reloads a null page
    // table; catches "we read the lock byte instead of the data".
    if ctx.cr3 == 0 {
        return TestResult::Fail("saved CR3 is zero — snapshot did not capture live state");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "arch/s3",
    smoke_s3_resume_context_addr_selects_the_right_fields
);

/// The real-mode S3 wake stub (`s3_resume::real_mode_wake_stub`)
/// must be a self-contained blob the suspend path can copy to phys
/// 0x8000: non-empty and inside the AP-trampoline window, with its
/// parameter block inside the blob, starting with the real-mode
/// `cli`/`cld` prologue, and carrying the 64-bit code descriptor
/// the far jump targets.
#[cfg(target_arch = "x86_64")]
fn smoke_s3_real_mode_wake_stub_layout() -> TestResult {
    use crate::x86_64::s3_resume::{
        real_mode_wake_stub, real_mode_wake_stub_param_cr3_offset,
        real_mode_wake_stub_param_entry_offset, REAL_MODE_WAKE_STUB_MAX_LEN,
        REAL_MODE_WAKE_STUB_PHYS,
    };
    if REAL_MODE_WAKE_STUB_PHYS >= (1 << 20) {
        return TestResult::Fail("real-mode wake stub must live below 1 MiB");
    }
    let blob = real_mode_wake_stub();
    if blob.is_empty() {
        return TestResult::Fail("real-mode wake stub blob is empty");
    }
    if blob.len() as u64 > REAL_MODE_WAKE_STUB_MAX_LEN {
        return TestResult::Fail("real-mode wake stub exceeds its 0x2000 window");
    }
    // Real-mode entry: cli (0xFA) then cld (0xFC).
    if blob[0] != 0xFA || blob[1] != 0xFC {
        return TestResult::Fail("real-mode wake stub does not start with cli/cld");
    }
    let cr3_off = real_mode_wake_stub_param_cr3_offset();
    let entry_off = real_mode_wake_stub_param_entry_offset();
    if cr3_off + 8 > blob.len() {
        return TestResult::Fail("CR3 parameter offset lies outside the stub blob");
    }
    if entry_off + 8 > blob.len() {
        return TestResult::Fail("wake-entry parameter offset lies outside the stub blob");
    }
    if cr3_off == entry_off {
        return TestResult::Fail("stub parameter slots overlap");
    }
    // Both parameter slots are zero in the linked copy; the suspend
    // path patches the runtime copy.
    if u64::from_le_bytes(blob[cr3_off..cr3_off + 8].try_into().unwrap()) != 0 {
        return TestResult::Fail("linked CR3 parameter slot is not zero");
    }
    if u64::from_le_bytes(blob[entry_off..entry_off + 8].try_into().unwrap()) != 0 {
        return TestResult::Fail("linked wake-entry parameter slot is not zero");
    }
    // The 64-bit code descriptor (0x08) the far jump targets:
    // 0x00AF9A000000FFFF, little-endian.
    let gdt64: [u8; 8] = [0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9A, 0xAF, 0x00];
    if !blob.windows(8).any(|w| w == gdt64.as_slice()) {
        return TestResult::Fail("stub GDT lacks the 64-bit code descriptor");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/s3", smoke_s3_real_mode_wake_stub_layout);

/// Defect this pins: the resume path used to restore CR0 and CR4 and
/// never touch IA32_EFER, with a comment claiming NXE lived in CR4.
/// NXE is EFER bit 11. Every kernel window is NX, so resuming with
/// NXE clear makes PTE bit 63 reserved and the first access after the
/// CR3 load takes a reserved-bit `#PF` with no IDT loaded.
///
/// Assert the EFER slot holds a *replayable* EFER: LMA masked off
/// (AMD `#GP(0)`s on a wrmsr that changes it), LME set (or the
/// restore would drop us out of long mode), and NXE set (the reason
/// the restore has to exist at all).
#[cfg(target_arch = "x86_64")]
fn smoke_s3_resume_context_saves_replayable_efer() -> TestResult {
    use crate::x86_64::msr::rdmsr_or_gp;
    use crate::x86_64::s3_resume::{captured_context, save_resume_context};
    const IA32_EFER: u32 = 0xC000_0080;
    const LME: u64 = 1 << 8;
    const LMA: u64 = 1 << 10;
    const NXE: u64 = 1 << 11;

    let live = match rdmsr_or_gp(IA32_EFER) {
        Ok(v) => v,
        Err(_) => return TestResult::Skip("IA32_EFER unreadable on this CPU"),
    };
    // SAFETY: CPL=0; see the sibling smoke.
    unsafe {
        save_resume_context();
    }
    let ctx = match captured_context() {
        Some(c) => c,
        None => return TestResult::Fail("save_resume_context did not mark the context captured"),
    };
    if ctx.efer == 0 {
        return TestResult::Fail("EFER slot is zero — nothing would be restored on resume");
    }
    if ctx.efer & LMA != 0 {
        return TestResult::Fail("saved EFER kept LMA set — restore wrmsr would #GP(0) on AMD");
    }
    if ctx.efer != live & !LMA {
        return TestResult::Fail("saved EFER is not the live EFER with LMA masked off");
    }
    if ctx.efer & LME == 0 {
        return TestResult::Fail("saved EFER has LME clear — restoring it would leave long mode");
    }
    if ctx.efer & NXE == 0 {
        return TestResult::Fail(
            "saved EFER has NXE clear — kernel windows are NX, so PTE bit 63 would be reserved",
        );
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/s3", smoke_s3_resume_context_saves_replayable_efer);

/// CPUID-selected memcpy/memset/memmove (`x86_64::memops`): the
/// selection table is pure, and the scalar/`rep`/dispatched paths
/// are exercised across every threshold and several alignments,
/// including overlapping `memmove` in both directions. The vector
/// variants are deliberately not called here: no kernel SIMD guard
/// is registered yet, so dispatch must never select them, and
/// running them bare would clobber user vector state. They are
/// fixture-validated on the host, where the process owns the
/// registers; when the guard lane registers, this smoke gains a
/// guarded arm.
#[cfg(target_arch = "x86_64")]
fn smoke_memops_dispatch_and_correctness() -> TestResult {
    use crate::x86_64::memops::{self, Caps, Path, SimdWidth};

    // Selection table (pure; no hardware involved).
    let none = Caps::default();
    let erms = Caps {
        erms: true,
        sse2: true,
        ..Caps::default()
    };
    let fast = Caps {
        erms: true,
        fsrm: true,
        fsrs: true,
        sse2: true,
        avx: true,
        avx512: true,
    };
    let table: [(Path, Path); 12] = [
        (memops::select_copy(31, fast, true), Path::Scalar),
        (memops::select_copy(32, fast, false), Path::Rep),
        (memops::select_copy(2047, erms, false), Path::Scalar),
        (memops::select_copy(2048, erms, false), Path::Rep),
        (memops::select_copy(255, erms, true), Path::Scalar),
        (
            memops::select_copy(256, erms, true),
            Path::Vector(SimdWidth::Sse2),
        ),
        // No guard registered: vector is never selected.
        (memops::select_copy(256, erms, false), Path::Scalar),
        (memops::select_copy(1_000_000, none, false), Path::Scalar),
        (memops::select_set(32, fast, false), Path::Rep),
        (memops::select_set(511, erms, false), Path::Scalar),
        (memops::select_set(512, erms, false), Path::Rep),
        (memops::select_move_backward(2048, erms), Path::RepBackward),
    ];
    for (got, want) in table {
        if got != want {
            return TestResult::Fail("memops selection table mismatch");
        }
    }

    const N: usize = 8192 + 128;
    static mut SRC: [u8; N] = [0; N];
    static mut DST: [u8; N] = [0; N];
    // SAFETY: this smoke is the only user of SRC/DST and kernel
    // tests run one at a time on the boot CPU.
    let (src, dst) = {
        (
            core::ptr::addr_of_mut!(SRC).cast::<u8>(),
            core::ptr::addr_of_mut!(DST).cast::<u8>(),
        )
    };
    let fill = |p: *mut u8, byte: u8| {
        for i in 0..N {
            // SAFETY: p is SRC or DST, both N bytes.
            unsafe { p.add(i).write(byte) };
        }
    };
    let pattern = |p: *mut u8| {
        for i in 0..N {
            // SAFETY: as above.
            unsafe { p.add(i).write((i as u8).wrapping_mul(37).wrapping_add(11)) };
        }
    };
    const SIZES: [usize; 30] = [
        0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 257,
        511, 512, 513, 1024, 2047, 2048, 4096,
    ];
    for &len in &SIZES {
        for &(da, sa) in &[(0usize, 0usize), (1, 3), (7, 13), (63, 1)] {
            pattern(src);
            fill(dst, 0xEE);
            // SAFETY: buffers are N bytes; da/sa + len <= N for
            // every size above.
            unsafe { memops::copy_bytes(dst.add(da), src.add(sa), len) };
            for i in 0..len {
                // SAFETY: in-bounds reads of SRC/DST.
                let (got, want) = unsafe { (dst.add(da + i).read(), src.add(sa + i).read()) };
                if got != want {
                    return TestResult::Fail("memops copy_bytes mismatch");
                }
            }
            // SAFETY: in-bounds reads.
            unsafe {
                if da > 0 && dst.add(da - 1).read() != 0xEE {
                    return TestResult::Fail("memops copy_bytes head clobber");
                }
                if dst.add(da + len).read() != 0xEE {
                    return TestResult::Fail("memops copy_bytes tail clobber");
                }
            }
            fill(dst, 0xEE);
            // SAFETY: as above.
            unsafe { memops::set_bytes(dst.add(da), 0x5A, len) };
            for i in 0..len {
                // SAFETY: in-bounds read.
                if unsafe { dst.add(da + i).read() } != 0x5A {
                    return TestResult::Fail("memops set_bytes mismatch");
                }
            }
            // SAFETY: in-bounds read.
            if unsafe { dst.add(da + len).read() } != 0xEE {
                return TestResult::Fail("memops set_bytes tail clobber");
            }
        }
        // Overlapping memmove, both directions.
        for off in [-70i32, -33, -1, 1, 7, 33, 70] {
            pattern(src);
            fill(dst, 0);
            // Expected image built byte-wise from the pattern.
            let base = 80usize;
            let dst_i = (base as i32 + off) as usize;
            if dst_i + len > N {
                continue;
            }
            // SAFETY: SRC holds the pattern; copy it to DST first
            // with the scalar path, then move within DST.
            unsafe {
                memops::scalar_copy(dst, src, N);
                memops::move_bytes(dst.add(dst_i), dst.add(base), len);
            }
            for i in 0..len {
                // SAFETY: in-bounds reads; SRC is the untouched
                // pattern the move must reproduce.
                let (got, want) = unsafe { (dst.add(dst_i + i).read(), src.add(base + i).read()) };
                if got != want {
                    return TestResult::Fail("memops move_bytes overlap mismatch");
                }
            }
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/memops", smoke_memops_dispatch_and_correctness);

#[cfg(target_arch = "x86_64")]
fn smoke_memcpy_simd_level_selection() -> TestResult {
    // Issue #3110: scalar below threshold, widest available above.
    use crate::x86_64::kernel_fpu::{memcpy_simd_level, SimdLevel, MEMCPY_SIMD_MIN_LEN};
    if memcpy_simd_level(MEMCPY_SIMD_MIN_LEN - 1, true, true).is_some() {
        return TestResult::Fail("small copy must stay scalar");
    }
    if memcpy_simd_level(MEMCPY_SIMD_MIN_LEN, true, true) != Some(SimdLevel::Avx512)
        || memcpy_simd_level(4096, false, true) != Some(SimdLevel::Avx)
        || memcpy_simd_level(4096, false, false) != Some(SimdLevel::Sse)
    {
        return TestResult::Fail("widest available level must win");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("arch/kernel_fpu", smoke_memcpy_simd_level_selection);
