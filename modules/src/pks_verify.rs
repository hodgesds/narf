// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Opt-in PKS hardware verification (`pks_verify` boot flag).
//!
//! The domain-isolation design assumes supervisor protection keys
//! behave exactly as the SDM describes: `CPUID(7,0).ECX[31]` gates
//! `CR4.PKS` (bit 24 — not `CR4.PKE`, bit 22, which is the user-mode
//! PKU gate), `IA32_PKRS` (MSR `0x6E1`) carries two rights bits
//! (AD, WD) for each of the 16 keys selected by PTE bits 59..=62,
//! a denied supervisor access raises `#PF` with `PF_PK` (error-code
//! bit 5) set on a present page, and the register is per-logical-
//! processor, so every AP must mirror the BSP's enable before its
//! IDT goes live (the recursive-`#GP` lesson in
//! `frame/src/x86_64/smp.rs` step 1.05).
//!
//! CI exercises only part of that. QEMU TCG has emulated PKS since
//! 6.0 and `-cpu max` advertises it, so a TCG kernel-test boot can
//! select the PKS backend and take real `PF_PK` faults; a KVM boot
//! instead inherits the runner silicon, which on AMD or
//! pre-Sapphire-Rapids Intel has no PKS at all and selects PCID.
//! Either way nothing in CI proves the behaviour on silicon: TCG
//! models the architectural contract, not errata, firmware masking
//! of the CPUID bit, or AP bring-up ordering against a live IDT.
//!
//! This is the instrument for closing that gap on real hardware.
//! It is diagnostics, so it is opt-in twice over: the boot path
//! runs it only when the kernel command line carries `pks_verify`
//! (plus `pks_verify_perf` for the measurement harness), and the
//! kernel-test smoke is the only other caller. A default boot
//! executes none of it. Every step prints one structured serial
//! line (`pks-verify: step=<name> result=PASS|FAIL|SKIP ...`) and
//! the run ends with a single `VERDICT` line, so a hardware boot
//! log can be diffed against `docs/PKS_VERIFICATION.md` without
//! interpretation. A step that cannot execute on this machine —
//! no VMX, CET not enabled by the kernel, the FRAME-close gate
//! refusing — prints `SKIP` with the reason in the line; a SKIP
//! is never counted as a pass, and the verdict line reports the
//! skip count so a `PASS` with skips cannot be read as a full
//! silicon proof. On a machine without PKS — AMD silicon
//! included, so the P14s-class laptops this kernel targets today —
//! the verdict is `SKIP`, never `PASS`: the PCID backend is a
//! different mechanism and this run says nothing about it.
//!
//! Coverage, one step each: live CR4.PKS, the per-CPU CR4 cache,
//! PKRS round-trip, domain-heap windows, own-domain control,
//! cross-domain read/write refusal with exact error codes, live
//! per-AP PKRS readback plus a deliberate cross-domain fault
//! dispatched to every online CPU, WD-only and AD semantics,
//! FRAME-closed trap delivery through the `FrameCloseGate`
//! (refusing honestly while the gate refuses), SMAP and CET
//! interaction, VMX guest PKRS save/restore across entry/exit,
//! S3 resume re-arm (the run registers a wake hook that
//! re-verifies in the same boot and defers a full re-run to task
//! context), and — only under `pks_verify_perf` — a cycle-count
//! harness for the crossing costs. No perf numbers are claimed
//! anywhere until that harness has run on the silicon in
//! question; the harness only prints what it measured.

/// Outcome of one verification run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every executed step passed on a CPU that advertises and
    /// enables PKS. Steps that could not execute are counted in
    /// the verdict line's `steps_skipped`, not hidden.
    Pass,
    /// At least one step failed; the step lines name which.
    Fail,
    /// PKS is absent or not the selected backend, so nothing was
    /// verified. Expected on AMD and pre-Sapphire-Rapids Intel.
    Skip,
}

#[cfg(not(target_arch = "x86_64"))]
mod imp {
    use super::Verdict;

    pub fn run(_perf: bool) -> Verdict {
        narf_console::write_str(
            "pks-verify: step=cpuid result=SKIP detail=not-x86_64\n\
             pks-verify: VERDICT SKIP backend=none steps_passed=0/0 steps_skipped=1\n",
        );
        Verdict::Skip
    }
}

#[cfg(target_arch = "x86_64")]
mod imp {
    use alloc::format;
    use core::alloc::Layout;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use narf_arch::x86_64::probe::{self, Caught};
    use narf_arch::x86_64::{cet, cr, pks, smap, vmx_run};
    use narf_arch::DomainBackend;
    use narf_lib::boundary::{FrameCloseDecision, FrameCloseGate, FrameClosePrerequisites};
    use narf_lib::id::DomainId;
    use narf_memory::domain_heap;

    use super::Verdict;

    // #PF error-code bits (Intel SDM Vol. 3, page-fault error code).
    const PF_P: u64 = 1 << 0;
    const PF_W: u64 = 1 << 1;
    const PF_U: u64 = 1 << 2;
    const PF_PK: u64 = 1 << 5;

    /// The two driver domains whose heap windows the fault steps
    /// use. Keys 9 and 10: neither FRAME (0) nor the reclaimed
    /// FRAME_TCB key (15), so denying one from the other's scope
    /// cannot disturb the stack, IDT, or trap tables the fault
    /// delivery itself needs.
    const OWNER: DomainId = DomainId::DRIVER_0;
    const FOREIGN: DomainId = DomainId::DRIVER_1;

    /// One run at a time: the boot run, the kernel-test smoke and
    /// the post-S3 deferred re-run must not interleave their
    /// deliberate faults or PKRS manipulations.
    static RUNNING: AtomicBool = AtomicBool::new(false);

    /// Step tally. `total` counts executed steps only; skips are
    /// reported separately so they cannot inflate a pass.
    #[derive(Default)]
    struct Tally {
        passed: u32,
        total: u32,
        skipped: u32,
    }

    impl Tally {
        fn step(&mut self, name: &str, ok: bool, detail: &str) {
            self.total += 1;
            if ok {
                self.passed += 1;
            }
            narf_console::write_str(&format!(
                "pks-verify: step={name} result={} {detail}\n",
                if ok { "PASS" } else { "FAIL" }
            ));
        }

        fn skip(&mut self, name: &str, detail: &str) {
            self.skipped += 1;
            narf_console::write_str(&format!("pks-verify: step={name} result=SKIP {detail}\n"));
        }

        fn verdict(&self, backend: DomainBackend) -> Verdict {
            let verdict = if self.passed == self.total {
                Verdict::Pass
            } else {
                Verdict::Fail
            };
            narf_console::write_str(&format!(
                "pks-verify: VERDICT {} backend={backend:?} steps_passed={}/{} \
                 steps_skipped={}\n",
                match verdict {
                    Verdict::Pass => "PASS",
                    Verdict::Fail => "FAIL",
                    Verdict::Skip => "SKIP",
                },
                self.passed,
                self.total,
                self.skipped
            ));
            verdict
        }
    }

    /// One deliberately faulting (or deliberately allowed) volatile
    /// access under the recoverable probe. Interrupts are masked for
    /// the arm/access/disarm window so an IRQ cannot consume the
    /// probe or churn PKRS between arming and the access; the trap
    /// entry widening the fault itself takes is part of what is
    /// being verified and is unaffected by the mask.
    fn probe_access(ptr: *mut u64, write: bool) -> Caught {
        narf_lib::sync::without_interrupts(|| {
            let recovery: u64;
            // SAFETY: LEA of a local label.
            unsafe {
                core::arch::asm!(
                    "lea {r}, [99f + rip]",
                    r = out(reg) recovery,
                    options(nostack, preserves_flags),
                );
            }
            probe::arm(recovery);
            if write {
                // SAFETY: the caller allocated this word in a domain
                // heap window; the access may fault on its key, in
                // which case the armed probe redirects RIP to `99:`
                // instead of taking the fatal path.
                unsafe {
                    core::arch::asm!(
                        "mov qword ptr [{q}], {v}",
                        "99:",
                        q = in(reg) ptr,
                        v = in(reg) 0xA5A5_A5A5_A5A5_A5A5u64,
                        options(nostack),
                    );
                }
            } else {
                // SAFETY: as the write arm.
                unsafe {
                    core::arch::asm!(
                        "mov {t}, qword ptr [{q}]",
                        "99:",
                        q = in(reg) ptr,
                        t = out(reg) _,
                        options(nostack),
                    );
                }
            }
            probe::disarm()
        })
    }

    /// True when `caught` is exactly a supervisor protection-key
    /// refusal: present page, `PF_PK` set, user bit clear, and the
    /// write bit matching the access that was attempted. Anything
    /// else — no fault, a not-present fault, a plain permission
    /// fault — means the fence that fired (or did not) is not PKS.
    fn is_pk_refusal(caught: Caught, write: bool) -> bool {
        caught.vector == Some(14)
            && caught.error_code & PF_P != 0
            && caught.error_code & PF_PK != 0
            && caught.error_code & PF_U == 0
            && (caught.error_code & PF_W != 0) == write
    }

    /// Live CR4 of the executing CPU (not the cache).
    fn live_cr4() -> u64 {
        // SAFETY: MOV from CR4 at CPL=0 is always defined.
        unsafe { cr::read_cr4() }
    }

    // -----------------------------------------------------------------
    // Live per-AP verification, dispatched with smp_call.
    // -----------------------------------------------------------------

    /// Shared probe windows, passed to the AP work function by
    /// pointer (the `smp_call` argument word).
    struct ApProbe {
        owner_word: u64,
        foreign_word: u64,
    }

    /// Runs on the target CPU in interrupt context with interrupts
    /// masked (the `smp_call` contract: short, no locks, no
    /// allocation). Reads the live CR4 and IA32_PKRS, installs the
    /// owner scope, takes the deliberate cross-domain fault plus
    /// the own-domain control, restores the interrupted rights
    /// and verifies the restoration. The result packs into one
    /// word: bit0 live CR4.PKS, bit1 own access ok, bit2 cross
    /// read refused with PF_PK, bit3 PKRS restored, bit4 the
    /// interrupted PKRS allowed FRAME+TCB, bits 8..16 the fault
    /// error code, bits 16..32 the executing CPU id.
    fn ap_probe_here(arg: u64) -> u64 {
        // SAFETY: the caller keeps the ApProbe alive until every
        // dispatched call has returned.
        let probe = unsafe { &*(arg as *const ApProbe) };
        let cpu = narf_arch::current_cpu_id().raw() as u64;
        let mut out = cpu << 16;
        if live_cr4() & cr::CR4_PKS == 0 {
            // No PKS on this AP: RDMSR IA32_PKRS would #GP. Report
            // the missing bit and nothing else; the caller fails
            // the step naming this CPU.
            return out;
        }
        out |= 1 << 0;
        // SAFETY: CR4.PKS is live on this CPU (just checked).
        let initial = unsafe { pks::save() };
        let frame_tcb_allowed =
            initial.0 & 0b11 == 0 && (initial.0 >> (2 * pks::FRAME_TCB_KEY as u32)) & 0b11 == 0;
        if frame_tcb_allowed {
            out |= 1 << 4;
        }
        // SAFETY: PKS live; the owner scope keeps FRAME/TCB and
        // the hardirq stack reachable for trap delivery.
        unsafe { pks::restore(pks::SavedPkrs(pks::pkrs_for_irq(OWNER.raw()))) };
        let own = probe_access(probe.owner_word as *mut u64, false);
        if own.vector.is_none() {
            out |= 1 << 1;
        }
        let cross = probe_access(probe.foreign_word as *mut u64, false);
        if is_pk_refusal(cross, false) {
            out |= 1 << 2;
        }
        out |= (cross.error_code & 0xFF) << 8;
        // SAFETY: restore the interrupted rights before returning
        // to whatever this CPU was doing.
        unsafe { pks::restore(initial) };
        // SAFETY: PKS live.
        if unsafe { pks::save() }.0 == initial.0 {
            out |= 1 << 3;
        }
        out
    }

    fn step_ap_live(tally: &mut Tally, owner_word: *mut u64, foreign_word: *mut u64) {
        let probe = ApProbe {
            owner_word: owner_word as u64,
            foreign_word: foreign_word as u64,
        };
        let online = narf_lib::smp::online_bitmap();
        let mut verified = 0u32;
        let mut failures = alloc::string::String::new();
        for cpu in online.iter() {
            match narf_lib::smp_call::call_on_cpu(
                cpu as u32,
                ap_probe_here,
                core::ptr::addr_of!(probe) as u64,
            ) {
                Ok(r) => {
                    let ran_on = (r >> 16) as usize;
                    let ok = ran_on == cpu && r & 0b1_1111 == 0b1_1111 && (r >> 8) & 0xFF == 0x21;
                    if ok {
                        verified += 1;
                    } else {
                        failures.push_str(&format!(
                            " cpu{cpu}:bits={:#x},err={:#x},ran_on={ran_on}",
                            r & 0xFF,
                            (r >> 8) & 0xFF
                        ));
                    }
                }
                Err(e) => {
                    failures.push_str(&format!(" cpu{cpu}:dispatch={e:?}"));
                }
            }
        }
        let total = online.count() as u32;
        tally.step(
            "ap-live-pkrs-fault",
            verified == total && total > 0,
            &format!("cpus_verified={verified}/{total}{failures}"),
        );
    }

    // -----------------------------------------------------------------
    // FRAME-closed trap delivery, through the gate.
    // -----------------------------------------------------------------

    /// TCB arena chunk keying (#5565): a registry buffer
    /// allocated now must sit on FRAME_TCB-keyed pages when
    /// confinement reclaims key 15. WD-only for key 15 (the
    /// frame-closed shape: trap tables readable, writes
    /// refused) must let reads of the arena word succeed and
    /// refuse its write with PF_PK — a FRAME-keyed or
    /// caller-keyed chunk would accept the write. With
    /// confinement off the arena is dedicated FRAME pages by
    /// design; the step skips naming that state and the
    /// early-pool census, never claiming keying.
    fn step_tcb_arena(tally: &mut Tally, initial: pks::SavedPkrs) {
        let stats = narf_memory::tcb_arena::stats();
        let (fb_total, fb_live, fb_at_install) = narf_lib::tcb_arena::early_pool_stats();
        if !stats.keying {
            tally.skip(
                "tcb-arena-keyed",
                &format!(
                    "detail=confinement-off-or-no-backend arena-dedicated-frame-pages \
                     chunks={} keyed_chunks={} early_total={fb_total} \
                     early_live={fb_live} early_at_install={fb_at_install}",
                    stats.chunks, stats.keyed_chunks
                ),
            );
            return;
        }
        let mut v: narf_lib::tcb_arena::TcbVec<u64> = narf_lib::tcb_arena::TcbVec::new();
        v.push(0x5443_425F_4152_454E);
        if !v.is_arena_backed() {
            tally.step("tcb-arena-keyed", false, "detail=buffer-not-arena-backed");
            return;
        }
        let word = v.as_ptr().cast_mut();
        let wd_tcb = pks::pkrs_for_irq(OWNER.raw()) | (0b01u64 << (2 * pks::FRAME_TCB_KEY as u32));
        // SAFETY: PKS active; key 15 stays readable so trap
        // delivery through the TCB tables works during the
        // deliberate write fault.
        unsafe { pks::restore(pks::SavedPkrs(wd_tcb)) };
        let read = probe_access(word, false);
        let write = probe_access(word, true);
        // SAFETY: restore the caller's rights.
        unsafe { pks::restore(initial) };
        let stats = narf_memory::tcb_arena::stats();
        tally.step(
            "tcb-arena-keyed",
            read.vector.is_none() && is_pk_refusal(write, true) && stats.keyed_chunks > 0,
            &format!(
                "read_vector={:?} write_vector={:?} write_error_code={:#x} \
                 chunks={} keyed_chunks={} live_bytes={} early_total={fb_total} \
                 early_live={fb_live} early_at_install={fb_at_install}",
                read.vector,
                write.vector,
                write.error_code,
                stats.chunks,
                stats.keyed_chunks,
                stats.live_bytes
            ),
        );
    }

    fn step_frame_closed(tally: &mut Tally, foreign_word: *mut u64) {
        // The honest prerequisite record today: nothing is claimed
        // met, so the gate refuses and the step skips with the
        // mask. The probe does not fabricate a record to force
        // closure — when a domain's record legitimately flips (its
        // own PR, with the live trap-table verification the gate
        // shape carries), this same code path executes the closed
        // trap. `enter_gated` additionally verifies the executing
        // stack is domain-keyed and swaps domain-keyed trap stacks
        // into the TSS before narrowing, and downgrades to
        // BackendCannotClose if either is missing.
        let gate = FrameCloseGate {
            enabled: true,
            prerequisites: FrameClosePrerequisites::NONE,
        };
        // Learn the gate verdict first, with no probe armed: a
        // refusal enters the ordinary scope and drops it, and
        // nothing in that path may consume a probe.
        // SAFETY: the gate decides; ordinary scope entry/exit is
        // the domain module's contract.
        let (scope, decision) =
            unsafe { narf_scheduler::domain_scope::BuiltinDomainScope::enter_gated(OWNER, gate) };
        drop(scope);
        if decision != FrameCloseDecision::Close {
            match decision {
                FrameCloseDecision::Refused { missing_mask } => {
                    tally.skip(
                        "frame-closed-trap-delivery",
                        &format!(
                            "detail=frame-close-gate-refused missing_mask={missing_mask:#x} \
                             probe-not-entered"
                        ),
                    );
                }
                other => {
                    tally.skip(
                        "frame-closed-trap-delivery",
                        &format!("detail=frame-close-gate-{other:?} probe-not-entered"),
                    );
                }
            }
            return;
        }
        // Close: arm the recoverable probe BEFORE re-entering,
        // because the probe cell is FRAME memory, unreachable
        // once FRAME closes. The recovery label is inside the
        // closed window below; trap entry widens rights for the
        // handler, which consumes the probe and returns to the
        // label with the interrupted (closed) rights restored.
        let (decision, live_pkrs, caught) = narf_lib::sync::without_interrupts(|| {
            let recovery: u64;
            // SAFETY: LEA of a local label.
            unsafe {
                core::arch::asm!(
                    "lea {r}, [98f + rip]",
                    r = out(reg) recovery,
                    options(nostack, preserves_flags),
                );
            }
            probe::arm(recovery);
            // SAFETY: the gate returned Close above with the
            // honest record; inside the closed scope the only
            // memory touched is the domain stack (locals) and the
            // foreign window (the deliberate fault); no FRAME
            // global, heap or format machinery.
            let (scope, decision) = unsafe {
                narf_scheduler::domain_scope::BuiltinDomainScope::enter_gated(OWNER, gate)
            };
            let mut live_pkrs = 0u64;
            if decision == FrameCloseDecision::Close {
                // Inlined, as `recovery` names the label in here.
                live_pkrs = scope.run_closed(
                    #[inline(always)]
                    || {
                        let pkrs: u64;
                        // SAFETY: closed scope live; RDMSR IA32_PKRS and
                        // the foreign load are the whole window. The load
                        // must fault PF_PK, delivered through the
                        // read-only TCB tables onto the domain trap stack.
                        unsafe {
                            core::arch::asm!(
                                "mov ecx, 0x6e1",
                                "rdmsr",
                                "mov {pkrs:e}, eax",
                                "mov {t}, qword ptr [{q}]",
                                "98:",
                                pkrs = out(reg) pkrs,
                                q = in(reg) foreign_word,
                                t = out(reg) _,
                                out("ecx") _,
                                out("edx") _,
                                options(nostack),
                            );
                        }
                        pkrs
                    },
                );
            }
            drop(scope);
            (decision, live_pkrs, probe::disarm())
        });
        match decision {
            FrameCloseDecision::Close => {
                let expected = pks::pkrs_for_frame_closed(OWNER.raw());
                tally.step(
                    "frame-closed-trap-delivery",
                    live_pkrs == expected && is_pk_refusal(caught, false),
                    &format!(
                        "live_pkrs={live_pkrs:#010x} expected={expected:#010x} \
                         vector={:?} error_code={:#x}",
                        caught.vector, caught.error_code
                    ),
                );
            }
            other => {
                // The verdict changed between the two entries
                // (stack keying / trap-stack swap raced): report
                // the skip honestly rather than claim delivery.
                tally.skip(
                    "frame-closed-trap-delivery",
                    &format!("detail=frame-close-gate-changed-{other:?}"),
                );
            }
        }
    }

    // -----------------------------------------------------------------
    // SMAP / CET interaction.
    // -----------------------------------------------------------------

    fn step_smap(tally: &mut Tally, owner_word: *mut u64, foreign_word: *mut u64) {
        if !smap::supported() {
            tally.skip(
                "smap-pks-interaction",
                "detail=smap-not-advertised-by-cpuid",
            );
            return;
        }
        if !smap::is_enabled() {
            // Boot enables SMAP on every supporting CPU; finding it
            // off here is a finding, not a skip.
            tally.step(
                "smap-pks-interaction",
                false,
                "detail=smap-supported-but-cr4-smap-clear",
            );
            return;
        }
        // Inside a STAC window (EFLAGS.AC set) the cross-domain
        // supervisor page must still refuse with PF_PK: AC opens
        // user pages, it does not bypass protection keys. The own
        // window must still read, and AC must be clear afterwards.
        let scope = crate::domain::enter(OWNER);
        // SAFETY: SMAP supported and enabled; the bracket is the
        // sanctioned user-access window, closed on every path.
        let (own, cross, ac_inside) = unsafe {
            smap::with_user_access(|| {
                (
                    probe_access(owner_word, false),
                    probe_access(foreign_word, false),
                    smap::read_ac(),
                )
            })
        };
        crate::domain::exit(scope);
        tally.step(
            "smap-pks-interaction",
            own.vector.is_none()
                && is_pk_refusal(cross, false)
                && ac_inside
                && !smap::read_ac()
                && live_cr4() & (cr::CR4_PKS | smap::CR4_SMAP) == (cr::CR4_PKS | smap::CR4_SMAP),
            &format!(
                "ac_inside={ac_inside} ac_after={} cross_error_code={:#x}",
                smap::read_ac(),
                cross.error_code
            ),
        );
    }

    fn step_cet(tally: &mut Tally, foreign_word: *mut u64) {
        let caps = cet::caps();
        if !caps.cr4_cet {
            // The kernel does not enable CET today; enabling it
            // from a diagnostic (shadow-stack pages, PL0 SSP, IBT
            // landing pads) is not this instrument's call. The
            // probe executes as soon as boot enables CET.
            tally.skip(
                "cet-pks-interaction",
                &format!(
                    "detail=cet-not-enabled-by-kernel shadow_stack={} ibt={}",
                    caps.shadow_stack, caps.ibt
                ),
            );
            return;
        }
        // CET live: IA32_S_CET reads back, the cross-domain fault
        // still refuses with PF_PK (not #CP), and trap delivery +
        // probe recovery return through the shadow stack.
        // SAFETY: CR4.CET set (caps just read it live).
        let s_cet = unsafe { cet::read_s_cet() };
        let scope = crate::domain::enter(OWNER);
        let cross = probe_access(foreign_word, false);
        crate::domain::exit(scope);
        tally.step(
            "cet-pks-interaction",
            is_pk_refusal(cross, false),
            &format!(
                "s_cet={s_cet:#x} shadow_stack={} ibt={} cross_error_code={:#x}",
                caps.shadow_stack, caps.ibt, cross.error_code
            ),
        );
    }

    // -----------------------------------------------------------------
    // VMX guest PKRS save/restore.
    // -----------------------------------------------------------------

    /// Static VMX pages for the probe (VMXON, VMCS, MSR bitmap,
    /// EPT x4, guest RAM), exclusively held under `VMX_BUSY`.
    #[repr(align(4096))]
    struct VmxPage(#[allow(dead_code)] [u8; 4096]);
    static mut VMX_PAGES: [VmxPage; 8] = [const { VmxPage([0; 4096]) }; 8];
    static VMX_BUSY: AtomicBool = AtomicBool::new(false);

    fn step_vmx(tally: &mut Tally, initial: pks::SavedPkrs) {
        use vmx_run::{PayloadPages, PinnedPage, Probe, VmxError};
        match vmx_run::probe() {
            Probe::NotSupported => {
                tally.skip("vmx-guest-pkrs", "detail=vmx-not-advertised");
                return;
            }
            Probe::FirmwareDisabled => {
                tally.skip(
                    "vmx-guest-pkrs",
                    "detail=vmx-firmware-disabled-feature-control-locked-off",
                );
                return;
            }
            Probe::Unlocked | Probe::Ready => {}
        }
        if VMX_BUSY.swap(true, Ordering::AcqRel) {
            tally.skip("vmx-guest-pkrs", "detail=vmx-probe-already-running");
            return;
        }
        let base = core::ptr::addr_of_mut!(VMX_PAGES) as *mut VmxPage;
        let mut pages = [PinnedPage {
            virt: core::ptr::null_mut(),
            phys: 0,
        }; 8];
        let mut translated = true;
        for (i, slot) in pages.iter_mut().enumerate() {
            // SAFETY: VMX_BUSY gives this run exclusive use of the
            // static pages; each is 4 KiB aligned by repr.
            let virt = unsafe { base.add(i) } as *mut u8;
            // SAFETY: CPL=0; static kernel pages are mapped.
            match unsafe { vmx_run::translate_kernel_va(virt as u64) } {
                Some(phys) if phys % 4096 == 0 => *slot = PinnedPage { virt, phys },
                _ => translated = false,
            }
        }
        if !translated {
            VMX_BUSY.store(false, Ordering::Release);
            tally.skip(
                "vmx-guest-pkrs",
                "detail=cannot-translate-probe-pages-to-phys",
            );
            return;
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
        // Distinct host and guest values, so a leak in either
        // direction is visible: host runs the owner scope, the
        // guest field starts and is then rewritten to patterns
        // no host scope uses.
        const GUEST_INITIAL: u64 = 0x5555_5555;
        const GUEST_MID: u64 = 0xAAAA_AAAA;
        let host_pattern = pks::pkrs_for_irq(OWNER.raw());
        // SAFETY: PKS active; FRAME/TCB/owner allowed throughout.
        unsafe { pks::restore(pks::SavedPkrs(host_pattern)) };
        // SAFETY: CPL=0, pages pinned by being static and held
        // under VMX_BUSY; the probe masks interrupts for its
        // bounded run. Note: on an unlocked part this locks
        // IA32_FEATURE_CONTROL with VMXON enabled, as the payload
        // fixture does — opt-in diagnostics only.
        let result = unsafe { vmx_run::run_pkrs_probe(payload_pages, GUEST_INITIAL, GUEST_MID) };
        // SAFETY: restore the caller's rights whatever happened.
        unsafe { pks::restore(initial) };
        VMX_BUSY.store(false, Ordering::Release);
        match result {
            Ok(outcome) if !outcome.pkrs_load_controls => {
                tally.skip(
                    "vmx-guest-pkrs",
                    &format!(
                        "detail=pkrs-load-controls-not-offered exits={}",
                        outcome.exits
                    ),
                );
            }
            Ok(outcome) => {
                tally.step(
                    "vmx-guest-pkrs",
                    outcome.guest_pkrs_after == Some(GUEST_MID)
                        && outcome.host_pkrs_after == Some(host_pattern)
                        && outcome.host_pkrs_preserved_each_exit,
                    &format!(
                        "exits={} guest_pkrs_after={:#010x} host_pkrs_after={:#010x} \
                         host_preserved_each_exit={}",
                        outcome.exits,
                        outcome.guest_pkrs_after.unwrap_or(0),
                        outcome.host_pkrs_after.unwrap_or(0),
                        outcome.host_pkrs_preserved_each_exit
                    ),
                );
            }
            Err(
                e @ (VmxError::MissingControl(_)
                | VmxError::AlreadyEnabled
                | VmxError::IncompatibleHostCr),
            ) => {
                tally.skip("vmx-guest-pkrs", &format!("detail=vmx-unavailable {e:?}"));
            }
            Err(e) => {
                tally.step(
                    "vmx-guest-pkrs",
                    false,
                    &format!("detail=vmx-probe-failed {e:?}"),
                );
            }
        }
    }

    // -----------------------------------------------------------------
    // S3 resume re-arm.
    // -----------------------------------------------------------------

    /// Windows kept alive for the wake hook, which runs with
    /// interrupts off before the suspending thread resumes and
    /// must not allocate. Zero until the first run arms them.
    static S3_OWNER_WORD: AtomicU64 = AtomicU64::new(0);
    static S3_FOREIGN_WORD: AtomicU64 = AtomicU64::new(0);
    static S3_RESUMES: AtomicU64 = AtomicU64::new(0);

    /// Wake-continuation hook (registered by `step_s3_arm`).
    /// Re-verifies the replayed CR4.PKS/IA32_PKRS pair on the
    /// boot CPU in the same boot that suspended — live CR4, PKRS
    /// against the captured pre-suspend value, own access and
    /// the deliberate cross-domain fault — then defers a full
    /// instrument re-run (per-AP dispatch included) to task
    /// context, since APs have not resumed here.
    extern "C" fn s3_reverify_hook() {
        let owner = S3_OWNER_WORD.load(Ordering::Acquire);
        let foreign = S3_FOREIGN_WORD.load(Ordering::Acquire);
        if owner == 0 || foreign == 0 {
            return;
        }
        let resume = S3_RESUMES.fetch_add(1, Ordering::AcqRel) + 1;
        let cr4 = live_cr4();
        if cr4 & cr::CR4_PKS == 0 {
            narf_console::write_str(&format!(
                "pks-verify: step=s3-resume-reverify result=FAIL resume={resume} \
                 cr4={cr4:#x} detail=cr4-pks-clear-after-resume\n"
            ));
            return;
        }
        // SAFETY: CR4.PKS live after resume (just checked).
        let live_pkrs = unsafe { pks::save() };
        let captured = narf_arch::x86_64::s3_resume::captured_context();
        let pkrs_matches_captured = captured.is_some_and(|ctx| ctx.pkrs == live_pkrs.0);
        // SAFETY: PKS live; owner scope keeps FRAME/TCB reachable.
        unsafe { pks::restore(pks::SavedPkrs(pks::pkrs_for_irq(OWNER.raw()))) };
        let own = probe_access(owner as *mut u64, false);
        let cross = probe_access(foreign as *mut u64, false);
        // SAFETY: restore the resumed rights.
        unsafe { pks::restore(live_pkrs) };
        let ok = pkrs_matches_captured && own.vector.is_none() && is_pk_refusal(cross, false);
        narf_console::write_str(&format!(
            "pks-verify: step=s3-resume-reverify result={} resume={resume} cr4={cr4:#x} \
             live_pkrs={:#010x} captured_pkrs={:#010x} cross_error_code={:#x}\n",
            if ok { "PASS" } else { "FAIL" },
            live_pkrs.0,
            captured.map_or(0, |ctx| ctx.pkrs),
            cross.error_code
        ));
        // Full re-run once tasks thaw and APs are back; the
        // instrument's own RUNNING guard serialises it.
        narf_scheduler::spawn(async {
            let _ = run(false);
        });
    }

    fn step_s3_arm(tally: &mut Tally, layout: Layout) {
        if S3_OWNER_WORD.load(Ordering::Acquire) == 0 {
            // Leaked on purpose: the wake hook must find these
            // windows without allocating, across any number of
            // suspend cycles in this boot.
            match (
                domain_heap::alloc(layout, OWNER),
                domain_heap::alloc(layout, FOREIGN),
            ) {
                (Some(owner), Some(foreign)) => {
                    S3_OWNER_WORD.store(owner as u64, Ordering::Release);
                    S3_FOREIGN_WORD.store(foreign as u64, Ordering::Release);
                }
                _ => {
                    tally.step(
                        "s3-resume-rearm",
                        false,
                        "detail=resume-window-allocation-refused",
                    );
                    return;
                }
            }
        }
        narf_arch::x86_64::s3_resume::set_reverify_hook(s3_reverify_hook);
        tally.step(
            "s3-resume-rearm",
            narf_arch::x86_64::s3_resume::reverify_hook_armed(),
            &format!(
                "detail=wake-hook-registered resumes_so_far={}",
                S3_RESUMES.load(Ordering::Acquire)
            ),
        );
    }

    // -----------------------------------------------------------------
    // Perf harness (opt-in: pks_verify_perf).
    // -----------------------------------------------------------------

    fn measure(iterations: u64, mut op: impl FnMut()) -> u64 {
        // Warm the path once so the first fault / MSR access does
        // not land in the timed window.
        op();
        let start = narf_arch::x86_64::tsc::rdtsc();
        for _ in 0..iterations {
            op();
        }
        narf_arch::x86_64::tsc::rdtsc().wrapping_sub(start)
    }

    fn perf_line(op: &str, iterations: u64, total_cycles: u64) {
        narf_console::write_str(&format!(
            "pks-verify-perf: op={op} iterations={iterations} total_cycles={total_cycles} \
             cycles_per_op={}\n",
            total_cycles / iterations.max(1)
        ));
    }

    fn step_perf(tally: &mut Tally, initial: pks::SavedPkrs, foreign_word: *mut u64) {
        // Raw cycle counts only. No silicon claim rides on these
        // lines: under TCG they measure the emulator, and on
        // hardware they are one run's numbers until repeated
        // under the perf protocol.
        const ITERS: u64 = 10_000;
        const FAULT_ITERS: u64 = 1_000;
        let baseline = measure(ITERS, || {
            core::hint::black_box(0u64);
        });
        perf_line("empty-loop", ITERS, baseline);
        // PKRS save+restore pair (RDMSR+WRMSR of the same value).
        let save_restore = measure(ITERS, || {
            // SAFETY: PKS active for the whole run.
            unsafe {
                let saved = pks::save();
                pks::restore(saved);
            }
        });
        perf_line("pkrs-save-restore", ITERS, save_restore);
        // Domain scope enter+exit (the crossing a driver dispatch
        // pays), from the caller's rights back to the caller's.
        let scope_pair = measure(ITERS, || {
            let scope = crate::domain::enter(OWNER);
            crate::domain::exit(scope);
        });
        perf_line("domain-scope-enter-exit", ITERS, scope_pair);
        // Deliberate cross-domain fault + probe recovery: trap
        // delivery, entry widening, handler, iret.
        let scope = crate::domain::enter(OWNER);
        let mut refusals = 0u64;
        let fault = measure(FAULT_ITERS, || {
            if is_pk_refusal(probe_access(foreign_word, false), false) {
                refusals += 1;
            }
        });
        crate::domain::exit(scope);
        perf_line("cross-domain-fault-recovery", FAULT_ITERS, fault);
        // SAFETY: PKS active; the harness must not leak rights.
        let restored = unsafe { pks::save() }.0 == initial.0;
        tally.step(
            "perf-harness",
            restored && refusals > FAULT_ITERS / 2,
            &format!(
                "detail=cycles-printed-above fault_refusals={refusals} pkrs_restored={restored}"
            ),
        );
    }

    pub fn run(perf: bool) -> Verdict {
        if RUNNING.swap(true, Ordering::AcqRel) {
            narf_console::write_str("pks-verify: step=run result=SKIP detail=already-running\n");
            return Verdict::Skip;
        }
        let verdict = run_inner(perf);
        RUNNING.store(false, Ordering::Release);
        verdict
    }

    fn run_inner(perf: bool) -> Verdict {
        // SAFETY: CPUID is always legal at CPL=0.
        let feats = unsafe { narf_arch::x86_64::Features::probe() };
        let backend = narf_arch::effective_backend();
        if !feats.pks || backend != DomainBackend::Pks || !pks::is_active() {
            narf_console::write_str(&format!(
                "pks-verify: step=cpuid result=SKIP cpuid_pks={} backend={backend:?} \
                 pks_active={} detail=no-pks-backend-nothing-verified\n",
                feats.pks,
                pks::is_active()
            ));
            narf_console::write_str(&format!(
                "pks-verify: VERDICT SKIP backend={backend:?} steps_passed=0/0 steps_skipped=1\n"
            ));
            return Verdict::Skip;
        }

        let mut tally = Tally::default();

        // The executing CPU really has CR4.PKS set, live and in
        // the per-CPU cache the trap prefix trusts; the two must
        // agree. CR4.PKE is reported, not required: it gates
        // user-mode PKU, a separate feature.
        let cached = cr::cached_cr4();
        let live = live_cr4();
        tally.step(
            "cr4-pks",
            live & cr::CR4_PKS != 0 && cached & cr::CR4_PKS != 0,
            &format!(
                "cr4_live={live:#x} cr4_cached={cached:#x} cr4_pke={} cpu={}",
                live & cr::CR4_PKE != 0,
                narf_arch::current_cpu_id().raw()
            ),
        );

        // Every online CPU's cached CR4 carries PKS. This is the
        // cache; the live per-AP registers are checked by
        // ap-live-pkrs-fault below. A missing cache bit is exactly
        // the state that made the trap prefix RDMSR a nonexistent
        // MSR, so it stays as the cheap boot-log check.
        let online = narf_lib::smp::online_bitmap();
        let mut cpus_with_pks = 0u32;
        for cpu in online.iter() {
            if cpu < cr::NARF_X86_PER_CPU_CR4.len()
                && cr::NARF_X86_PER_CPU_CR4[cpu].load(Ordering::Acquire) & cr::CR4_PKS != 0
            {
                cpus_with_pks += 1;
            }
        }
        tally.step(
            "ap-cr4-cache",
            cpus_with_pks == online.count() as u32,
            &format!("cpus_with_cr4_pks={cpus_with_pks}/{}", online.count()),
        );

        // SAFETY: PKS is active on this CPU (checked above), so
        // RDMSR/WRMSR IA32_PKRS is defined.
        let initial = unsafe { pks::save() };

        // PKRS round-trip: a written rights bitmap reads back
        // bit-for-bit in the defined 32 bits. The pattern denies
        // only the foreign key, so FRAME/TCB/stack stay reachable
        // for the whole step.
        let pattern = pks::pkrs_for_irq(OWNER.raw()) | (0b11u64 << (2 * FOREIGN.raw() as u32));
        // SAFETY: as above; `pattern` keeps FRAME and TCB allowed.
        unsafe { pks::restore(pks::SavedPkrs(pattern)) };
        // SAFETY: as above.
        let readback = unsafe { pks::save() }.0;
        // SAFETY: restore the caller's rights before any other step.
        unsafe { pks::restore(initial) };
        tally.step(
            "pkrs-roundtrip",
            readback == pattern && readback >> 32 == 0,
            &format!("written={pattern:#010x} readback={readback:#010x}"),
        );

        // Domain-heap windows for the fault steps. `is_protected`
        // must agree the pages carry keys; an unprotected window
        // would make every fault step below vacuous.
        let layout = Layout::from_size_align(64, 8).expect("fixed layout");
        let owner_ptr = domain_heap::alloc(layout, OWNER);
        let foreign_ptr = domain_heap::alloc(layout, FOREIGN);
        let (Some(owner_ptr), Some(foreign_ptr)) = (owner_ptr, foreign_ptr) else {
            tally.step("domain-heap-alloc", false, "detail=allocation-refused");
            return tally.verdict(backend);
        };
        let owner_word = owner_ptr.cast::<u64>();
        let foreign_word = foreign_ptr.cast::<u64>();
        tally.step(
            "domain-heap-alloc",
            domain_heap::is_protected(),
            &format!(
                "owner_key={} foreign_key={} protected={}",
                OWNER.raw(),
                FOREIGN.raw(),
                domain_heap::is_protected()
            ),
        );

        // Control: inside the owner's own scope its window is
        // readable and writable, so a refusal below is the key
        // being denied rather than the page being absent.
        let scope = crate::domain::enter(OWNER);
        let control_write = probe_access(owner_word, true);
        let control_read = probe_access(owner_word, false);
        tally.step(
            "own-domain-access",
            control_write.vector.is_none() && control_read.vector.is_none(),
            &format!(
                "write_vector={:?} read_vector={:?}",
                control_write.vector, control_read.vector
            ),
        );

        // The fence: from the owner's scope, reading and writing
        // the foreign window must each refuse with PF_PK. Delivery
        // of these faults also proves the trap path works under
        // narrowed rights — the CPU reads the IDT/GDT/TSS and
        // pushes the frame with the interrupted PKRS before the
        // entry stub widens it.
        let cross_read = probe_access(foreign_word, false);
        tally.step(
            "cross-domain-read-denied",
            is_pk_refusal(cross_read, false),
            &format!(
                "vector={:?} error_code={:#x}",
                cross_read.vector, cross_read.error_code
            ),
        );
        let cross_write = probe_access(foreign_word, true);
        tally.step(
            "cross-domain-write-denied",
            is_pk_refusal(cross_write, true),
            &format!(
                "vector={:?} error_code={:#x}",
                cross_write.vector, cross_write.error_code
            ),
        );
        crate::domain::exit(scope);

        // Live per-AP: work dispatched to every online CPU, each
        // reading its own CR4/IA32_PKRS and taking the deliberate
        // fault on its own trap stack.
        step_ap_live(&mut tally, owner_word, foreign_word);

        // WD-only semantics: the shape `pkrs_for_frame_closed`
        // relies on for the TCB key (readable so the CPU can
        // deliver a trap, not writable). With only WD set for the
        // owner key, reads succeed and writes refuse with PF_PK.
        let wd_only = pks::pkrs_for_irq(OWNER.raw()) | (0b10u64 << (2 * OWNER.raw() as u32));
        // SAFETY: PKS active; FRAME/TCB allowed by `pkrs_for_irq`.
        unsafe { pks::restore(pks::SavedPkrs(wd_only)) };
        let wd_read = probe_access(owner_word, false);
        let wd_write = probe_access(owner_word, true);
        // SAFETY: restore the caller's rights.
        unsafe { pks::restore(initial) };
        tally.step(
            "wd-only-read-allowed-write-denied",
            wd_read.vector.is_none() && is_pk_refusal(wd_write, true),
            &format!(
                "read_vector={:?} write_vector={:?} write_error_code={:#x}",
                wd_read.vector, wd_write.vector, wd_write.error_code
            ),
        );

        // AD semantics: with AD (and WD) set for the owner key,
        // even a read refuses. This is the denial every non-owner
        // scope relies on.
        let ad = pks::pkrs_for_irq(OWNER.raw()) | (0b11u64 << (2 * OWNER.raw() as u32));
        // SAFETY: as the WD step.
        unsafe { pks::restore(pks::SavedPkrs(ad)) };
        let ad_read = probe_access(owner_word, false);
        // SAFETY: restore the caller's rights.
        unsafe { pks::restore(initial) };
        tally.step(
            "ad-read-denied",
            is_pk_refusal(ad_read, false),
            &format!(
                "vector={:?} error_code={:#x}",
                ad_read.vector, ad_read.error_code
            ),
        );

        step_tcb_arena(&mut tally, initial);
        step_frame_closed(&mut tally, foreign_word);
        step_smap(&mut tally, owner_word, foreign_word);
        step_cet(&mut tally, foreign_word);
        step_vmx(&mut tally, initial);
        step_s3_arm(&mut tally, layout);
        if perf {
            step_perf(&mut tally, initial, foreign_word);
        }

        // The run must leave the machine exactly as it found it:
        // a verification that leaks narrowed rights would fault
        // arbitrary later kernel code.
        // SAFETY: PKS active.
        let final_pkrs = unsafe { pks::save() }.0;
        tally.step(
            "pkrs-restored",
            final_pkrs == initial.0,
            &format!("initial={:#010x} final={final_pkrs:#010x}", initial.0),
        );

        // SAFETY: matched alloc/free pairs.
        unsafe {
            domain_heap::free(owner_ptr, layout);
            domain_heap::free(foreign_ptr, layout);
        }

        tally.verdict(backend)
    }
}

/// Run the verification and print the structured verdict lines.
/// Opt-in only: the boot path gates this on the `pks_verify`
/// command-line flag, and the kernel-test smoke is the other
/// caller. See the module docs and `docs/PKS_VERIFICATION.md`.
pub fn run() -> Verdict {
    imp::run(false)
}

/// [`run`] with the perf measurement harness. Boot gates this on
/// `pks_verify_perf`; the kernel-test smoke runs it so the
/// harness cannot rot, without its TCG cycle counts meaning
/// anything about silicon.
pub fn run_with_perf() -> Verdict {
    imp::run(true)
}
