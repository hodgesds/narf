// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Opt-in PKS hardware verification (`pks_verify` boot flag).
//!
//! The domain-isolation design assumes supervisor protection keys
//! behave exactly as the SDM describes: `CPUID(7,0).ECX[31]` gates
//! `CR4.PKS` (bit 24 — not `CR4.PKE`, bit 22, which is the user-mode
//! PKU gate), `IA32_PKRS` (MSR `0x6E1`) carries two rights bits
//! (WD, AD) for each of the 16 keys selected by PTE bits 59..=62,
//! a denied supervisor access raises `#PF` with `PF_PK` (error-code
//! bit 5) set on a present page, and the register is per-logical-
//! processor, so every AP must mirror the BSP's enable before its
//! IDT goes live (the recursive-`#GP` lesson in
//! `frame/src/x86_64/smp.rs` step 1.05).
//!
//! CI exercises only part of that. QEMU TCG has emulated PKS since
//! 6.0 and `-cpu max` advertises it, so a TCG kernel-test boot can
//! select the PKS backend and the cross-domain domain-heap smoke
//! can take a real `PF_PK` fault; a KVM boot instead inherits the
//! runner silicon, which on AMD or pre-Sapphire-Rapids Intel has no
//! PKS at all and selects PCID. Either way nothing in CI proves the
//! behaviour on silicon: TCG models the architectural contract, not
//! errata, firmware masking of the CPUID bit, AP bring-up ordering
//! against a live IDT, S3 resume, or VMX entry/exit PKRS loading.
//! The existing smokes also stop short of the details this module
//! checks: `smoke_domain_heap_cross_domain_access_faults` asserts
//! only the fault vector, not the `PF_PK`/`PF_W` error-code bits,
//! and nothing checks WD-only (read-only) versus AD semantics or
//! the per-CPU CR4 cache the trap prefix trusts.
//!
//! This is the instrument for closing that gap on real hardware.
//! It is diagnostics, so it is opt-in twice over: the boot path
//! runs it only when the kernel command line carries `pks_verify`,
//! and the kernel-test smoke is the only other caller. A default
//! boot executes none of it. Every step prints one structured
//! serial line (`pks-verify: step=<name> result=PASS|FAIL|SKIP
//! ...`) and the run ends with a single `VERDICT` line, so a
//! hardware boot log can be diffed against `docs/PKS_VERIFICATION.md`
//! without interpretation. On a machine without PKS — AMD silicon
//! included, so the P14s-class laptops this kernel targets today —
//! the verdict is `SKIP`, never `PASS`: the PCID backend is a
//! different mechanism and this run says nothing about it.

/// Outcome of one verification run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every step passed on a CPU that advertises and enables PKS.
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

    pub fn run() -> Verdict {
        narf_console::write_str(
            "pks-verify: step=cpuid result=SKIP detail=not-x86_64\n\
             pks-verify: VERDICT SKIP backend=none steps_passed=0/0\n",
        );
        Verdict::Skip
    }
}

#[cfg(target_arch = "x86_64")]
mod imp {
    use alloc::format;
    use core::alloc::Layout;

    use narf_arch::x86_64::probe::{self, Caught};
    use narf_arch::x86_64::{cr, pks};
    use narf_arch::DomainBackend;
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

    fn line(step: &str, ok: bool, detail: &str) {
        narf_console::write_str(&format!(
            "pks-verify: step={step} result={} {detail}\n",
            if ok { "PASS" } else { "FAIL" }
        ));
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

    pub fn run() -> Verdict {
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
                "pks-verify: VERDICT SKIP backend={backend:?} steps_passed=0/0\n"
            ));
            return Verdict::Skip;
        }

        let mut passed = 0u32;
        let mut total = 0u32;
        let mut step = |name: &str, ok: bool, detail: &str| {
            total += 1;
            if ok {
                passed += 1;
            }
            line(name, ok, detail);
        };

        // The executing CPU really has CR4.PKS set, per the per-CPU
        // cache the trap prefix trusts. CR4.PKE is reported, not
        // required: it gates user-mode PKU, a separate feature.
        let cr4 = cr::cached_cr4();
        step(
            "cr4-pks",
            cr4 & cr::CR4_PKS != 0,
            &format!(
                "cr4={cr4:#x} cr4_pke={} cpu={}",
                cr4 & cr::CR4_PKE != 0,
                narf_arch::current_cpu_id().raw()
            ),
        );

        // Every online CPU's cached CR4 carries PKS. This is the
        // cache, not the live register — an AP's IA32_PKRS cannot be
        // read from the BSP — but a missing bit here is exactly the
        // state that made the trap prefix RDMSR a nonexistent MSR,
        // so it is the check that catches an AP-ordering regression
        // from the boot log alone. Live per-AP verification needs a
        // work function on each AP and is a named remainder in
        // docs/PKS_VERIFICATION.md.
        let online = narf_lib::smp::online_count();
        let mut cpus_with_pks = 0u32;
        for cpu in 0..online as usize {
            if cpu < cr::NARF_X86_PER_CPU_CR4.len()
                && cr::NARF_X86_PER_CPU_CR4[cpu].load(core::sync::atomic::Ordering::Acquire)
                    & cr::CR4_PKS
                    != 0
            {
                cpus_with_pks += 1;
            }
        }
        step(
            "ap-cr4-cache",
            cpus_with_pks == online,
            &format!("cpus_with_cr4_pks={cpus_with_pks}/{online}"),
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
        step(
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
            step("domain-heap-alloc", false, "detail=allocation-refused");
            narf_console::write_str(&format!(
                "pks-verify: VERDICT FAIL backend={backend:?} steps_passed={passed}/{total}\n"
            ));
            return Verdict::Fail;
        };
        let owner_word = owner_ptr.cast::<u64>();
        let foreign_word = foreign_ptr.cast::<u64>();
        step(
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
        step(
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
        step(
            "cross-domain-read-denied",
            is_pk_refusal(cross_read, false),
            &format!(
                "vector={:?} error_code={:#x}",
                cross_read.vector, cross_read.error_code
            ),
        );
        let cross_write = probe_access(foreign_word, true);
        step(
            "cross-domain-write-denied",
            is_pk_refusal(cross_write, true),
            &format!(
                "vector={:?} error_code={:#x}",
                cross_write.vector, cross_write.error_code
            ),
        );
        crate::domain::exit(scope);

        // WD-only semantics: the shape `pkrs_for_frame_closed`
        // relies on for the TCB key (readable so the CPU can
        // deliver a trap, not writable). With only WD set for the
        // owner key, reads succeed and writes refuse with PF_PK.
        let wd_only = pks::pkrs_for_irq(OWNER.raw()) | (0b01u64 << (2 * OWNER.raw() as u32));
        // SAFETY: PKS active; FRAME/TCB allowed by `pkrs_for_irq`.
        unsafe { pks::restore(pks::SavedPkrs(wd_only)) };
        let wd_read = probe_access(owner_word, false);
        let wd_write = probe_access(owner_word, true);
        // SAFETY: restore the caller's rights.
        unsafe { pks::restore(initial) };
        step(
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
        step(
            "ad-read-denied",
            is_pk_refusal(ad_read, false),
            &format!(
                "vector={:?} error_code={:#x}",
                ad_read.vector, ad_read.error_code
            ),
        );

        // The run must leave the machine exactly as it found it:
        // a verification that leaks narrowed rights would fault
        // arbitrary later kernel code.
        // SAFETY: PKS active.
        let final_pkrs = unsafe { pks::save() }.0;
        step(
            "pkrs-restored",
            final_pkrs == initial.0,
            &format!("initial={:#010x} final={final_pkrs:#010x}", initial.0),
        );

        // SAFETY: matched alloc/free pairs.
        unsafe {
            domain_heap::free(owner_ptr, layout);
            domain_heap::free(foreign_ptr, layout);
        }

        let verdict = if passed == total {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        narf_console::write_str(&format!(
            "pks-verify: VERDICT {} backend={backend:?} steps_passed={passed}/{total}\n",
            match verdict {
                Verdict::Pass => "PASS",
                Verdict::Fail => "FAIL",
                Verdict::Skip => "SKIP",
            }
        ));
        verdict
    }
}

/// Run the verification and print the structured verdict lines.
/// Opt-in only: the boot path gates this on the `pks_verify`
/// command-line flag, and the kernel-test smoke is the other
/// caller. See the module docs and `docs/PKS_VERIFICATION.md`.
pub fn run() -> Verdict {
    imp::run()
}
