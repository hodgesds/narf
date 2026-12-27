// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 S3 resume context save/restore.
//!
//! On S3 entry the CPU loses CR0/CR3/CR4/RFLAGS, the GDT and IDT
//! registers, and every general-purpose register. On wake the
//! platform firmware jumps to FACS.XFirmwareWakingVector (or
//! the legacy 32-bit FirmwareWakingVector) in long mode with
//! firmware-determined paging.
//!
//! The resume path is:
//!
//!   1. Pre-suspend: save_resume_context() captures the kernel's
//!      CR3 + GDTR + IDTR + RSP into a static struct in identity-
//!      mapped memory, and the speculation-control MSRs (`pm_msr`).
//!   2. Suspend: `acpi::arm_s3_waking_vector(s3_wake_entry)` tells
//!      the firmware where to jump on wake.
//!   3. Wake: firmware enters `s3_wake_entry`. The entry needs to
//!      be `extern "C" naked` with hand-written asm that:
//!      a. Restores IA32_EFER (LME/NXE/SCE) — *before* CR3, since
//!      every kernel window is NX and NXE-clear makes PTE bit 63 a
//!      reserved bit
//!      b. Loads CR3 with the saved kernel page table phys
//!      c. Loads RSP from the saved kernel stack pointer
//!      d. Loads the saved GDTR (lgdt) and IDTR (lidt)
//!      e. Restores CR0 / CR4 / XCR0 / RFLAGS
//!      f. Re-enters the high-half kernel via jmp to a Rust
//!      continuation function.
//!   4. Rust continuation: restores IA32_PAT and the saved
//!      speculation-control MSRs (`pm_msr`), calls
//!      power::resume_all_devices() and returns to the suspending
//!      thread (longjmp-style).
//!
//! Firmware that implements only the legacy 32-bit
//! `FirmwareWakingVector` is entered in real mode instead: the
//! real-mode stub at the end of this module (copied to phys 0x8000
//! by the suspend path, `real_mode_wake_stub()`) walks real →
//! protected → long mode and then jumps to `s3_wake_entry` above.
//! The 64-bit `XFirmwareWakingVector` path needs no stub — the
//! firmware creates the 64-bit execution environment itself.
//!
//! This module owns step (1) and the static struct that holds the
//! captured state, plus step (3)'s naked-asm trampoline and the
//! real-mode stub. XCR0 is saved in step (1) and replayed via
//! `xsetbv` in step (3) — without it every VEX instruction would
//! #UD after resume, because XCR0 resets to 0x1 across S3 while
//! CR4.OSXSAVE is restored (issue #2709).

use core::sync::atomic::{AtomicBool, Ordering};

/// Captured pre-suspend CPU state. All fields are zero pre-capture;
/// `save_resume_context` fills them in.
#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct ResumeContext {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub rflags: u64,
    /// GDT base + limit packed as the 80-bit `lgdt` operand
    /// expects: bits[15:0] = limit; bits[79:16] = base. We
    /// surface the 64-bit base + 16-bit limit separately for
    /// the Rust API and re-pack at restore time.
    pub gdt_base: u64,
    pub gdt_limit: u16,
    /// IDT base + limit, same shape as the GDT pair.
    pub idt_base: u64,
    pub idt_limit: u16,
    /// Kernel-stack pointer the resume trampoline jumps back to.
    pub rsp: u64,
    /// `IA32_EFER` (MSR 0xC000_0080) **with `LMA` (bit 10) masked
    /// off**, exactly as Linux stores `trampoline_header->efer`
    /// (`arch/x86/realmode/init.c`: `tr_efer = efer & ~EFER_LMA`).
    ///
    /// LMA is a status bit the CPU owns; AMD parts `#GP(0)` on a
    /// `wrmsr` that tries to change it, so it must not be replayed.
    ///
    /// Firmware is permitted to clear EFER across S3, and the two
    /// bits that matters most here are `LME` (bit 8 — long mode at
    /// all) and `NXE` (bit 11). Since every kernel window is NX,
    /// resuming with `NXE` clear makes PTE bit 63 a *reserved* bit,
    /// so the first access through any kernel mapping — data or
    /// fetch — takes a reserved-bit `#PF` with no IDT loaded. The
    /// trampoline therefore replays EFER *before* it loads CR3.
    ///
    /// A saved value of 0 means "EFER could not be read" and the
    /// trampoline skips the restore rather than writing 0 (which
    /// would clear `LME` while executing in long mode).
    pub efer: u64,
    /// `IA32_FS_BASE`, `IA32_GS_BASE` and `IA32_KERNEL_GS_BASE`. Lost across
    /// S3 and, for a hibernation image, still the *boot* kernel's after the
    /// restore: its per-CPU block, at its own KASLR slide. The trampoline
    /// restores them right after CR3, before any Rust can reach per-CPU data
    /// through GS.
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
    /// `XCR0` (the extended control register, read via `xgetbv`).
    /// Resets to 0x1 across S3 while CR4.OSXSAVE is restored, so
    /// without a replay every VEX instruction would #UD after
    /// resume (issue #2709). Saved only when the captured CR4 has
    /// OSXSAVE (bit 18); a stored 0 means "unavailable, skip the
    /// restore", the same convention as `efer`.
    pub xcr0: u64,
    /// `IA32_PKRS` at suspend time, meaningful only when the saved
    /// CR4 has PKS (bit 24). Firmware resets PKRS across S3 (and a
    /// hibernation image resumes on a boot kernel that seeded its
    /// own neutral value), while the trampoline restores CR4 with
    /// PKS set: without replaying PKRS the suspending context —
    /// and, through kernel_switch's verbatim rights save, every
    /// task it later dispatches at neutral rights — would run
    /// all-allow for the rest of the boot. The trampoline replays
    /// this immediately after the CR4 restore, before the first
    /// push on the suspending stack under PKS.
    pub pkrs: u64,
}

/// `IA32_EFER` MSR number.
#[cfg(target_arch = "x86_64")]
const IA32_EFER: u32 = 0xC000_0080;

/// `IA32_EFER.LMA` — long-mode-active status bit. Read-only to
/// software; masked out of the saved value so the restore `wrmsr`
/// cannot try to change it.
#[cfg(target_arch = "x86_64")]
const EFER_LMA: u64 = 1 << 10;
#[cfg(target_arch = "x86_64")]
const IA32_FS_BASE: u32 = 0xC000_0100;
#[cfg(target_arch = "x86_64")]
const IA32_GS_BASE: u32 = 0xC000_0101;
#[cfg(target_arch = "x86_64")]
const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Byte offsets of [`ResumeContext`] fields, *derived from the
/// struct* via `offset_of!` and fed to the wake trampoline as
/// `const` asm operands.
///
/// The trampoline runs with no Rust runtime and indexes the saved
/// context as raw `[reg + N]` displacements. Spelling those `N`s as
/// literals in the asm is the classic way to get a silent mismatch
/// when a field is added or reordered — so the asm consumes *these*
/// constants and cannot disagree with the struct by construction.
/// `smoke_s3_resume_context_offsets_match_trampoline` additionally
/// pins them to the numeric layout documented above, so a reorder
/// that keeps asm and struct consistent still has to be deliberate.
#[cfg(target_arch = "x86_64")]
pub mod ctx_offset {
    use super::ResumeContext;
    use core::mem::offset_of;

    pub const CR0: usize = offset_of!(ResumeContext, cr0);
    pub const CR3: usize = offset_of!(ResumeContext, cr3);
    pub const CR4: usize = offset_of!(ResumeContext, cr4);
    pub const RFLAGS: usize = offset_of!(ResumeContext, rflags);
    pub const GDT_BASE: usize = offset_of!(ResumeContext, gdt_base);
    pub const GDT_LIMIT: usize = offset_of!(ResumeContext, gdt_limit);
    pub const IDT_BASE: usize = offset_of!(ResumeContext, idt_base);
    pub const IDT_LIMIT: usize = offset_of!(ResumeContext, idt_limit);
    pub const RSP: usize = offset_of!(ResumeContext, rsp);
    pub const EFER: usize = offset_of!(ResumeContext, efer);
    pub const FS_BASE: usize = offset_of!(ResumeContext, fs_base);
    pub const GS_BASE: usize = offset_of!(ResumeContext, gs_base);
    pub const KERNEL_GS_BASE: usize = offset_of!(ResumeContext, kernel_gs_base);
    pub const XCR0: usize = offset_of!(ResumeContext, xcr0);
    pub const PKRS: usize = offset_of!(ResumeContext, pkrs);
}

// The trampoline builds its 10-byte lgdt/lidt operands by pairing
// `<base>` with `<limit>`; both must be readable as an 8-byte and a
// 2-byte load respectively at the offsets above. Nothing else in the
// asm depends on adjacency, but a `u16` that ceased to be 2-aligned
// would make `mov [rsp], bx` / `mov bx, [reg + LIMIT]` wrong.
#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(ctx_offset::GDT_LIMIT % 2 == 0);
    assert!(ctx_offset::IDT_LIMIT % 2 == 0);
    // Every 8-byte field the trampoline loads with a 64-bit `mov`
    // must be 8-aligned within the struct.
    assert!(ctx_offset::CR0 % 8 == 0);
    assert!(ctx_offset::CR3 % 8 == 0);
    assert!(ctx_offset::CR4 % 8 == 0);
    assert!(ctx_offset::RFLAGS % 8 == 0);
    assert!(ctx_offset::GDT_BASE % 8 == 0);
    assert!(ctx_offset::IDT_BASE % 8 == 0);
    assert!(ctx_offset::RSP % 8 == 0);
    assert!(ctx_offset::EFER % 8 == 0);
    assert!(ctx_offset::FS_BASE % 8 == 0);
    assert!(ctx_offset::GS_BASE % 8 == 0);
    assert!(ctx_offset::KERNEL_GS_BASE % 8 == 0);
    assert!(ctx_offset::XCR0 % 8 == 0);
    assert!(ctx_offset::PKRS % 8 == 0);
};

#[cfg(target_arch = "x86_64")]
static RESUME_CONTEXT: narf_lib::sync::IrqSafeSpinLock<ResumeContext> =
    narf_lib::sync::IrqSafeSpinLock::new(ResumeContext {
        cr0: 0,
        cr3: 0,
        cr4: 0,
        rflags: 0,
        gdt_base: 0,
        gdt_limit: 0,
        idt_base: 0,
        idt_limit: 0,
        rsp: 0,
        efer: 0,
        fs_base: 0,
        gs_base: 0,
        kernel_gs_base: 0,
        xcr0: 0,
        pkrs: 0,
    });

/// True once `save_resume_context` has run on this boot.
static CAPTURED: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
/// Snapshot the current CPU state so the resume trampoline can
/// reload it on wake. Called from the suspend phase machinery
/// right before the PM1 SLP_TYP|SLP_EN write.
///
/// # Safety
/// Caller is on the boot CPU with interrupts gated. The function
/// reads CR0/CR3/CR4/GDTR/IDTR/RSP/RFLAGS — these are
/// privileged-mode reads on x86_64.
pub unsafe fn save_resume_context() {
    let mut cr0: u64;
    let mut cr3: u64;
    let mut cr4: u64;
    let mut rflags: u64;
    let mut rsp: u64;
    let mut gdt: [u8; 10] = [0u8; 10];
    let mut idt: [u8; 10] = [0u8; 10];
    // SAFETY: reading control / system registers in CPL 0.
    unsafe {
        core::arch::asm!(
            "mov {0}, cr0",
            "mov {1}, cr3",
            "mov {2}, cr4",
            "pushfq",
            "pop {3}",
            "mov {4}, rsp",
            "sgdt [{5}]",
            "sidt [{6}]",
            out(reg) cr0,
            out(reg) cr3,
            out(reg) cr4,
            out(reg) rflags,
            out(reg) rsp,
            in(reg) gdt.as_mut_ptr(),
            in(reg) idt.as_mut_ptr(),
        );
    }
    let gdt_limit = u16::from_le_bytes([gdt[0], gdt[1]]);
    let gdt_base = u64::from_le_bytes([
        gdt[2], gdt[3], gdt[4], gdt[5], gdt[6], gdt[7], gdt[8], gdt[9],
    ]);
    let idt_limit = u16::from_le_bytes([idt[0], idt[1]]);
    let idt_base = u64::from_le_bytes([
        idt[2], idt[3], idt[4], idt[5], idt[6], idt[7], idt[8], idt[9],
    ]);
    // EFER is architectural on x86_64, but read it through the
    // #GP-swallowing helper anyway: a `None` here means "we have no
    // trustworthy EFER to replay", which we encode as 0 so the
    // trampoline skips the restore instead of clobbering LME.
    //
    // Mask LMA off — it is CPU-owned status, and AMD parts #GP(0) on
    // a wrmsr that tries to change it. Same masking Linux does in
    // `arch/x86/realmode/init.c` (`tr_efer = efer & ~EFER_LMA`).
    let efer = crate::x86_64::msr::rdmsr_or_gp(IA32_EFER).unwrap_or(0) & !EFER_LMA;
    // SAFETY: architectural MSRs on every x86_64 CPU, read at CPL 0.
    let (fs_base, gs_base, kernel_gs_base) = unsafe {
        (
            crate::x86_64::msr::rdmsr(IA32_FS_BASE),
            crate::x86_64::msr::rdmsr(IA32_GS_BASE),
            crate::x86_64::msr::rdmsr(IA32_KERNEL_GS_BASE),
        )
    };
    // XCR0 resets to 0x1 across S3 while CR4.OSXSAVE is restored,
    // so the trampoline must replay it (issue #2709). Read it only
    // when the just-read CR4 has OSXSAVE (bit 18) — `xgetbv` #GPs
    // without it. A stored 0 means "unavailable, skip the restore",
    // the same convention as EFER.
    let xcr0 = if cr4 & (1 << 18) != 0 {
        // SAFETY: CR4.OSXSAVE was just read set, on this CPU.
        unsafe { crate::x86_64::xsave::read_xcr0() }
    } else {
        0
    };
    // IA32_PKRS exists only with CR4.PKS (bit 24); reading it
    // otherwise #GPs. The trampoline replays it only under the
    // same condition on the saved CR4.
    let pkrs = if cr4 & (1 << 24) != 0 {
        // SAFETY: CR4.PKS was just read set, on this CPU.
        unsafe { crate::x86_64::msr::rdmsr(0x6E1) }
    } else {
        0
    };
    *RESUME_CONTEXT.lock() = ResumeContext {
        cr0,
        cr3,
        cr4,
        rflags,
        gdt_base,
        gdt_limit,
        idt_base,
        idt_limit,
        rsp,
        efer,
        fs_base,
        gs_base,
        kernel_gs_base,
        xcr0,
        pkrs,
    };
    // Linux `__save_processor_state` ends with `msr_save_context`: the
    // speculation-control MSRs, which the wake continuation writes back.
    // SAFETY: the caller's contract.
    unsafe { crate::x86_64::pm_msr::save_context() };
    CAPTURED.store(true, Ordering::Release);
}

/// Read-only snapshot of the saved context. Diagnostic / smoke use.
pub fn captured_context() -> Option<ResumeContext> {
    if CAPTURED.load(Ordering::Acquire) {
        Some(*RESUME_CONTEXT.lock())
    } else {
        None
    }
}

// ── Wake trampoline ────────────────────────────────────────────────
//
// Firmware jumps here on S3 wake. The CPU is in long mode (FACS v1+
// path via XFirmwareWakingVector) but CR0/CR3/CR4 are
// firmware-determined and the GDT/IDT are firmware's. We:
//
//   1. wrmsr our saved IA32_EFER — *first*, because with EFER.NXE
//      clear PTE bit 63 is reserved and every kernel window is NX,
//      so the first access after the CR3 load would take a
//      reserved-bit #PF with no IDT
//   2. mov cr3, our saved kernel page-table phys (re-enables our
//      address space)
//   3. mov rsp, our saved kernel stack pointer
//   4. lgdt our saved kernel GDT
//   5. lidt our saved kernel IDT
//   6. mov cr0 / mov cr4 from the saved values
//   7. xsetbv our saved XCR0 (issue #2709) — CR4.OSXSAVE was just
//      restored, so this is legal; a saved 0 skips it
//   8. push our saved RFLAGS + popfq
//   9. jmp to s3_wake_continuation (a normal Rust extern fn)
//
// The trampoline reads `RESUME_CONTEXT` via RIP-relative addressing
// — firmware identity-maps the page containing the wake vector so
// this access works even before our CR3 is reloaded. Production
// would copy the trampoline + saved state into a known-identity-
// mapped low-memory page; the current scaffold places everything in
// the kernel image and relies on firmware preserving the kernel's
// identity-mapped region across S3 (which OVMF / modern AMD BIOSes
// do, but isn't guaranteed by spec).

/// Phys address of the static `RESUME_CONTEXT`. Filled in by
/// `save_resume_context` so the asm can use RIP-relative lea + add
/// to find it without needing a long-mode `mov rip-imm32`.
#[cfg(target_arch = "x86_64")]
static RESUME_CONTEXT_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The context's *virtual* address, for a hibernation restore. That path
/// enters [`s3_wake_entry`] at its kernel virtual address, through a page
/// table holding the image's kernel half, not at a physical address. The
/// image's own page table need not identity-map the context, so it is read
/// at an address both tables map. 0 outside a hibernation: S3 reads the
/// physical one.
static RESUME_CONTEXT_VIRT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Arm (non-zero) or disarm (0) the hibernation restore's context address.
pub fn set_resume_context_virt(virt: u64) {
    RESUME_CONTEXT_VIRT.store(virt, core::sync::atomic::Ordering::Release);
}

/// Post-wake hook to fan out device resume. Registered by
/// `narf_power` at boot via [`set_resume_hook`] so this module
/// stays dependency-free (power → arch, not the other way).
/// Held as a raw `usize` for atomic storage; transmuted back to
/// a function pointer at call time.
static RESUME_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Register the function the wake continuation calls to run device
/// resume fan-out. Power crate calls this from `register_initcalls`.
pub fn set_resume_hook(hook: extern "C" fn()) {
    RESUME_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// Opt-in post-wake re-verification hook, separate from the
/// device-resume hook above so registering a diagnostic never
/// displaces device resume. The PKS verification instrument
/// (`pks_verify` boot flag) registers here; the wake
/// continuation calls it after the device fan-out, still with
/// interrupts off on the boot CPU, before the longjmp back to
/// the suspending thread. The hook must be short, must not
/// sleep or dispatch work to APs (they have not resumed), and
/// defers anything heavier to task context itself. Zero (the
/// default) means no diagnostic is armed and resume is
/// unchanged.
static REVERIFY_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Register the post-wake re-verification hook (see
/// [`REVERIFY_HOOK`]). Idempotent: re-registering the same hook
/// is a plain store.
pub fn set_reverify_hook(hook: extern "C" fn()) {
    REVERIFY_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// True once a re-verification hook is registered.
pub fn reverify_hook_armed() -> bool {
    REVERIFY_HOOK.load(core::sync::atomic::Ordering::Acquire) != 0
}

#[cfg(target_arch = "x86_64")]
/// Set the phys address the trampoline reads its saved state
/// from. Caller resolves the phys of `RESUME_CONTEXT` (via the
/// kernel's virt→phys map) once at boot and pins it here.
pub fn set_resume_context_phys(phys: u64) {
    RESUME_CONTEXT_PHYS.store(phys, core::sync::atomic::Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
/// Kernel virtual address of the `RESUME_CONTEXT` static. The
/// power crate translates this through the active page tables
/// to a phys address it stores via [`set_resume_context_phys`].
pub fn resume_context_static_addr() -> usize {
    // Address of the *guarded value*, not of the lock. Neither
    // `IrqSafeSpinLock` nor its inner `SpinLock` is `repr(C)` — the
    // `locked: AtomicBool` may legitimately be placed before the
    // data, and `-Z randomize-layout` will do exactly that — so
    // `&RESUME_CONTEXT as *const _` is not the base the trampoline's
    // `[reg + ctx_offset::*]` displacements are relative to. Ask the
    // lock for the data pointer instead of guessing an offset.
    //
    // Taking only the address (never a reference) means this does not
    // race with a concurrent `lock()`.
    RESUME_CONTEXT.as_ptr() as usize
}

#[cfg(target_arch = "x86_64")]
/// Rust continuation invoked by the asm trampoline after CR3, GDT,
/// IDT, and RSP have been reloaded. Runs the device resume fan-out
/// (registered handlers fire in forward registration order), then
/// longjmps back to the suspending caller using the saved JmpBuf.
///
/// `arm_s3_resume` populates `S3_CALLER_JMP` via a paired `setjmp`
/// before the PM1 write; on wake we hand-off here.
///
/// # Safety
/// Reached only from the wake trampoline. RSP has been restored to
/// the suspending thread's stack; interrupts are still off.
#[no_mangle]
pub unsafe extern "C" fn s3_wake_continuation() -> ! {
    // Firmware re-initialised IA32_PAT to its reset layout across S3.
    // Restore ours before any device resume touches a WC mapping (Linux
    // `cache_bp_restore`, a syscore resume op that runs before devices).
    // A failed restore must stop here: reset slot 1 is cacheable WT and
    // cannot safely alias WC leaves on another CPU. Keep devices quiesced.
    // SAFETY: CPL=0, IRQs off, the kernel CR3/IDT are live again.
    unsafe { crate::x86_64::pat::cpu_init() }.expect("S3 could not restore the CPU PAT layout");
    // The speculation-control MSRs came back at their reset values, or, in
    // a restored hibernation image, as the boot kernel left them. Put this
    // kernel's back before a device resumes or a task runs (Linux
    // `msr_restore_context`, the last step of `__restore_processor_state`).
    // The APs get theirs from their bring-up.
    // SAFETY: CPL=0 on the CPU that saved them, IRQs off, the kernel CR3,
    // IDT and GS base are live again.
    let _ = unsafe { crate::x86_64::pm_msr::restore_context() };
    // Run the registered device-resume hook (set by `power` at
    // boot via `set_resume_hook`). The hook can't return errors
    // through this path — the longjmp carries only the success
    // code; failed device-resume is logged separately.
    let hook = RESUME_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: the hook is an `extern "C" fn() -> ()` Rust
        // function registered before suspend was armed.
        // SAFETY: Valid memory or trusted environment
        let f: extern "C" fn() = unsafe { core::mem::transmute(hook) };
        f();
    }
    // Opt-in diagnostic re-verification (PKS instrument), after
    // devices are back and before the suspending thread resumes:
    // the first point where the replayed CR4.PKS/IA32_PKRS pair
    // can be checked in the same boot that suspended.
    let reverify = REVERIFY_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if reverify != 0 {
        // SAFETY: as the device hook above.
        let f: extern "C" fn() = unsafe { core::mem::transmute(reverify) };
        f();
    }
    // longjmp back to the suspending caller. The caller observed
    // r1 == 0 from setjmp pre-suspend; on this longjmp it sees
    // r1 == 1 ("returned via wake").
    // SAFETY: S3_CALLER_JMP was populated by arm_s3_resume's
    // setjmp call; its saved frame is still live because the
    // suspending thread never returned.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        crate::x86_64::setjmp::longjmp(&*S3_CALLER_JMP.lock() as *const _, S3_RESUMED_SENTINEL)
    }
}

#[cfg(target_arch = "x86_64")]
/// JmpBuf pre-populated by `arm_s3_resume` before suspend. The
/// wake continuation longjmps through it to return into the
/// suspending caller.
pub static S3_CALLER_JMP: narf_lib::sync::IrqSafeSpinLock<crate::x86_64::setjmp::JmpBuf> =
    narf_lib::sync::IrqSafeSpinLock::new(crate::x86_64::setjmp::JmpBuf { slots: [0u64; 8] });

/// Sentinel longjmp value indicating "we returned via S3 wake".
/// Suspend caller inspects setjmp's return for this to distinguish
/// first-call from wake-return.
pub const S3_RESUMED_SENTINEL: u64 = 0xA5_A5_A5_A5_5A_5A_5A_5A;

#[cfg(target_arch = "x86_64")]
/// Naked-asm wake entry. Firmware jumps here on S3 resume; the
/// function lgdt/lidt/mov-cr3/mov-rsp/popf/jmp-to-continuation.
///
/// Reads `RESUME_CONTEXT_PHYS` (a static u64) via RIP-relative
/// addressing — the static is in the kernel's `.bss` which the
/// firmware identity-maps the wake-vector page through. On Phoenix
/// HawkPoint1 + Renoir laptops with modern AMI BIOS the entire
/// kernel image is identity-mapped during the wake handoff.
///
/// # Safety
/// Reachable only via FACS.XFirmwareWakingVector. Caller is the
/// platform firmware; we don't return from here (longjmp).
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn s3_wake_entry() -> ! {
    use core::arch::naked_asm;
    naked_asm!(
        // Disable interrupts (firmware should have them off; belt+braces).
        "cli",
        // A hibernation restore enters here at the kernel virtual address
        // and reads the context through RESUME_CONTEXT_VIRT.
        "lea r8, [rip + {ctx_virt}]",
        "mov r8, [r8]",
        "test r8, r8",
        "jnz 3f",
        // Read RESUME_CONTEXT_PHYS into r8 via RIP-relative. r8 (not
        // rax) holds the context base for the whole trampoline
        // because the EFER restore below needs rax/rcx/rdx for wrmsr.
        "lea r8, [rip + {ctx_phys}]",
        "mov r8, [r8]",
        "test r8, r8",
        // If RESUME_CONTEXT_PHYS == 0, the trampoline wasn't armed.
        // Halt — firmware will eventually reset the box.
        "jz 9f",
        "3:",
        // r8 = phys of the guarded ResumeContext (see
        // resume_context_static_addr). Every displacement below is a
        // `ctx_offset::*` const operand derived from the Rust struct
        // via offset_of!, so the two cannot drift apart.
        //
        // ── EFER FIRST, before CR3 ──────────────────────────────
        // Firmware may clear IA32_EFER across S3. Every kernel window
        // is NX (see bpf spec §4.2), so with
        // EFER.NXE clear, PTE bit 63 is a *reserved* bit: the instant
        // CR3 points at the kernel tables, the very next access
        // through any kernel mapping — the `mov rsp` load, the stack
        // pushes, the next instruction fetch — takes a reserved-bit
        // #PF, and there is no IDT loaded yet to take it. Same trap
        // the AP trampoline hit (it now sets EFER.NXE before CR0.PG).
        // EFER.LME must likewise be replayed or we are not in long
        // mode at all.
        //
        // A saved value of 0 means "EFER was unreadable at save
        // time"; skip rather than write 0 and clear LME under our own
        // feet. LMA was masked off at save time (AMD #GP(0)s on a
        // wrmsr that changes it).
        "mov rax, [r8 + {ofs_efer}]",
        "test rax, rax",
        "jz 2f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, {efer_msr}",
        "wrmsr",
        "2:",
        // ── CR3 ─────────────────────────────────────────────────
        // Restore CR3 so any subsequent kernel-image reads use our
        // paging (the lgdt/lidt operands themselves come from the
        // saved-state region which firmware identity-maps, but
        // ResumeContext.gdt_base/idt_base point into kernel space and
        // need our CR3 to resolve).
        "mov rbx, [r8 + {ofs_cr3}]",
        "mov cr3, rbx",
        // ── FS / GS / KERNEL_GS bases ──────────────────────────
        // Before anything can reach per-CPU data through GS: S3 lost
        // them, and a restored hibernation image would otherwise run on
        // the boot kernel's per-CPU block at the boot kernel's slide.
        "mov ecx, {fs_base_msr}",
        "mov eax, [r8 + {ofs_fs_base}]",
        "mov edx, [r8 + {ofs_fs_base} + 4]",
        "wrmsr",
        "mov ecx, {gs_base_msr}",
        "mov eax, [r8 + {ofs_gs_base}]",
        "mov edx, [r8 + {ofs_gs_base} + 4]",
        "wrmsr",
        "mov ecx, {kernel_gs_base_msr}",
        "mov eax, [r8 + {ofs_kernel_gs_base}]",
        "mov edx, [r8 + {ofs_kernel_gs_base} + 4]",
        "wrmsr",
        // Restore RSP so the lgdt/lidt stack pushes land in a
        // known location (an arbitrary stack-relative push pre-
        // CR3-restore can't be trusted).
        "mov rsp, [r8 + {ofs_rsp}]",
        // Build lgdt operand on the stack: it is packed as
        // limit:16 + base:64 = 10 bytes with the limit at the lowest
        // address. Subtract 16 from rsp, write [rsp+0]=limit,
        // [rsp+2]=base.
        "sub rsp, 16",
        "mov bx, [r8 + {ofs_gdt_limit}]",
        "mov [rsp], bx",
        "mov rbx, [r8 + {ofs_gdt_base}]",
        "mov [rsp + 2], rbx",
        "lgdt [rsp]",
        // Same shape for IDT.
        "mov bx, [r8 + {ofs_idt_limit}]",
        "mov [rsp], bx",
        "mov rbx, [r8 + {ofs_idt_base}]",
        "mov [rsp + 2], rbx",
        "lidt [rsp]",
        "add rsp, 16",
        // Restore CR0 and CR4 in case firmware cleared bits we care
        // about — WP/PG in CR0, and PAE/PGE/PCIDE/SMEP/SMAP/FSGSBASE
        // in CR4. (NX is *not* here: it is IA32_EFER bit 11, restored
        // above. The old comment claimed CR4 carried NXE; it never
        // did, and nothing restored EFER at all.)
        "mov rbx, [r8 + {ofs_cr0}]",
        "mov cr0, rbx",
        "mov rbx, [r8 + {ofs_cr4}]",
        "mov cr4, rbx",
        // Replay IA32_PKRS when the restored CR4 has PKS (bit 24):
        // firmware reset it across S3, and leaving the reset
        // all-allow value live under a PKS CR4 silently drops
        // domain enforcement for the suspending context and every
        // neutral-rights dispatch after it. Before the pushfq
        // below, the first push on the suspending (possibly
        // domain-keyed) stack under PKS.
        "bt rbx, 24",
        "jnc 5f",
        "mov rax, [r8 + {ofs_pkrs}]",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0x6e1",
        "wrmsr",
        "5:",
        // ── XCR0 (issue #2709) ───────────────────────────────────
        // XCR0 resets to 0x1 across S3 while CR4.OSXSAVE is
        // restored, so every VEX instruction would #UD after resume
        // without this replay. CR4 was just restored (OSXSAVE set
        // iff the saved value had it — and the save side only
        // stores a non-zero XCR0 when OSXSAVE was set), so `xsetbv`
        // is legal here. A saved value of 0 means "unavailable,
        // skip", the EFER convention. No VEX instruction executes
        // between here and the continuation.
        "mov rax, [r8 + {ofs_xcr0}]",
        "test rax, rax",
        "jz 4f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0",
        "xsetbv",
        "4:",
        // Restore RFLAGS — preserves IF=0 because we cli'd above;
        // the popfq picks up whatever the saved RFLAGS encoded.
        "push qword ptr [r8 + {ofs_rflags}]",
        "popfq",
        // Jump to the Rust continuation.
        "lea rcx, [rip + {cont}]",
        "jmp rcx",
        // Failure branch — RESUME_CONTEXT_PHYS was 0.
        "9:",
        "hlt",
        "jmp 9b",
        ctx_phys = sym RESUME_CONTEXT_PHYS,
        ctx_virt = sym RESUME_CONTEXT_VIRT,
        cont = sym s3_wake_continuation,
        efer_msr = const IA32_EFER,
        ofs_cr0 = const ctx_offset::CR0,
        ofs_cr3 = const ctx_offset::CR3,
        ofs_cr4 = const ctx_offset::CR4,
        ofs_xcr0 = const ctx_offset::XCR0,
        ofs_pkrs = const ctx_offset::PKRS,
        ofs_rflags = const ctx_offset::RFLAGS,
        ofs_gdt_base = const ctx_offset::GDT_BASE,
        ofs_gdt_limit = const ctx_offset::GDT_LIMIT,
        ofs_idt_base = const ctx_offset::IDT_BASE,
        ofs_idt_limit = const ctx_offset::IDT_LIMIT,
        ofs_rsp = const ctx_offset::RSP,
        ofs_efer = const ctx_offset::EFER,
        ofs_fs_base = const ctx_offset::FS_BASE,
        ofs_gs_base = const ctx_offset::GS_BASE,
        ofs_kernel_gs_base = const ctx_offset::KERNEL_GS_BASE,
        fs_base_msr = const IA32_FS_BASE,
        gs_base_msr = const IA32_GS_BASE,
        kernel_gs_base_msr = const IA32_KERNEL_GS_BASE,
    );
}

#[doc(hidden)]
pub fn __reset_for_test() {
    CAPTURED.store(false, Ordering::Release);
    *RESUME_CONTEXT.lock() = ResumeContext::default();
    #[cfg(target_arch = "x86_64")]
    crate::x86_64::pm_msr::__reset_for_test();
}

// ── LAPIC state save/restore ────────────────────────────────────────
//
// The LAPIC loses all its LVT programming + TPR + SVR across S3 on
// most silicon. On wake the firmware leaves the LAPIC in a
// freshly-reset state (LVTs masked, SVR cleared). Without explicit
// restore, timer ticks never resume, ICR-driven IPIs never
// dispatch, and the spurious-interrupt vector falls back to 0xFF
// pointing into uninitialised IDT.
//
// We snapshot the registers Linux saves in
// `arch/x86/kernel/apic/apic.c::lapic_suspend`:
//
//   - LVT_TIMER (0x320 / MSR 0x832)
//   - LVT_THERMAL (0x330 / MSR 0x833)
//   - LVT_PERFMON (0x340 / MSR 0x834)
//   - LVT_LINT0 (0x350 / MSR 0x835)
//   - LVT_LINT1 (0x360 / MSR 0x836)
//   - LVT_ERROR (0x370 / MSR 0x837)
//   - LVT_CMCI  (0x2F0 / MSR 0x82F)
//   - TPR       (0x080 / MSR 0x808)
//   - SVR       (0x0F0 / MSR 0x80F)
//   - TIMER_INIT_COUNT (0x380 / MSR 0x838)
//   - TIMER_DIVIDE_CFG (0x3E0 / MSR 0x83E)

/// Captured LAPIC state at suspend time.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct LapicSavedState {
    pub lvt_timer: u32,
    pub lvt_thermal: u32,
    pub lvt_perfmon: u32,
    pub lvt_lint0: u32,
    pub lvt_lint1: u32,
    pub lvt_error: u32,
    pub lvt_cmci: u32,
    pub tpr: u32,
    pub svr: u32,
    pub timer_init_count: u32,
    pub timer_divide: u32,
}

#[cfg(target_arch = "x86_64")]
static LAPIC_STATE: narf_lib::sync::IrqSafeSpinLock<LapicSavedState> =
    narf_lib::sync::IrqSafeSpinLock::new(LapicSavedState {
        lvt_timer: 0,
        lvt_thermal: 0,
        lvt_perfmon: 0,
        lvt_lint0: 0,
        lvt_lint1: 0,
        lvt_error: 0,
        lvt_cmci: 0,
        tpr: 0,
        svr: 0,
        timer_init_count: 0,
        timer_divide: 0,
    });

#[cfg(target_arch = "x86_64")]
static LAPIC_STATE_CAPTURED: AtomicBool = AtomicBool::new(false);

// x2APIC MSR layout. Same constants as `interrupts/x86_64/apic.rs`
// but local to this module to avoid the back-edge dep (arch can
// not depend on interrupts).
#[cfg(target_arch = "x86_64")]
mod x2apic_msr {
    pub const TPR: u32 = 0x0000_0808;
    pub const SVR: u32 = 0x0000_080F;
    pub const LVT_CMCI: u32 = 0x0000_082F;
    pub const LVT_TIMER: u32 = 0x0000_0832;
    pub const LVT_THERMAL: u32 = 0x0000_0833;
    pub const LVT_PERFMON: u32 = 0x0000_0834;
    pub const LVT_LINT0: u32 = 0x0000_0835;
    pub const LVT_LINT1: u32 = 0x0000_0836;
    pub const LVT_ERROR: u32 = 0x0000_0837;
    pub const TIMER_INIT: u32 = 0x0000_0838;
    pub const TIMER_DIVIDE: u32 = 0x0000_083E;
}

#[cfg(target_arch = "x86_64")]
/// Snapshot the LAPIC's restorable state.  Reads x2APIC MSRs; caller
/// must have x2APIC live (BSP init done) before this is invoked.
///
/// # Safety
/// CPL=0; x2APIC active.
pub unsafe fn save_lapic_state() {
    use crate::x86_64::msr::rdmsr_or_gp;
    // rdmsr_or_gp is safe — if the MSR is not implemented we get
    // 0 back instead of #GP. x2APIC MSRs are valid only when
    // X2APIC enable is on; on TCG / hypervisors where x2APIC isn't
    // live the rdmsr_or_gp surfaces 0 and the restore is a no-op
    // of the same value.
    let s = LapicSavedState {
        lvt_timer: rdmsr_or_gp(x2apic_msr::LVT_TIMER).unwrap_or(0) as u32,
        lvt_thermal: rdmsr_or_gp(x2apic_msr::LVT_THERMAL).unwrap_or(0) as u32,
        lvt_perfmon: rdmsr_or_gp(x2apic_msr::LVT_PERFMON).unwrap_or(0) as u32,
        lvt_lint0: rdmsr_or_gp(x2apic_msr::LVT_LINT0).unwrap_or(0) as u32,
        lvt_lint1: rdmsr_or_gp(x2apic_msr::LVT_LINT1).unwrap_or(0) as u32,
        lvt_error: rdmsr_or_gp(x2apic_msr::LVT_ERROR).unwrap_or(0) as u32,
        lvt_cmci: rdmsr_or_gp(x2apic_msr::LVT_CMCI).unwrap_or(0) as u32,
        tpr: rdmsr_or_gp(x2apic_msr::TPR).unwrap_or(0) as u32,
        svr: rdmsr_or_gp(x2apic_msr::SVR).unwrap_or(0) as u32,
        timer_init_count: rdmsr_or_gp(x2apic_msr::TIMER_INIT).unwrap_or(0) as u32,
        timer_divide: rdmsr_or_gp(x2apic_msr::TIMER_DIVIDE).unwrap_or(0) as u32,
    };
    *LAPIC_STATE.lock() = s;
    LAPIC_STATE_CAPTURED.store(true, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
/// Re-program the LAPIC from the saved state. Order matters:
/// SVR is restored last so the APIC software-enable bit lights
/// up only after the LVT vectors have valid targets. Mirrors
/// Linux `lapic_resume` in `arch/x86/kernel/apic/apic.c`.
///
/// # Safety
/// CPL=0; x2APIC active.
pub unsafe fn restore_lapic_state() {
    if !LAPIC_STATE_CAPTURED.load(Ordering::Acquire) {
        return;
    }
    let s = *LAPIC_STATE.lock();
    use crate::x86_64::msr::wrmsr_or_gp;
    // wrmsr_or_gp swallows #GP if the MSR is missing — we're
    // writing back values we read at save time (or zeros for
    // never-implemented MSRs), so it's always safe.
    // Divide configuration first — timer init count is meaningless
    // without the divide.
    let _ = wrmsr_or_gp(x2apic_msr::TIMER_DIVIDE, s.timer_divide as u64);
    // LVTs (masked-bit preserved from save).
    let _ = wrmsr_or_gp(x2apic_msr::LVT_TIMER, s.lvt_timer as u64);
    let _ = wrmsr_or_gp(x2apic_msr::LVT_THERMAL, s.lvt_thermal as u64);
    let _ = wrmsr_or_gp(x2apic_msr::LVT_PERFMON, s.lvt_perfmon as u64);
    let _ = wrmsr_or_gp(x2apic_msr::LVT_LINT0, s.lvt_lint0 as u64);
    let _ = wrmsr_or_gp(x2apic_msr::LVT_LINT1, s.lvt_lint1 as u64);
    let _ = wrmsr_or_gp(x2apic_msr::LVT_ERROR, s.lvt_error as u64);
    let _ = wrmsr_or_gp(x2apic_msr::LVT_CMCI, s.lvt_cmci as u64);
    // TPR can be restored at any point — controls vector
    // priority threshold, no global enable bit.
    let _ = wrmsr_or_gp(x2apic_msr::TPR, s.tpr as u64);
    // Timer init count — if it was running periodic, this re-
    // arms it. Writing 0 disarms; we write whatever was saved.
    let _ = wrmsr_or_gp(x2apic_msr::TIMER_INIT, s.timer_init_count as u64);
    // SVR LAST — sets APIC software-enable bit 8, which is what
    // ungates dispatch. Restoring before LVTs were programmed
    // would leak stale vectors.
    let _ = wrmsr_or_gp(x2apic_msr::SVR, s.svr as u64);
}

/// Snapshot accessor for diagnostics / smokes.
#[cfg(target_arch = "x86_64")]
pub fn captured_lapic_state() -> Option<LapicSavedState> {
    if LAPIC_STATE_CAPTURED.load(Ordering::Acquire) {
        Some(*LAPIC_STATE.lock())
    } else {
        None
    }
}

/// Test-only LAPIC state injection — kernel-test runs in
/// environments (TCG without x2APIC, virtualised hosts) where
/// reading x2APIC MSRs returns zero, so the round-trip smoke
/// needs to install a known state directly.
#[doc(hidden)]
#[cfg(target_arch = "x86_64")]
pub fn __test_inject_lapic_state(s: LapicSavedState) {
    *LAPIC_STATE.lock() = s;
    LAPIC_STATE_CAPTURED.store(true, Ordering::Release);
}

#[doc(hidden)]
#[cfg(target_arch = "x86_64")]
pub fn __reset_lapic_for_test() {
    LAPIC_STATE_CAPTURED.store(false, Ordering::Release);
    *LAPIC_STATE.lock() = LapicSavedState::default();
}

// ── Real-mode S3 wake stub ──────────────────────────────────────────
//
// Firmware that implements only the legacy 32-bit
// `FirmwareWakingVector` (FACS +12) — which is most real x86
// firmware — enters it in *real mode*, at a sub-1 MiB physical
// address, with CS:IP = (phys >> 4):(phys & 0xF). The 64-bit
// `XFirmwareWakingVector` path needs no stub: firmware that sets
// `64BIT_WAKE_SUPPORTED_F` creates the 64-bit execution environment
// itself. This stub is the 32-bit path's bridge: it walks real →
// protected → long mode and then jumps to `s3_wake_entry`, which
// restores the saved CPU state exactly as it does on the 64-bit
// path (EFER before CR3, CR3, FS/GS/KERNEL_GS, RSP, GDT/IDT,
// CR0/CR4, XCR0, RFLAGS).
//
// The stub is position-dependent on its load address: it is copied
// to [`REAL_MODE_WAKE_STUB_PHYS`] (0x8000, the AP trampoline page —
// the AP blob is dead after bring-up) by the suspend path, which
// patches the two parameters in its runtime copy (see
// `power::suspend::install_real_mode_wake_stub`). The linked copy's
// parameter slots hold 0 and are never executed in place.
//
// Sequence (mirrors `frame/src/x86_64/ap_trampoline.S`):
//   1. Real mode: cli/cld, DS=ES=SS=CS, sp=0x0FF0, lgdt the
//      stub-local 32-bit GDT (0x66 override — without it, real-mode
//      LGDT defaults to m16&24 and silently zeros the high byte of
//      base, the same trap the AP trampoline hit), CR0.PE=1, far
//      jump to 32-bit code (selector 0x18).
//   2. Protected mode: data segments = 0x10, CR3 = the patched
//      PML4 phys. The 32-bit load zero-extends, so the PML4 must
//      be below 4 GiB — the suspend path refuses the 32-bit vector
//      otherwise (`SuspendError::Aborted`, fail closed). Then
//      CR4.PAE=1, IA32_EFER.LME+NXE (NXE before CR0.PG: the PML4
//      marks almost every leaf NX, so a fetch with NXE clear takes
//      a reserved-bit #PF with no IDT; SCE is restored later by
//      `s3_wake_entry`'s full EFER replay — no syscall executes in
//      this window), CR0.PG=1, far jump to 64-bit code (0x08).
//   3. Long mode: zero the data segments, then jump to
//      `s3_wake_entry` at its kernel virtual address (patched
//      param). The far-jump offset is 32-bit, so the high-half
//      target goes through the RIP-relative param load, as the AP
//      stub does for its Rust entry.
//
// The stub-local GDT has the same shape as the AP trampoline's:
// 0x08 is the 64-bit code descriptor so it matches the kernel GDT
// layout, and CS stays valid across `s3_wake_entry`'s lgdt (which
// reloads the data segments but not CS).

/// Physical address the real-mode stub is copied to at suspend
/// time. The AP trampoline page: the AP blob is dead after
/// bring-up, and 0x8000 is the SIPI-vector convention address.
pub const REAL_MODE_WAKE_STUB_PHYS: u64 = 0x8000;

// The 32-bit waking vector is entered in real mode, so the stub
// must live below 1 MiB.
const _: () = assert!(REAL_MODE_WAKE_STUB_PHYS < (1 << 20));

/// Bytes of the real-mode stub's executable window (== the AP
/// trampoline window; the blob must fit, asserted by the smoke
/// test).
pub const REAL_MODE_WAKE_STUB_MAX_LEN: u64 = 0x2000;

core::arch::global_asm!(
    ".pushsection .text.narf_s3_wake_trampoline,\"ax\"",
    ".global _s3_wake_trampoline_start",
    ".global _s3_wake_trampoline_end",
    ".global s3_param_cr3",
    ".global s3_param_wake_entry",
    ".equ S3_TRAMPOLINE_PHYS, 0x8000",
    // ─── 16-bit real-mode entry ───────────────────────────────────
    // Firmware jumps to phys 0x8000 as CS:IP 0x800:0x0 (the SIPI
    // convention). Mirror CS to DS/ES/SS so absolute symbol
    // references resolve correctly in real mode.
    ".code16",
    "_s3_wake_trampoline_start:",
    "cli",
    "cld",
    "mov ax, cs",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    "mov sp, 0x0FF0",
    // Load the stub-local 32-bit GDT (see below). The 0x66 override
    // forces LGDT m16&32.
    "mov bx, offset S3_GDT32_PTR_OFF",
    ".byte 0x66",
    "lgdt [bx]",
    // CR0.PE = 1 → protected mode.
    "mov eax, cr0",
    "or eax, 1",
    "mov cr0, eax",
    // Far jump to 32-bit code (selector 0x18). Encoded by hand:
    // LLVM IAS rejects two-symbol arithmetic in an `ljmp` operand.
    ".byte 0x66, 0xEA",
    ".long _s3_wake_protected_start - _s3_wake_trampoline_start + S3_TRAMPOLINE_PHYS",
    ".word 0x18",
    // ─── 32-bit protected mode ────────────────────────────────────
    ".code32",
    "_s3_wake_protected_start:",
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    // CR3 = patched PML4 phys. 32-bit load: the PML4 must be below
    // 4 GiB, enforced by the caller.
    "mov ebx, offset S3_PARAM_CR3_OFF",
    "mov eax, [ebx + S3_TRAMPOLINE_PHYS]",
    "mov cr3, eax",
    // CR4 = PAE alone (bit 5), not read-modify-write: firmware may
    // leave CR4.PKS set with a reset/stale IA32_PKRS, and this
    // stub's stack must not fault on its key before s3_wake_entry
    // replays the saved CR4+PKRS pair.
    "mov eax, 0x20",
    "mov cr4, eax",
    // IA32_EFER.LME + NXE. NXE before CR0.PG (same trap as the AP
    // trampoline). SCE is restored later by s3_wake_entry.
    "mov ecx, 0xC0000080",
    "rdmsr",
    "or eax, 0x900",
    "wrmsr",
    // CR0.PG = 1.
    "mov eax, cr0",
    "or eax, 0x80000000",
    "mov cr0, eax",
    // Far jump to 64-bit code (selector 0x08).
    ".byte 0xEA",
    ".long _s3_wake_long_mode_start - _s3_wake_trampoline_start + S3_TRAMPOLINE_PHYS",
    ".word 0x08",
    // ─── 64-bit long mode ─────────────────────────────────────────
    ".code64",
    "_s3_wake_long_mode_start:",
    "xor ax, ax",
    "mov ds, ax",
    "mov es, ax",
    "mov fs, ax",
    "mov gs, ax",
    "mov ss, ax",
    // Jump to s3_wake_entry at its kernel virtual address (patched
    // param). The far-jump offset is 32-bit, so the high-half
    // target goes through the RIP-relative param load.
    "mov rax, qword ptr [rip + s3_param_wake_entry]",
    "jmp rax",
    "1:",
    "hlt",
    "jmp 1b",
    // ─── Parameter block ──────────────────────────────────────────
    ".balign 8",
    "s3_param_cr3:",
    ".quad 0",
    ".balign 8",
    "s3_param_wake_entry:",
    ".quad 0",
    // ─── Stub-local GDT ───────────────────────────────────────────
    // Same shape as the AP trampoline's: 0x08 is the 64-bit code
    // descriptor so it matches the kernel GDT layout, and CS stays
    // valid across s3_wake_entry's lgdt.
    ".balign 8",
    "s3_gdt32_start:",
    ".quad 0",
    ".quad 0x00AF9A000000FFFF",
    ".quad 0x00CF92000000FFFF",
    ".quad 0x00CF9A000000FFFF",
    "s3_gdt32_end:",
    ".balign 4",
    "s3_gdt32_ptr:",
    ".word s3_gdt32_end - s3_gdt32_start - 1",
    ".long s3_gdt32_start - _s3_wake_trampoline_start + S3_TRAMPOLINE_PHYS",
    "_s3_wake_trampoline_end:",
    // ─── Pre-computed offsets (intra-section, foldable) ───────────
    ".equ S3_GDT32_PTR_OFF, s3_gdt32_ptr - _s3_wake_trampoline_start",
    ".equ S3_PARAM_CR3_OFF, s3_param_cr3 - _s3_wake_trampoline_start",
    ".equ S3_PARAM_ENTRY_OFF, s3_param_wake_entry - _s3_wake_trampoline_start",
    ".popsection",
);

unsafe extern "C" {
    static _s3_wake_trampoline_start: u8;
    static _s3_wake_trampoline_end: u8;
    static mut s3_param_cr3: u64;
    static mut s3_param_wake_entry: u64;
}

/// The stub's code, to be copied to [`REAL_MODE_WAKE_STUB_PHYS`]
/// by the suspend path (power crate), which patches the parameter
/// block below in the runtime copy.
pub fn real_mode_wake_stub() -> &'static [u8] {
    // SAFETY: both symbols bound the stub in one text section; the bytes
    // between them are immutable code.
    unsafe {
        let start = &raw const _s3_wake_trampoline_start;
        let end = &raw const _s3_wake_trampoline_end;
        core::slice::from_raw_parts(start, end as usize - start as usize)
    }
}

/// Offset of the CR3 parameter within the stub blob. The suspend
/// path patches the runtime copy at this offset with the PML4 phys.
pub fn real_mode_wake_stub_param_cr3_offset() -> usize {
    // SAFETY: addresses only; no read through the raw pointers.
    unsafe {
        (&raw const s3_param_cr3 as *const u8).offset_from(&raw const _s3_wake_trampoline_start)
            as usize
    }
}

/// Offset of the wake-entry parameter within the stub blob. The
/// suspend path patches the runtime copy at this offset with
/// `s3_wake_entry`'s kernel virtual address.
pub fn real_mode_wake_stub_param_entry_offset() -> usize {
    // SAFETY: addresses only; no read through the raw pointers.
    unsafe {
        (&raw const s3_param_wake_entry as *const u8)
            .offset_from(&raw const _s3_wake_trampoline_start) as usize
    }
}
