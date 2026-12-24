// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel FPU/SIMD guard: the general `kernel_fpu_begin`/`kernel_fpu_end`
//! equivalent for kernel code that needs the FP/SIMD register file.
//!
//! The kernel builds soft-float (`+soft-float,-sse`), so general kernel
//! code never touches x87/SSE/AVX state. The register file therefore
//! holds either the current user task's live image, or — while the
//! scheduler's lazy-restore protocol has `CR0.TS` armed — a stale image
//! whose owner already has a current copy in memory. Any kernel use of
//! SIMD (a vector `memcpy`, hardware crypto) must preserve that state
//! exactly and must not let a context switch mistake kernel-clobbered
//! registers for the user task's image.
//!
//! [`with_simd`] is that boundary, modelled on Linux's
//! `kernel_fpu_begin`/`kernel_fpu_end`
//! (`arch/x86/kernel/fpu/core.c`, `arch/x86/include/asm/fpu/api.h`)
//! with the differences NARF's current scheduler forces:
//!
//! 1. **Interrupts are masked for the whole section**, not just
//!    preemption. Linux can leave interrupts on because its scheduler
//!    knows a task is in kernel-FPU state and saves/restores around
//!    switches and IRQ-context use. NARF has no such scheduler state
//!    yet: a timer interrupt inside the section could switch tasks and
//!    the switch-out path would save the kernel's clobbered registers
//!    as the outgoing user task's image. Masking interrupts prevents
//!    preemption, migration, and same-CPU re-entry in one move — the
//!    same rule the crypto crate's legacy-SSE section already uses.
//!    Sections must therefore be short and bounded; callers with long
//!    work (a large copy) chunk it and re-enter per chunk.
//! 2. **The full enabled XSAVE image is saved and restored**, with the
//!    boot-selected `XCR0` mask (`xsave::task_xfeatures`), not only the
//!    components the caller asked for. Saving only the requested
//!    components would still be wrong: VEX/EVEX code zeroes upper
//!    register bits outside its operand width, and the mask registers,
//!    `MXCSR`, x87 control word, and `PKRU` must all come back exactly
//!    as found. On a CPU without usable XSAVE the guard falls back to
//!    `FXSAVE`/`FXRSTOR` and grants SSE only.
//! 3. **`CR0.TS` is restored to its entry state.** The guard does not
//!    materialize the current user task's lazy image. If `TS` was
//!    armed, the registers hold a stale image, the current task's
//!    authoritative image is in memory, and saving/restoring the stale
//!    registers verbatim while re-arming `TS` on exit leaves the
//!    scheduler's lazy protocol — including its software mirror of
//!    `TS`, which no observer can sample while interrupts are masked —
//!    exactly as it was. If `TS` was clear, the live image is saved
//!    and restored and `TS` stays clear.
//! 4. **Nesting is counted per CPU and only the outermost section
//!    saves/restores.** Linux warns on nested `kernel_fpu_begin`;
//!    NARF callers compose (a vector copy inside a crypto section, or
//!    vice versa), and because the outermost save covers the full
//!    enabled mask, an inner section may use any level the CPU grants
//!    even if the outer section asked for less. The inner section
//!    still validates its level and is refused if the hardware cannot
//!    grant it.
//!
//! Refusal is honest and total: when the requested level cannot be
//! granted — `CR0.EM` set, `CR4.OSFXSR`/`CR4.OSXSAVE` clear, or the
//! required `XCR0` components (AVX, or the AVX-512 opmask /
//! `ZMM_Hi256` / `Hi16_ZMM` group) not enabled at boot — [`with_simd`]
//! returns [`Refusal`] and the closure never runs. Callers dispatch to
//! a lower level or a scalar path; nothing here executes an
//! instruction the OS has not enabled.
//!
//! Caller contract for the closure: it may execute FP/SIMD
//! instructions up to the granted level (typically `#[target_feature]`
//! functions or inline asm — general soft-float code gains nothing),
//! must not sleep, block, await, or unwind across the boundary, and
//! must be short (interrupts are masked). It must never be entered
//! from NMI context: an NMI can interrupt a section, and neither Linux
//! nor NARF permits kernel-FPU use there. AVX callers should still
//! `vzeroupper` before returning where their code leaves upper YMM
//! bits dirty, to avoid SSE/AVX transition penalties in the restored
//! user code; correctness does not depend on it because `XRSTOR`
//! rewrites the full state.
//!
//! The outer guard creates a fresh stack image on each entry. It uses
//! plain `XSAVE` because `XSAVEOPT` may omit unmodified components when
//! the stack address matches the previous `XRSTOR` source (Intel SDM
//! Vol. 1 §13.9). Those bytes must be written into the fresh image.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::percpu::MAX_CPUS;

use crate::x86_64::cr::{
    clear_task_switched, read_cr0, read_cr4, set_task_switched, CR0_TS, CR4_OSXSAVE,
};
use crate::x86_64::sse::CR4_OSFXSR;
use crate::x86_64::xsave;

// BEGIN PURE LOGIC (fixture-extracted; keep free of hardware access)

/// CR0 bit 2 (EM): with it set, x87/SSE instructions raise `#UD`
/// (Intel SDM Vol. 3 §2.5). NARF never sets it; the guard refuses
/// rather than fault if firmware or a future boot path leaves it on.
const CR0_EM: u64 = 1 << 2;

/// The widest FP/SIMD instruction class a section may execute.
///
/// Levels are cumulative: `Avx` code may also use SSE, `Avx512` code
/// may also use AVX and SSE. The level names the *encoding* class, so
/// VEX-encoded AES (`VAES`) needs [`SimdLevel::Avx`] even though the
/// legacy-SSE form needs only [`SimdLevel::Sse`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SimdLevel {
    /// Legacy-SSE-encoded instructions: `xmm0`–`xmm15`, `MXCSR`.
    Sse,
    /// VEX-encoded AVX instructions: full `ymm` registers.
    Avx,
    /// EVEX-encoded AVX-512 instructions: `zmm` registers and the
    /// opmask registers `k0`–`k7`.
    Avx512,
}

impl SimdLevel {
    /// `XCR0` components that must be enabled for this level
    /// (Intel SDM Vol. 1 §13.3: component 0 x87, 1 SSE, 2 AVX,
    /// 5 opmask, 6 `ZMM_Hi256`, 7 `Hi16_ZMM`). AVX-512's three
    /// components are all-or-nothing, matching
    /// `xsave::default_xcr0_mask`.
    pub const fn required_xcr0_mask(self) -> u64 {
        match self {
            SimdLevel::Sse => xsave::XSAVE_X87 | xsave::XSAVE_SSE,
            SimdLevel::Avx => xsave::XSAVE_X87 | xsave::XSAVE_SSE | xsave::XSAVE_AVX,
            SimdLevel::Avx512 => {
                xsave::XSAVE_X87 | xsave::XSAVE_SSE | xsave::XSAVE_AVX | xsave::XSAVE_AVX512_GROUP
            }
        }
    }
}

/// Smallest copy that may enter a SIMD section (issue
/// #3110): below one 64-byte block the guard's
/// save/restore costs more than the copy saves, so the
/// scalar path wins.
pub const MEMCPY_SIMD_MIN_LEN: usize = 64;

/// SIMD level for an in-kernel memcpy of `len` bytes
/// (issue #3110): `None` (scalar) below
/// [`MEMCPY_SIMD_MIN_LEN`], otherwise the widest level
/// the caller reports available — the variant must never
/// request a level [`with_simd`] would refuse, so
/// availability is an input, not an assumption.
pub fn memcpy_simd_level(len: usize, avx512: bool, avx: bool) -> Option<SimdLevel> {
    if len < MEMCPY_SIMD_MIN_LEN {
        return None;
    }
    if avx512 {
        Some(SimdLevel::Avx512)
    } else if avx {
        Some(SimdLevel::Avx)
    } else {
        Some(SimdLevel::Sse)
    }
}

/// Why a section was refused. The closure did not run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `CR0.EM` is set: FP/SIMD instructions would raise `#UD`.
    EmulationEnabled,
    /// `CR4.OSFXSR` is clear: `FXSAVE`/`FXRSTOR` and SSE state
    /// handling are not OS-enabled.
    OsFxsrClear,
    /// `CR4.OSXSAVE` is clear but the level needs XSAVE-managed
    /// state (AVX or wider).
    OsXsaveClear,
    /// The boot-enabled `XCR0` mask does not cover the level's
    /// required components — the CPU lacks them, boot policy dropped
    /// them (e.g. AVX-512 dropped because its image would exceed the
    /// fixed save area), or XSAVE initialisation has not run.
    ComponentsNotEnabled {
        /// Components the level requires.
        required: u64,
        /// Components boot actually enabled (`xsave::task_xfeatures`).
        enabled: u64,
    },
    /// Nesting depth overflowed; the section was not entered.
    NestedTooDeep,
}

/// How the outermost section preserves the register file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SaveKind {
    /// Full enabled-mask `XSAVE`/`XRSTOR` into a fresh stack image.
    Xsave,
    /// Legacy `FXSAVE`/`FXRSTOR` (x87 + SSE only, no-XSAVE CPU).
    Fxsave,
}

/// Decide whether `level` can be granted, from register/mask
/// snapshots only. `enabled_mask` is the boot-selected `XCR0` mask
/// (`xsave::task_xfeatures`); `0` means XSAVE is unusable and only
/// the `FXSAVE` tier exists.
pub(crate) const fn evaluate(
    level: SimdLevel,
    cr0: u64,
    cr4: u64,
    enabled_mask: u64,
) -> Result<SaveKind, Refusal> {
    if cr0 & CR0_EM != 0 {
        return Err(Refusal::EmulationEnabled);
    }
    if cr4 & CR4_OSFXSR == 0 {
        return Err(Refusal::OsFxsrClear);
    }
    let required = level.required_xcr0_mask();
    if enabled_mask & required == required && cr4 & CR4_OSXSAVE != 0 {
        // Full-mask XSAVE preserves every enabled component,
        // including ones above the requested level (PKRU, AVX-512
        // state under an AVX section, ...).
        return Ok(SaveKind::Xsave);
    }
    match level {
        // SSE needs no XSAVE: FXSAVE covers x87 + SSE exactly, which
        // is the whole register file legacy-SSE code can touch. This
        // is also the tier when XSAVE exists but OSXSAVE was left
        // clear — FXSAVE remains legal under OSFXSR alone.
        SimdLevel::Sse => Ok(SaveKind::Fxsave),
        SimdLevel::Avx | SimdLevel::Avx512 => {
            if cr4 & CR4_OSXSAVE == 0 {
                Err(Refusal::OsXsaveClear)
            } else {
                Err(Refusal::ComponentsNotEnabled {
                    required,
                    enabled: enabled_mask,
                })
            }
        }
    }
}

/// Depth transition on section entry: `None` on overflow.
pub(crate) const fn enter_depth(depth: u32) -> Option<u32> {
    depth.checked_add(1)
}

/// Depth transition on section exit: saturates at zero so a
/// mismatched exit can never wrap into a phantom outer section.
pub(crate) const fn exit_depth(depth: u32) -> u32 {
    depth.saturating_sub(1)
}

// END PURE LOGIC

/// Per-CPU nesting depth. Only the owning CPU touches its slot, and
/// only with interrupts masked, so relaxed accesses suffice; the
/// array is sized by `MAX_CPUS` like the scheduler's TS mirror.
static DEPTH: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

fn depth_cell() -> &'static AtomicU32 {
    let cpu = crate::current_cpu_id().raw() as usize;
    &DEPTH[if cpu < MAX_CPUS { cpu } else { 0 }]
}

/// Current nesting depth on this CPU (0 outside any section).
/// Diagnostic/test surface; dispatch decisions use [`available`].
pub fn depth() -> u32 {
    depth_cell().load(Ordering::Relaxed)
}

/// Whether this CPU is inside a kernel-FPU section.
pub fn in_kernel_fpu() -> bool {
    depth() != 0
}

/// The boot-enabled `XCR0` component mask sections preserve
/// (`xsave::task_xfeatures`); `0` on the FXSAVE-only tier.
pub fn enabled_mask() -> u64 {
    xsave::task_xfeatures()
}

/// Whether [`with_simd`] would grant `level` right now. Reads
/// `CR0`/`CR4`, so dispatch code should probe once and cache the
/// chosen variant rather than calling this per operation.
pub fn available(level: SimdLevel) -> bool {
    // SAFETY: MOV from CR0/CR4 is legal at CPL0, where all kernel
    // code runs.
    let (cr0, cr4) = unsafe { (read_cr0(), read_cr4()) };
    evaluate(level, cr0, cr4, enabled_mask()).is_ok()
}

/// 64-byte-aligned save area for the outermost section, held on the
/// caller's kernel stack (64 KiB task stacks; a section entered from
/// a 16 KiB IRQ stack must budget for it). Per-CPU static areas were
/// rejected: `MAX_CPUS` × `FPU_AREA_SIZE` is 4 MiB of BSS for state
/// only online CPUs use, and boot-time allocation for online CPUs is
/// a scheduler-integration slice, not this one.
#[repr(C, align(64))]
struct SaveArea([u8; xsave::FPU_AREA_SIZE]);

/// Run `f` with the FP/SIMD register file free for instructions up
/// to `level`, preserving the interrupted state exactly.
///
/// Returns `Err(Refusal)` without running `f` when the level cannot
/// be granted. See the module documentation for the interrupt,
/// nesting, `CR0.TS`, and caller-contract rules.
pub fn with_simd<R>(level: SimdLevel, f: impl FnOnce() -> R) -> Result<R, Refusal> {
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: MOV from CR0/CR4 is legal at CPL0.
        let (cr0, cr4) = unsafe { (read_cr0(), read_cr4()) };
        let mask = enabled_mask();
        let kind = evaluate(level, cr0, cr4, mask)?;
        let cell = depth_cell();
        let current = cell.load(Ordering::Relaxed);
        let entered = enter_depth(current).ok_or(Refusal::NestedTooDeep)?;
        if current != 0 {
            // Nested: the outermost section already saved the full
            // enabled mask and masked interrupts; just count.
            cell.store(entered, Ordering::Relaxed);
            let r = f();
            cell.store(exit_depth(entered), Ordering::Relaxed);
            return Ok(r);
        }
        let mut area = SaveArea([0u8; xsave::FPU_AREA_SIZE]);
        let ts_was_armed = cr0 & CR0_TS != 0;
        cell.store(entered, Ordering::Relaxed);
        // SAFETY: CPL0 with interrupts masked on this CPU; no other
        // code on this CPU can observe or race the register file
        // between save and restore. Clearing TS first is required:
        // XSAVE/FXSAVE raise #NM while it is armed. The area is
        // FPU_AREA_SIZE bytes and 64-byte aligned, satisfying both
        // the XSAVE and FXSAVE operand contracts, and `kind` was
        // granted against the same CR0/CR4/mask snapshot read above.
        unsafe {
            clear_task_switched();
            match kind {
                SaveKind::Xsave => xsave::xsave(area.0.as_mut_ptr(), mask),
                SaveKind::Fxsave => xsave::fxsave(area.0.as_mut_ptr()),
            }
        }
        let r = f();
        // SAFETY: mirror of the save above; `area` holds the image
        // that save produced, TS is still clear, and interrupts are
        // still masked, so the restore is atomic with respect to
        // this CPU's scheduler and IRQ handlers.
        unsafe {
            match kind {
                SaveKind::Xsave => xsave::xrstor(area.0.as_ptr(), mask),
                SaveKind::Fxsave => xsave::fxrstor(area.0.as_ptr()),
            }
            if ts_was_armed {
                set_task_switched();
            }
        }
        cell.store(exit_depth(entered), Ordering::Relaxed);
        Ok(r)
    })
}
