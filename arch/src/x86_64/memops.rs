// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPUID-selected `memcpy` / `memset` / `memmove` for x86_64.
//!
//! Linux reference: `arch/x86/lib/memcpy_64.S`, `memset_64.S` and
//! `memmove_64.S` (alternatives patching there; a cached-capability
//! dispatch here, because NARF has no alternatives machinery).
//!
//! ## Census this replaces
//!
//! There was no in-tree kernel `memcpy`: the symbols came from
//! compiler-builtins (`-Z build-std-features=compiler-builtins-mem`),
//! whose x86_64 implementation is `rep movsb` (align) + `rep movsq` +
//! `rep movsb` (tail) for every size, and the `rep stosb/q` analogue
//! for `memset` — the `ermsb` compile-time variant is not selected by
//! the x86-64 baseline target. That is respectable for large copies
//! and poor for small ones (up to three string-instruction startups),
//! and it never uses FSRM/FSRS or a vector register. The symbols
//! there are weak (`linkage = "weak"` in compiler-builtins'
//! `mem_builtin` macro), so the strong definitions at the bottom of
//! this file override them; `memcmp`/`strlen` still come from
//! compiler-builtins. The one other in-tree string copy,
//! `smap::copy_user_guarded`, is a fault-guarded user copy and is
//! deliberately not routed through here.
//!
//! ## Dispatch (thresholds and where they come from)
//!
//! * `< 32` bytes: scalar overlapping head/tail loads. Linux
//!   `memmove` likewise avoids `rep movsb` below 32 bytes, and
//!   `memcpy_orig` handles its tail in registers.
//! * FSRM (fast short `rep movsb`, CPUID.7.0:EDX[4]) / FSRS (fast
//!   short `rep stosb`, CPUID.7.1:EAX[11]): `rep` for everything
//!   `>= 32`, mirroring Linux, which selects `rep movsb`/`rep stosb`
//!   unconditionally on FSRM/FSRS parts.
//! * ERMS without FSRM (CPUID.7.0:EBX[9]): `rep movsb` only from
//!   2048 bytes. Linux dropped ERMS-for-small-copies in 68674f94ffc9
//!   ("x86: don't use REP_GOOD or ERMS for small memory copies");
//!   the follow-up work to restore large-copy `rep movsb` on
//!   ERMS-without-FSRM parts measured it slower than the scalar loop
//!   at 32–256 bytes and, for some misaligned copies, below 2048.
//!   2048 is that conservative bound, to be re-measured on NARF
//!   hardware. For `memset`, `rep stosb` from 512 bytes on ERMS
//!   parts: Linux's stack-erasure work found `rep stosq` winning
//!   from roughly 320–430 bytes; 512 keeps margin above both.
//! * Guarded vector (SSE2/AVX/AVX-512): 256 bytes and up, only in
//!   the gap the `rep` paths do not already cover (no FSRM/FSRS,
//!   and below the ERMS threshold or no ERMS), and only when a
//!   kernel SIMD guard is registered — see below. 256 is a floor
//!   chosen so the guard's save/restore can plausibly amortise; it
//!   is a benchmark question, not a measured optimum. Linux's
//!   kernel `memcpy` does not use AVX at all for exactly this
//!   reason, so this path must earn its keep in measurement or go.
//! * Everything else: a scalar 32-byte-per-iteration loop (the
//!   shape of Linux `memcpy_orig`'s main loop).
//! * No non-temporal stores: nothing here knows the destination
//!   will not be re-read, and Linux's plain `memcpy` does not use
//!   them either.
//!
//! `memmove` overlap: the overlapping-tail scalar and vector
//! paths are only for non-overlapping copies. A forward overlap
//! (`dst < src`) uses `rep movsb` where selected (architecturally
//! byte-forward) or a forward-safe scalar loop; a backward overlap
//! uses scalar backward copying, or backward `rep movsb` (DF=1,
//! restored before return) from 2048 bytes on ERMS parts. ERMS
//! does not enhance backward `rep movsb`, hence the high threshold
//! and no FSRM backward path.
//!
//! ## The SIMD guard seam (sibling lane)
//!
//! The kernel builds soft-float and `kernel_switch` saves no vector
//! state, so the vector variants must never run bare: the registers
//! may hold a user task's live state, or CR0.TS may be armed. They
//! run only inside a registered guard — the kernel FPU/SIMD guard
//! (xsave/xrstor) being built by a sibling lane, which this file
//! must not assume has merged. Until [`register_simd_guard`] is
//! called, dispatch never selects a vector path and behaviour is
//! scalar/`rep` only, which needs no guard. Merge order is
//! therefore free: this can land first (vector paths dormant), or
//! the guard can land first and register into this seam.
//!
//! Guard contract — `run(ctx)` may be called at most once, and only
//! if the guard has made it safe to clobber every vector register
//! up to the requested width (xmm for SSE2, ymm for AVX, zmm for
//! AVX-512; the variants touch xmm0–3 / ymm0–1 / zmm0 and, for AVX,
//! execute `vzeroupper`): mask preemption/migration as needed,
//! clear CR0.TS through the scheduler's sanctioned boundary
//! (`materialize_current_user_fpu`), save and restore the full
//! state including MXCSR, and return `false` without calling `run`
//! if it cannot (dispatch then falls back to scalar/`rep`). The
//! guard must not call `memcpy`/`memset`/`memmove` with a length
//! that would itself select a vector path (>= 256 bytes) — that
//! would re-enter the guard; small copies take the scalar path and
//! are safe. This mirrors Linux `kernel_fpu_begin`/`kernel_fpu_end`
//! (`arch/x86/kernel/fpu/core.c`) in role, not in mechanism.
//!
//! ## Early boot
//!
//! Capabilities are probed lazily on the first copy of 32+ bytes
//! and cached. If CR4.OSXSAVE is not yet set at probe time
//! (CPUID.1:ECX[27] clear), AVX/AVX-512 cannot be confirmed via
//! XCR0, so the result is not cached and the next large copy
//! re-probes; [`init`] (called from boot after XCR0 is set) makes
//! the common case probe exactly once. Scalar and `rep` paths are
//! safe before any of that, including before `init`.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Below this, scalar overlapping loads beat every string/vector
/// startup. Linux `memmove_64.S` uses the same 32-byte bound.
pub const SCALAR_MAX: usize = 32;
/// Guarded-vector floor; see the module docs. Benchmark-tunable.
pub const VECTOR_MIN: usize = 256;
/// ERMS `rep movsb` floor without FSRM; see the module docs.
pub const ERMS_COPY_MIN: usize = 2048;
/// ERMS `rep stosb` floor without FSRS; see the module docs.
pub const ERMS_SET_MIN: usize = 512;

/// Widest vector register file a variant will clobber. Passed to
/// the guard so it saves no more state than the variant touches.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SimdWidth {
    Sse2 = 16,
    Avx = 32,
    Avx512 = 64,
}

/// The guard interface a sibling lane implements. Registration
/// takes the plain function-pointer form ([`SimdGuardFn`]) so no
/// allocation or trait object is needed in the copy path; a type
/// implementing this trait adapts with one free function.
pub trait KernelSimdGuard {
    /// Run `run` with vector registers up to `width` safe to
    /// clobber, or return `false` without running it. See the
    /// module docs for the full contract.
    ///
    /// # Safety
    /// `run` must be called at most once, and only once the
    /// register state is saved.
    unsafe fn with_simd(width: SimdWidth, ctx: *mut (), run: unsafe fn(*mut ())) -> bool;
}

/// Registration form of [`KernelSimdGuard::with_simd`].
pub type SimdGuardFn = unsafe fn(SimdWidth, *mut (), unsafe fn(*mut ())) -> bool;

static GUARD: AtomicUsize = AtomicUsize::new(0);

/// Register the kernel SIMD guard, once, after every CPU has its
/// XCR0 set. Returns `false` if a guard is already registered.
/// Until this is called, vector paths are never selected.
pub fn register_simd_guard(guard: SimdGuardFn) -> bool {
    GUARD
        .compare_exchange(0, guard as usize, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

fn guard_registered() -> bool {
    GUARD.load(Ordering::Acquire) != 0
}

/// Run `f` inside the registered guard. `false` (and `f` not run)
/// when no guard is registered or it declines.
fn with_guard<F: FnOnce()>(width: SimdWidth, f: F) -> bool {
    let raw = GUARD.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: `raw` was stored by `register_simd_guard` from a
    // `SimdGuardFn`; nothing else writes GUARD.
    let guard: SimdGuardFn = unsafe { core::mem::transmute(raw) };
    struct Ctx<F>(Option<F>);
    unsafe fn trampoline<F: FnOnce()>(ctx: *mut ()) {
        // SAFETY: ctx points at the live `Ctx<F>` below; the guard
        // contract calls this at most once.
        let ctx = unsafe { &mut *ctx.cast::<Ctx<F>>() };
        if let Some(f) = ctx.0.take() {
            f();
        }
    }
    let mut ctx = Ctx(Some(f));
    // SAFETY: per the guard contract documented at module level;
    // `ctx` outlives the call.
    unsafe { guard(width, (&mut ctx as *mut Ctx<_>).cast(), trampoline::<F>) }
}

/// CPU capabilities relevant to dispatch, as probed from CPUID/XCR0.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    /// Enhanced REP MOVSB/STOSB: CPUID.7.0:EBX[9].
    pub erms: bool,
    /// Fast short REP MOVSB: CPUID.7.0:EDX[4].
    pub fsrm: bool,
    /// Fast short REP STOSB: CPUID.7.1:EAX[11].
    pub fsrs: bool,
    /// CPUID.1:EDX[26]; architectural on x86_64.
    pub sse2: bool,
    /// CPUID.1:ECX[28] with OSXSAVE and XCR0[2:1] set.
    pub avx: bool,
    /// CPUID.7.0:EBX[16] with AVX and XCR0[7:5] set.
    pub avx512: bool,
}

impl Caps {
    /// Widest usable vector width, if any.
    pub const fn widest(self) -> Option<SimdWidth> {
        if self.avx512 {
            Some(SimdWidth::Avx512)
        } else if self.avx {
            Some(SimdWidth::Avx)
        } else if self.sse2 {
            Some(SimdWidth::Sse2)
        } else {
            None
        }
    }

    const fn encode(self) -> u32 {
        (self.erms as u32)
            | (self.fsrm as u32) << 1
            | (self.fsrs as u32) << 2
            | (self.sse2 as u32) << 3
            | (self.avx as u32) << 4
            | (self.avx512 as u32) << 5
    }

    const fn decode(v: u32) -> Self {
        Self {
            erms: v & 1 != 0,
            fsrm: v & 2 != 0,
            fsrs: v & 4 != 0,
            sse2: v & 8 != 0,
            avx: v & 16 != 0,
            avx512: v & 32 != 0,
        }
    }
}

/// Probe CPUID/XCR0. The second return is `false` when OSXSAVE was
/// clear, meaning AVX/AVX-512 could not be confirmed and the result
/// must not be cached (see module docs).
fn probe() -> (Caps, bool) {
    // `__cpuid_count`, not hand-rolled asm: EBX cannot be an inline
    // asm operand on x86_64 (see `cpuid.rs` for the bug that taught
    // us). CPUID is legal at CPL=0 and in user mode; unsupported
    // leaves return zeros, and every leaf read is max-guarded.
    // SAFETY: as above.
    let (max_leaf, leaf1_ecx, leaf1_edx, leaf7_ebx, leaf7_edx, leaf7_1_eax) = unsafe {
        let max = core::arch::x86_64::__cpuid_count(0, 0).eax;
        let l1 = core::arch::x86_64::__cpuid_count(1, 0);
        let (ebx7, edx7, eax7_1) = if max >= 7 {
            let l7 = core::arch::x86_64::__cpuid_count(7, 0);
            // Leaf 7 sub-leaf 1 exists iff sub-leaf 0's EAX >= 1.
            let eax7_1 = if l7.eax >= 1 {
                core::arch::x86_64::__cpuid_count(7, 1).eax
            } else {
                0
            };
            (l7.ebx, l7.edx, eax7_1)
        } else {
            (0, 0, 0)
        };
        (max, l1.ecx, l1.edx, ebx7, edx7, eax7_1)
    };
    let _ = max_leaf;
    let osxsave = leaf1_ecx & (1 << 27) != 0;
    // XGETBV #UDs unless CR4.OSXSAVE is set, which is exactly what
    // CPUID.1:ECX[27] reports.
    let xcr0 = if osxsave {
        let (lo, hi): (u32, u32);
        // SAFETY: OSXSAVE confirmed above; ECX=0 selects XCR0.
        unsafe {
            core::arch::asm!(
                "xgetbv",
                in("ecx") 0u32,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        ((hi as u64) << 32) | lo as u64
    } else {
        0
    };
    let avx = leaf1_ecx & (1 << 28) != 0 && xcr0 & 0b110 == 0b110;
    let caps = Caps {
        erms: leaf7_ebx & (1 << 9) != 0,
        fsrm: leaf7_edx & (1 << 4) != 0,
        fsrs: leaf7_1_eax & (1 << 11) != 0,
        sse2: leaf1_edx & (1 << 26) != 0,
        avx,
        avx512: avx && leaf7_ebx & (1 << 16) != 0 && xcr0 & (0b111 << 5) == 0b111 << 5,
    };
    (caps, osxsave)
}

const CAPS_UNPROBED: u32 = u32::MAX;
static CAPS: AtomicU32 = AtomicU32::new(CAPS_UNPROBED);

/// Cached capabilities, probing on first use. Uncached (re-probed)
/// while OSXSAVE is still clear, per the module docs.
pub fn caps() -> Caps {
    let cached = CAPS.load(Ordering::Acquire);
    if cached != CAPS_UNPROBED {
        return Caps::decode(cached);
    }
    let (caps, cacheable) = probe();
    if cacheable {
        // Racing probes compute the same value; either store wins.
        CAPS.store(caps.encode(), Ordering::Release);
    }
    caps
}

/// Ranges of the statics that a copy, a fill or a move of 32 bytes or
/// more reads, for `FRAME_TCB` tagging (frame/ `tcb`): the compiler
/// calls `memcpy` for the move of a large value, code that runs with
/// FRAME closed included, and such a scope reads only its own key and
/// the TCB key. They are written in FRAME rights, which leave the TCB
/// key read-write: `CAPS` by the first large copy, `GUARD` by
/// [`register_simd_guard`].
pub fn tcb_ranges() -> [(&'static str, u64, u64); 2] {
    [
        (
            "copy capabilities",
            core::ptr::addr_of!(CAPS) as u64,
            core::mem::size_of_val(&CAPS) as u64,
        ),
        (
            "copy SIMD guard",
            core::ptr::addr_of!(GUARD) as u64,
            core::mem::size_of_val(&GUARD) as u64,
        ),
    ]
}

/// Probe and cache capabilities now. Call once from boot after
/// CR4.OSXSAVE/XCR0 are set; copies before this still work (scalar
/// and `rep` paths, lazy probe).
pub fn init() {
    let _ = caps();
}

/// Which implementation a copy/set of a given length takes. Pure,
/// so the selection table is fixture-testable without hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Path {
    Scalar,
    /// `rep movsb` (forward) / `rep stosb`.
    Rep,
    /// Backward `rep movsb` for overlapping `memmove`.
    RepBackward,
    ScalarBackward,
    Vector(SimdWidth),
}

/// Selection for `memcpy` and for forward/non-overlapping
/// `memmove`. `guard` is whether a SIMD guard is registered.
pub const fn select_copy(len: usize, caps: Caps, guard: bool) -> Path {
    if len < SCALAR_MAX {
        Path::Scalar
    } else if caps.fsrm || (len >= ERMS_COPY_MIN && caps.erms) {
        Path::Rep
    } else if len >= VECTOR_MIN && guard {
        match caps.widest() {
            Some(w) => Path::Vector(w),
            None => Path::Scalar,
        }
    } else {
        Path::Scalar
    }
}

/// Selection for `memset`.
pub const fn select_set(len: usize, caps: Caps, guard: bool) -> Path {
    if len < SCALAR_MAX {
        Path::Scalar
    } else if caps.fsrs || (len >= ERMS_SET_MIN && caps.erms) {
        Path::Rep
    } else if len >= VECTOR_MIN && guard {
        match caps.widest() {
            Some(w) => Path::Vector(w),
            None => Path::Scalar,
        }
    } else {
        Path::Scalar
    }
}

/// Selection for a backward-overlapping `memmove` (`dst > src` and
/// the ranges overlap). Vector paths are never used here: their
/// overlapping tail store would corrupt not-yet-read source bytes.
pub const fn select_move_backward(len: usize, caps: Caps) -> Path {
    if len >= ERMS_COPY_MIN && caps.erms {
        Path::RepBackward
    } else {
        Path::ScalarBackward
    }
}

// ─── Scalar variants ──────────────────────────────────────────────
// Written so the compiler cannot idiom-recognise them into a call
// to `memcpy` itself: small sizes are fixed-width unaligned
// accesses, the bulk loop is inline asm.

/// Scalar forward copy, any length. Overlapping ranges are the
/// caller's problem (this is the `memcpy` contract).
///
/// # Safety
/// `src`/`dst` valid for `len` bytes; ranges must not overlap in a
/// way a forward copy corrupts (use [`move_bytes`] if unsure).
pub unsafe fn scalar_copy(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract; every access is inside [0, len).
    unsafe {
        if len >= 32 {
            // 32 bytes per iteration, then an overlapping final 32.
            let bulk = len & !31;
            core::arch::asm!(
                "2:",
                "mov rax, [{src}]",
                "mov rcx, [{src} + 8]",
                "mov rdx, [{src} + 16]",
                "mov r8, [{src} + 24]",
                "mov [{dst}], rax",
                "mov [{dst} + 8], rcx",
                "mov [{dst} + 16], rdx",
                "mov [{dst} + 24], r8",
                "add {src}, 32",
                "add {dst}, 32",
                "sub {n}, 32",
                "jnz 2b",
                src = inout(reg) src => _,
                dst = inout(reg) dst => _,
                n = inout(reg) bulk => _,
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("r8") _,
                options(nostack),
            );
            let tail = len - 32;
            for i in [0usize, 8, 16, 24] {
                let v = src.add(tail + i).cast::<u64>().read_unaligned();
                dst.add(tail + i).cast::<u64>().write_unaligned(v);
            }
        } else if len >= 16 {
            for i in [0usize, len - 16] {
                let a = src.add(i).cast::<u64>().read_unaligned();
                let b = src.add(i + 8).cast::<u64>().read_unaligned();
                dst.add(i).cast::<u64>().write_unaligned(a);
                dst.add(i + 8).cast::<u64>().write_unaligned(b);
            }
        } else if len >= 8 {
            let a = src.cast::<u64>().read_unaligned();
            let b = src.add(len - 8).cast::<u64>().read_unaligned();
            dst.cast::<u64>().write_unaligned(a);
            dst.add(len - 8).cast::<u64>().write_unaligned(b);
        } else if len >= 4 {
            let a = src.cast::<u32>().read_unaligned();
            let b = src.add(len - 4).cast::<u32>().read_unaligned();
            dst.cast::<u32>().write_unaligned(a);
            dst.add(len - 4).cast::<u32>().write_unaligned(b);
        } else if len >= 2 {
            let a = src.cast::<u16>().read_unaligned();
            let b = src.add(len - 2).cast::<u16>().read_unaligned();
            dst.cast::<u16>().write_unaligned(a);
            dst.add(len - 2).cast::<u16>().write_unaligned(b);
        } else if len == 1 {
            dst.write(src.read());
        }
    }
}

/// Scalar backward copy for overlapping `memmove` with `dst > src`.
///
/// # Safety
/// `src`/`dst` valid for `len` bytes.
pub unsafe fn scalar_copy_backward(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract; copying from the end keeps every
    // source byte ahead of the write cursor when dst > src, and is
    // also correct for non-overlapping ranges.
    unsafe {
        let mut i = len;
        while i >= 32 {
            i -= 32;
            for j in [24usize, 16, 8, 0] {
                // Unaligned, not volatile: memmove pointers carry no
                // alignment guarantee (kexec-guest 50403654387 panicked
                // on write_volatile alignment in acpi-scan). The fence
                // keeps the load-before-store order volatile pinned.
                let v = src.add(i + j).cast::<u64>().read_unaligned();
                dst.add(i + j).cast::<u64>().write_unaligned(v);
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            }
        }
        while i >= 8 {
            i -= 8;
            let v = src.add(i).cast::<u64>().read_unaligned();
            dst.add(i).cast::<u64>().write_unaligned(v);
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        while i > 0 {
            i -= 1;
            dst.add(i).write_volatile(src.add(i).read_volatile());
        }
    }
}

/// Forward copy that is safe when `dst <= src` and the ranges
/// overlap (`memmove` forward case). Unlike [`scalar_copy`] it
/// never uses an overlapping tail block: each 32-byte block is
/// fully loaded before it is stored, and blocks advance in order,
/// so a store can only overwrite source bytes already consumed.
/// The small-size path uses volatile accesses to pin the order.
///
/// # Safety
/// `src`/`dst` valid for `len` bytes, and `dst <= src` or the
/// ranges do not overlap.
pub unsafe fn scalar_copy_forward(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract; see the ordering argument above.
    unsafe {
        if len >= 32 {
            let bulk = len & !31;
            core::arch::asm!(
                "2:",
                "mov rax, [{src}]",
                "mov rcx, [{src} + 8]",
                "mov rdx, [{src} + 16]",
                "mov r8, [{src} + 24]",
                "mov [{dst}], rax",
                "mov [{dst} + 8], rcx",
                "mov [{dst} + 16], rdx",
                "mov [{dst} + 24], r8",
                "add {src}, 32",
                "add {dst}, 32",
                "sub {n}, 32",
                "jnz 2b",
                src = inout(reg) src => _,
                dst = inout(reg) dst => _,
                n = inout(reg) bulk => _,
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("r8") _,
                options(nostack),
            );
            let mut i = bulk;
            while i < len {
                dst.add(i).write_volatile(src.add(i).read_volatile());
                i += 1;
            }
        } else {
            let mut i = 0;
            while i + 8 <= len {
                // See scalar_copy_backward: unaligned + fence, not
                // volatile (no alignment guarantee on memmove).
                let v = src.add(i).cast::<u64>().read_unaligned();
                dst.add(i).cast::<u64>().write_unaligned(v);
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                i += 8;
            }
            while i < len {
                dst.add(i).write_volatile(src.add(i).read_volatile());
                i += 1;
            }
        }
    }
}

/// Scalar `memset`, any length.
///
/// # Safety
/// `dst` valid for `len` bytes.
pub unsafe fn scalar_set(dst: *mut u8, byte: u8, len: usize) {
    let word = u64::from(byte) * 0x0101_0101_0101_0101;
    // SAFETY: caller contract; every access is inside [0, len).
    unsafe {
        if len >= 32 {
            let bulk = len & !31;
            core::arch::asm!(
                "2:",
                "mov [{dst}], {word}",
                "mov [{dst} + 8], {word}",
                "mov [{dst} + 16], {word}",
                "mov [{dst} + 24], {word}",
                "add {dst}, 32",
                "sub {n}, 32",
                "jnz 2b",
                dst = inout(reg) dst => _,
                n = inout(reg) bulk => _,
                word = in(reg) word,
                options(nostack),
            );
            let tail = len - 32;
            for i in [0usize, 8, 16, 24] {
                dst.add(tail + i).cast::<u64>().write_unaligned(word);
            }
        } else if len >= 16 {
            for i in [0usize, len - 16] {
                dst.add(i).cast::<u64>().write_unaligned(word);
                dst.add(i + 8).cast::<u64>().write_unaligned(word);
            }
        } else if len >= 8 {
            dst.cast::<u64>().write_unaligned(word);
            dst.add(len - 8).cast::<u64>().write_unaligned(word);
        } else if len >= 4 {
            dst.cast::<u32>().write_unaligned(word as u32);
            dst.add(len - 4).cast::<u32>().write_unaligned(word as u32);
        } else if len >= 2 {
            dst.cast::<u16>().write_unaligned(word as u16);
            dst.add(len - 2).cast::<u16>().write_unaligned(word as u16);
        } else if len == 1 {
            dst.write(byte);
        }
    }
}

// ─── rep variants (no guard needed) ───────────────────────────────

/// Forward `rep movsb`. Assumes DF=0, per the ABI.
///
/// # Safety
/// `src`/`dst` valid for `len` bytes, forward-copy-safe overlap.
pub unsafe fn rep_copy(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract. RCX/RSI/RDI are the architected
    // string operands; flags are clobbered by the instruction's
    // implicit updates only in the sense the ABI already allows
    // (DF is read, not written, and must be 0 on entry).
    unsafe {
        core::arch::asm!(
            "rep movsb",
            inout("rcx") len => _,
            inout("rsi") src => _,
            inout("rdi") dst => _,
            options(nostack),
        );
    }
}

/// Backward `rep movsb` for overlapping `memmove` with `dst > src`.
/// DF is set for the copy and cleared before return, restoring the
/// ABI invariant.
///
/// # Safety
/// `src`/`dst` valid for `len` bytes.
pub unsafe fn rep_copy_backward(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller contract; pointers start at the last byte.
    // `cld` runs on the only exit path, so DF=0 on return even
    // though the asm block as a whole does not preserve flags.
    unsafe {
        core::arch::asm!(
            "std",
            "rep movsb",
            "cld",
            inout("rcx") len => _,
            inout("rsi") src.add(len - 1) => _,
            inout("rdi") dst.add(len - 1) => _,
            options(nostack),
        );
    }
}

/// `rep stosb`. Assumes DF=0, per the ABI.
///
/// # Safety
/// `dst` valid for `len` bytes.
pub unsafe fn rep_set(dst: *mut u8, byte: u8, len: usize) {
    // SAFETY: caller contract; AL/RCX/RDI are the architected
    // string operands.
    unsafe {
        core::arch::asm!(
            "rep stosb",
            in("al") byte,
            inout("rcx") len => _,
            inout("rdi") dst => _,
            options(nostack),
        );
    }
}

// ─── Vector variants (guard required) ─────────────────────────────
// Each requires len >= 64 (dispatch only selects them from
// VECTOR_MIN) and a non-overlapping copy: the final 64 bytes are
// copied with an overlapping tail block, glibc-style.

/// SSE2 copy. Legacy-SSE encoded: upper YMM/ZMM bits untouched.
///
/// # Safety
/// Inside a guard for [`SimdWidth::Sse2`]; `src`/`dst` valid for
/// `len >= 64` bytes and non-overlapping.
pub unsafe fn sse2_copy(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract. Loop copies 64-byte blocks while
    // at least 64 remain, then the final 64 bytes unconditionally.
    unsafe {
        core::arch::asm!(
            "mov {n}, {len}",
            "2:",
            "movdqu xmm0, [{src}]",
            "movdqu xmm1, [{src} + 16]",
            "movdqu xmm2, [{src} + 32]",
            "movdqu xmm3, [{src} + 48]",
            "movdqu [{dst}], xmm0",
            "movdqu [{dst} + 16], xmm1",
            "movdqu [{dst} + 32], xmm2",
            "movdqu [{dst} + 48], xmm3",
            "add {src}, 64",
            "add {dst}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            // Final 64 bytes: src/dst have advanced by len & !63,
            // so the tail block starts at end - 64 via negative
            // offsets from the advanced pointers plus remainder.
            "lea {src}, [{src} + {n} - 64]",
            "lea {dst}, [{dst} + {n} - 64]",
            "movdqu xmm0, [{src}]",
            "movdqu xmm1, [{src} + 16]",
            "movdqu xmm2, [{src} + 32]",
            "movdqu xmm3, [{src} + 48]",
            "movdqu [{dst}], xmm0",
            "movdqu [{dst} + 16], xmm1",
            "movdqu [{dst} + 32], xmm2",
            "movdqu [{dst} + 48], xmm3",
            src = inout(reg) src => _,
            dst = inout(reg) dst => _,
            len = in(reg) len,
            n = out(reg) _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            options(nostack),
        );
    }
}

/// AVX copy (VEX-encoded, `vzeroupper` before return).
///
/// # Safety
/// Inside a guard for [`SimdWidth::Avx`]; `src`/`dst` valid for
/// `len >= 64` bytes and non-overlapping.
pub unsafe fn avx_copy(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract; loop/tail shape as `sse2_copy`.
    unsafe {
        core::arch::asm!(
            "mov {n}, {len}",
            "2:",
            "vmovdqu ymm0, [{src}]",
            "vmovdqu ymm1, [{src} + 32]",
            "vmovdqu [{dst}], ymm0",
            "vmovdqu [{dst} + 32], ymm1",
            "add {src}, 64",
            "add {dst}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            "lea {src}, [{src} + {n} - 64]",
            "lea {dst}, [{dst} + {n} - 64]",
            "vmovdqu ymm0, [{src}]",
            "vmovdqu ymm1, [{src} + 32]",
            "vmovdqu [{dst}], ymm0",
            "vmovdqu [{dst} + 32], ymm1",
            "vzeroupper",
            src = inout(reg) src => _,
            dst = inout(reg) dst => _,
            len = in(reg) len,
            n = out(reg) _,
            out("ymm0") _,
            out("ymm1") _,
            options(nostack),
        );
    }
}

/// AVX-512 copy (EVEX-encoded, `vmovdqu64`).
///
/// # Safety
/// Inside a guard for [`SimdWidth::Avx512`]; `src`/`dst` valid for
/// `len >= 64` bytes and non-overlapping.
pub unsafe fn avx512_copy(dst: *mut u8, src: *const u8, len: usize) {
    // SAFETY: caller contract; loop/tail shape as `sse2_copy`.
    unsafe {
        core::arch::asm!(
            "mov {n}, {len}",
            "2:",
            "vmovdqu64 zmm0, [{src}]",
            "vmovdqu64 [{dst}], zmm0",
            "add {src}, 64",
            "add {dst}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            "lea {src}, [{src} + {n} - 64]",
            "lea {dst}, [{dst} + {n} - 64]",
            "vmovdqu64 zmm0, [{src}]",
            "vmovdqu64 [{dst}], zmm0",
            src = inout(reg) src => _,
            dst = inout(reg) dst => _,
            len = in(reg) len,
            n = out(reg) _,
            out("zmm0") _,
            options(nostack),
        );
    }
}

/// SSE2 `memset`. Legacy-SSE encoded.
///
/// # Safety
/// Inside a guard for [`SimdWidth::Sse2`]; `dst` valid for
/// `len >= 64` bytes.
pub unsafe fn sse2_set(dst: *mut u8, byte: u8, len: usize) {
    let word = u64::from(byte) * 0x0101_0101_0101_0101;
    // SAFETY: caller contract. The byte pattern is built in a GPR
    // and broadcast with movq/pshufd, so no SSSE3 is required.
    unsafe {
        core::arch::asm!(
            "movq xmm0, {word}",
            "pshufd xmm0, xmm0, 0",
            "mov {n}, {len}",
            "2:",
            "movdqu [{dst}], xmm0",
            "movdqu [{dst} + 16], xmm0",
            "movdqu [{dst} + 32], xmm0",
            "movdqu [{dst} + 48], xmm0",
            "add {dst}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            "lea {dst}, [{dst} + {n} - 64]",
            "movdqu [{dst}], xmm0",
            "movdqu [{dst} + 16], xmm0",
            "movdqu [{dst} + 32], xmm0",
            "movdqu [{dst} + 48], xmm0",
            dst = inout(reg) dst => _,
            len = in(reg) len,
            word = in(reg) word,
            n = out(reg) _,
            out("xmm0") _,
            options(nostack),
        );
    }
}

/// AVX `memset` (`vbroadcastss` is AVX, so no AVX2 is required).
///
/// # Safety
/// Inside a guard for [`SimdWidth::Avx`]; `dst` valid for
/// `len >= 64` bytes.
pub unsafe fn avx_set(dst: *mut u8, byte: u8, len: usize) {
    let word = u32::from(byte) * 0x0101_0101;
    // SAFETY: caller contract.
    unsafe {
        core::arch::asm!(
            "vmovd xmm0, {word:e}",
            "vbroadcastss ymm0, xmm0",
            "mov {n}, {len}",
            "2:",
            "vmovdqu [{dst}], ymm0",
            "vmovdqu [{dst} + 32], ymm0",
            "add {dst}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            "lea {dst}, [{dst} + {n} - 64]",
            "vmovdqu [{dst}], ymm0",
            "vmovdqu [{dst} + 32], ymm0",
            "vzeroupper",
            dst = inout(reg) dst => _,
            len = in(reg) len,
            word = in(reg) u64::from(word),
            n = out(reg) _,
            out("ymm0") _,
            options(nostack),
        );
    }
}

/// AVX-512 `memset` (`vpbroadcastq` is AVX-512F; no BW needed).
///
/// # Safety
/// Inside a guard for [`SimdWidth::Avx512`]; `dst` valid for
/// `len >= 64` bytes.
pub unsafe fn avx512_set(dst: *mut u8, byte: u8, len: usize) {
    let word = u64::from(byte) * 0x0101_0101_0101_0101;
    // SAFETY: caller contract.
    unsafe {
        core::arch::asm!(
            "vmovq xmm0, {word}",
            "vpbroadcastq zmm0, xmm0",
            "mov {n}, {len}",
            "2:",
            "vmovdqu64 [{dst}], zmm0",
            "add {dst}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            "lea {dst}, [{dst} + {n} - 64]",
            "vmovdqu64 [{dst}], zmm0",
            dst = inout(reg) dst => _,
            len = in(reg) len,
            word = in(reg) word,
            n = out(reg) _,
            out("zmm0") _,
            options(nostack),
        );
    }
}

// ─── Dispatched entry points ──────────────────────────────────────

/// Dispatched forward copy (`memcpy` semantics).
///
/// # Safety
/// `src`/`dst` valid for `len` bytes; ranges must not overlap.
pub unsafe fn copy_bytes(dst: *mut u8, src: *const u8, len: usize) {
    if len < SCALAR_MAX {
        // SAFETY: caller contract; no probe needed below 32.
        unsafe { scalar_copy(dst, src, len) };
        return;
    }
    match select_copy(len, caps(), guard_registered()) {
        Path::Rep => {
            // SAFETY: caller contract; selection guarantees the
            // feature bit for the string instruction.
            unsafe { rep_copy(dst, src, len) }
        }
        Path::Vector(width) => {
            let ran = with_guard(width, || {
                // SAFETY: inside the guard for `width`; len >=
                // VECTOR_MIN >= 64 and non-overlapping per caller.
                unsafe {
                    match width {
                        SimdWidth::Sse2 => sse2_copy(dst, src, len),
                        SimdWidth::Avx => avx_copy(dst, src, len),
                        SimdWidth::Avx512 => avx512_copy(dst, src, len),
                    }
                }
            });
            if !ran {
                // SAFETY: caller contract; guard declined.
                unsafe { scalar_copy(dst, src, len) }
            }
        }
        _ => {
            // SAFETY: caller contract.
            unsafe { scalar_copy(dst, src, len) }
        }
    }
}

/// Dispatched `memset`.
///
/// # Safety
/// `dst` valid for `len` bytes.
pub unsafe fn set_bytes(dst: *mut u8, byte: u8, len: usize) {
    if len < SCALAR_MAX {
        // SAFETY: caller contract; no probe needed below 32.
        unsafe { scalar_set(dst, byte, len) };
        return;
    }
    match select_set(len, caps(), guard_registered()) {
        Path::Rep => {
            // SAFETY: caller contract; selection guarantees FSRS
            // or ERMS for the string instruction.
            unsafe { rep_set(dst, byte, len) }
        }
        Path::Vector(width) => {
            let ran = with_guard(width, || {
                // SAFETY: inside the guard for `width`; len >=
                // VECTOR_MIN >= 64.
                unsafe {
                    match width {
                        SimdWidth::Sse2 => sse2_set(dst, byte, len),
                        SimdWidth::Avx => avx_set(dst, byte, len),
                        SimdWidth::Avx512 => avx512_set(dst, byte, len),
                    }
                }
            });
            if !ran {
                // SAFETY: caller contract; guard declined.
                unsafe { scalar_set(dst, byte, len) }
            }
        }
        _ => {
            // SAFETY: caller contract.
            unsafe { scalar_set(dst, byte, len) }
        }
    }
}

/// Dispatched `memmove`: correct for any overlap.
///
/// # Safety
/// `src`/`dst` valid for `len` bytes.
pub unsafe fn move_bytes(dst: *mut u8, src: *const u8, len: usize) {
    let dst_addr = dst as usize;
    let src_addr = src as usize;
    if dst_addr > src_addr && dst_addr - src_addr < len {
        // Backward overlap. Small copies stay scalar without probing.
        if len < SCALAR_MAX {
            // SAFETY: caller contract.
            unsafe { scalar_copy_backward(dst, src, len) };
            return;
        }
        match select_move_backward(len, caps()) {
            Path::RepBackward => {
                // SAFETY: caller contract; ERMS confirmed by selection.
                unsafe { rep_copy_backward(dst, src, len) }
            }
            _ => {
                // SAFETY: caller contract.
                unsafe { scalar_copy_backward(dst, src, len) }
            }
        }
        return;
    }
    if src_addr > dst_addr && src_addr - dst_addr < len {
        // Forward overlap: the overlapping-tail scalar and vector
        // paths would corrupt unread source bytes, so only `rep
        // movsb` (architecturally byte-forward) or the forward-safe
        // scalar path may run.
        if len >= SCALAR_MAX && select_copy(len, caps(), false) == Path::Rep {
            // SAFETY: caller contract; FSRM/ERMS confirmed by
            // selection, forward string copy is overlap-safe here.
            unsafe { rep_copy(dst, src, len) };
        } else {
            // SAFETY: caller contract; dst <= src in this branch.
            unsafe { scalar_copy_forward(dst, src, len) };
        }
        return;
    }
    // Non-overlapping: full dispatch.
    // SAFETY: caller contract; ranges proven disjoint above.
    unsafe { copy_bytes(dst, src, len) };
}

// ─── C symbols ────────────────────────────────────────────────────
// Strong definitions overriding compiler-builtins' weak ones, so
// compiler-generated copies (struct assignment, slice copy, zeroing)
// take the dispatched paths too, not just explicit callers. These
// must never call anything that can itself emit a `memcpy`/
// `memset` call: the variants above are asm or fixed-width accesses
// for exactly that reason.

/// # Safety
/// C `memcpy` contract: valid, non-overlapping, `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { copy_bytes(dst, src, len) };
    dst
}

/// # Safety
/// C `memmove` contract: valid for `len` bytes, overlap allowed.
#[no_mangle]
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { move_bytes(dst, src, len) };
    dst
}

/// # Safety
/// C `memset` contract: `dst` valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut u8, byte: i32, len: usize) -> *mut u8 {
    // SAFETY: caller contract; C converts `byte` to unsigned char.
    unsafe { set_bytes(dst, byte as u8, len) };
    dst
}
