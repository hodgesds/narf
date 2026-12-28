// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 fault-guarded kernel↔user byte copy.
//!
//! This is the aarch64 analogue of `crate::x86_64::smap::copy_user_guarded`
//! (Linux analogue: `arch/arm64/lib/copy_from_user.S` /
//! `copy_to_user.S` plus their exception-table `_asm_extable` fixups).
//!
//! aarch64 has no SMAP/STAC window to open — PAN is the closest analogue
//! and NARF does not gate the kernel↔user channel on it — so this helper
//! is purely the fault-fixup half: it performs a byte-wise copy inside a
//! window where the per-CPU recoverable probe (`crate::aarch64::probe`)
//! is armed. Faults the EL1 data-abort handler can heal transparently —
//! demand-paging a fresh mmap page, stack growth, COW split — run FIRST
//! on the abort path and `eret` back to the faulting `ldrb`/`strb`, which
//! resumes cleanly (the loop's whole state lives in the loop registers);
//! the probe never fires for those. Only faults with no recovery reach
//! `probe::consume`, which redirects `ELR_EL1` to the local recovery
//! label past the copy — exactly the x86_64 shape.
//!
//! Returns `Ok(())` on a complete copy, `Err(bytes_remaining)` when a
//! fault was caught (`bytes_remaining` counts the not-copied tail of the
//! whole `len`; always > 0 on `Err`).
//!
//! The transfer is chunked (64 KiB) and each chunk runs with IRQs masked:
//! the probe slot is per-CPU and single-depth, so an IRQ-driven context
//! switch while armed would let another task on this CPU clobber the
//! armed probe. 64 KiB bounds each IRQ-off window; the 16 MiB
//! `MAX_USER_COPY` worst case is 256 short windows, not one blackout.
//! This mirrors the x86_64 constraint exactly.

#![cfg(target_arch = "aarch64")]
#![allow(dead_code)]

use core::arch::asm;
use core::sync::atomic::{compiler_fence, AtomicBool, Ordering};

use crate::aarch64::probe;

/// Per-CPU marker for the interval where [`copy_user_guarded`] owns the
/// recoverable-probe slot. A data abort in this interval can park the task, so
/// its heal runs between [`suspend_guarded_copy`] and [`resume_guarded_copy`],
/// which carry the slot with the task instead of leaving it on this CPU.
#[repr(C, align(64))]
struct GuardedCopyMarker {
    armed: AtomicBool,
    _pad: [u8; 63],
}

impl GuardedCopyMarker {
    const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            _pad: [0; 63],
        }
    }
}

const _: () = assert!(core::mem::size_of::<GuardedCopyMarker>() == 64);

static GUARDED_COPY: [GuardedCopyMarker; narf_lib::percpu::MAX_CPUS] =
    [const { GuardedCopyMarker::new() }; narf_lib::percpu::MAX_CPUS];

#[inline]
fn guarded_copy_marker() -> &'static GuardedCopyMarker {
    let cpu = crate::current_cpu_id().raw() as usize;
    &GUARDED_COPY[cpu.min(narf_lib::percpu::MAX_CPUS - 1)]
}

/// Whether this CPU is inside [`copy_user_guarded`]'s probe window.
#[doc(hidden)]
#[inline]
pub fn guarded_copy_armed() -> bool {
    guarded_copy_marker().armed.load(Ordering::Acquire)
}

/// A guarded copy's recovery, lifted off its CPU by
/// [`suspend_guarded_copy`] while the abort handler may sleep.
#[derive(Debug)]
#[must_use = "a suspended guarded copy must be resumed before the abort returns"]
pub struct SuspendedGuardedCopy {
    recovery: u64,
}

/// Lift this CPU's guarded-copy state (the armed marker and the probe's
/// recovery) off the CPU, for an EL1 abort handler about to run a heal that
/// can park the task — a file-backed page whose read is still in flight, or
/// reclaim that has to free a page first.
/// Returns `None` when no guarded copy is armed here.
///
/// Mirrors `x86_64::smap::suspend_guarded_copy`: the copy masks IRQs, but a
/// heal inside it can context-switch and resume on another CPU, which would
/// leave the recovery armed on the old CPU (for another task's fault to
/// consume) and none on the new one (the copy's next abort is fatal).
///
/// Call with IRQs masked (the exception entry state), and pair every `Some`
/// with [`resume_guarded_copy`] before the handler returns.
#[doc(hidden)]
pub fn suspend_guarded_copy() -> Option<SuspendedGuardedCopy> {
    let marker = guarded_copy_marker();
    if !marker.armed.load(Ordering::Acquire) {
        return None;
    }
    let recovery = probe::take();
    marker.armed.store(false, Ordering::Release);
    Some(SuspendedGuardedCopy { recovery })
}

/// Re-arm a [`suspend_guarded_copy`] state on whichever CPU the task is on
/// now, masking IRQs first so it cannot be separated from the task again
/// before the `eret` restores the copy's own (masked) PSTATE.
#[doc(hidden)]
pub fn resume_guarded_copy(suspended: SuspendedGuardedCopy) {
    // SAFETY: masking IRQs at EL1 is always legal; the copy being resumed
    // runs masked and the `eret` restores SPSR's mask anyway.
    unsafe {
        crate::aarch64::asm::disable_interrupts();
    }
    set_guarded_copy_armed(true);
    if suspended.recovery != 0 {
        probe::arm(suspended.recovery);
    }
}

#[inline]
fn set_guarded_copy_armed(armed: bool) {
    let marker = guarded_copy_marker();
    let old = marker.armed.load(Ordering::Relaxed);
    debug_assert_ne!(old, armed, "nested or unbalanced guarded user copy");
    // This record has one writer: its own CPU with IRQs masked. A release
    // store is sufficient for the synchronous abort handler's acquire load.
    marker.armed.store(armed, Ordering::Release);
}

/// Fault-guarded byte copy from `src` to `dst` for `len` bytes.
///
/// # Safety
/// - EL1, not IRQ context.
/// - The *kernel* side (`dst` for a from-user copy, `src` for a to-user
///   copy) must be valid for `len` bytes. The *other* side may be an
///   arbitrary (even hostile) user pointer — surviving it is the point.
pub unsafe fn copy_user_guarded(dst: *mut u8, src: *const u8, len: usize) -> Result<(), usize> {
    const CHUNK: usize = 64 * 1024;
    let mut done = 0usize;
    while done < len {
        let n = core::cmp::min(CHUNK, len - done);

        // Save DAIF.I, then mask IRQs: no context switch may run while
        // the probe is armed (single per-CPU slot). `disable_interrupts`
        // is idempotent, so we read DAIF first to know whether to
        // re-enable afterwards.
        let daif: u64;
        // SAFETY: reading DAIF at EL1 is always defined.
        unsafe {
            asm!("mrs {d}, daif", d = out(reg) daif, options(nomem, nostack, preserves_flags));
        }
        let irqs_were_unmasked = (daif & (1 << 7)) == 0;
        // SAFETY: masking IRQs at EL1 is always legal.
        unsafe {
            crate::aarch64::asm::disable_interrupts();
        }

        // Compute the recovery PC (the address of the `99:` label below)
        // and arm the probe with it. On an unrecoverable data abort the
        // handler rewrites ELR_EL1 to this address; the loop's `count`
        // register (x-reg bound to `remaining`) then holds the bytes not
        // yet copied for this chunk.
        let recovery: u64;
        // SAFETY: ADR of a local label. `99f` resolves forward into the
        // copy block below.
        unsafe {
            asm!("adr {r}, 99f", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        set_guarded_copy_armed(true);
        probe::arm(recovery);

        let remaining: usize;
        compiler_fence(Ordering::SeqCst);
        // SAFETY: `dst`/`src` advanced by `done`; the kernel side is
        // valid for the whole `len` by contract, the user side may fault.
        // On an unrecoverable abort the handler sets ELR to `99:` with
        // `remaining` = bytes left in this chunk; on a healed abort the
        // `eret` re-executes the faulting `ldrb`/`strb` with the same
        // register state and the loop continues.
        unsafe {
            asm!(
                "1:",
                "cbz {cnt}, 99f",
                "ldrb {tmp:w}, [{s}]",
                "strb {tmp:w}, [{d}]",
                "add {s}, {s}, #1",
                "add {d}, {d}, #1",
                "sub {cnt}, {cnt}, #1",
                "b 1b",
                "99:",
                s = inout(reg) src.add(done) => _,
                d = inout(reg) dst.add(done) => _,
                cnt = inout(reg) n => remaining,
                tmp = out(reg) _,
                options(nostack),
            );
        }
        compiler_fence(Ordering::SeqCst);

        let caught = probe::disarm();
        set_guarded_copy_armed(false);

        // Restore IRQ mask exactly as found.
        if irqs_were_unmasked {
            // SAFETY: re-enabling interrupts we masked above.
            unsafe {
                crate::aarch64::asm::enable_interrupts();
            }
        }

        if caught.fired {
            // `remaining` is the count left in *this* chunk; the tail of
            // the whole `len` is the untouched later chunks plus that.
            return Err(len - done - (n - remaining));
        }
        done += n;
    }
    Ok(())
}

/// Fault-guarded 32-bit compare-and-exchange on a *user* address.
///
/// The aarch64 analogue of `crate::x86_64::smap::cmpxchg_user_guarded`, and
/// the atomic half of `FUTEX_WAKE_OP`. Linux implements that op with a real
/// exclusive-monitor sequence (`arch/arm64/include/asm/futex.h` — `ldxr` /
/// `stlxr` with `_ASM_EXTABLE` fixups); a plain load followed by a plain
/// store lets two CPUs racing on one futex word silently lose updates.
///
/// Returns the word actually observed at `uaddr`: equal to `old` means the
/// exchange happened, anything else means it did not and the caller should
/// recompute and retry. `Err(())` is a fault the probe caught — an address
/// a racing `munmap` removed — reported by the caller as `EFAULT`, the same
/// contract [`copy_user_guarded`] provides.
///
/// `uaddr` must be 4-byte aligned. Futex addresses are alignment-checked at
/// syscall entry, and unlike x86's `lock cmpxchg` an unaligned `ldxr` does
/// not merely split a line — it raises an alignment fault outright.
///
/// # Safety
/// - EL1, not IRQ context.
/// - `uaddr` may be an arbitrary (even hostile) user pointer — surviving it
///   is the point of this helper.
pub unsafe fn cmpxchg_user_guarded(uaddr: *mut u32, old: u32, new: u32) -> Result<u32, ()> {
    loop {
        // SAFETY: forwarded caller contract.
        if let Some(observed) = unsafe { try_cmpxchg_user_guarded(uaddr, old, new)? } {
            return Ok(observed);
        }
        core::hint::spin_loop();
    }
}

/// `FUTEX_MAX_LOOPS`: how often the exchange is tried with interrupts masked. A
/// thread on another CPU that keeps writing the word can fail it any number of
/// times.
const CMPXCHG_MAX_LOOPS: u32 = 128;

/// One masked round of [`cmpxchg_user_guarded`] (`futex_atomic_cmpxchg_inatomic`);
/// `None` when it gave up.
///
/// # Safety
/// As [`cmpxchg_user_guarded`].
unsafe fn try_cmpxchg_user_guarded(uaddr: *mut u32, old: u32, new: u32) -> Result<Option<u32>, ()> {
    // Save DAIF.I, then mask IRQs: no context switch may run while the
    // probe is armed (single per-CPU slot). Mirrors `copy_user_guarded`.
    let daif: u64;
    // SAFETY: reading DAIF at EL1 is always defined.
    unsafe {
        asm!("mrs {d}, daif", d = out(reg) daif, options(nomem, nostack, preserves_flags));
    }
    let irqs_were_unmasked = (daif & (1 << 7)) == 0;
    // SAFETY: masking IRQs at EL1 is always legal.
    unsafe {
        crate::aarch64::asm::disable_interrupts();
    }

    let recovery: u64;
    // SAFETY: ADR of a local label. `98f` resolves forward into the block
    // below; a distinct number from `copy_user_guarded`'s `99` so the two
    // cannot capture each other's label if both inline into one function.
    unsafe {
        asm!("adr {r}, 98f", r = out(reg) recovery, options(nostack, preserves_flags));
    }
    set_guarded_copy_armed(true);
    probe::arm(recovery);

    let observed: u32;
    // The status of the last store: 0 if it landed, or none was tried.
    let mut failed: u32 = 0;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `uaddr` may fault; on an unrecoverable abort the handler sets
    // ELR to `98:`, whose `clrex` drops any exclusive reservation the
    // faulting `ldxr` had opened (taking an exception does not architecturally
    // guarantee the monitor is cleared). `observed` is then undefined, but
    // `caught.fired` below discards it and returns Err. A healable abort
    // heals first and the `eret` re-executes the faulting instruction; the
    // `stlxr` can still fail spuriously afterwards, which the retry handles.
    //
    // The store releases and the `dmb` follows it: a waiter that reads the
    // new value on another CPU sees everything before, and the kernel's next
    // look at its own state is after the exchange.
    unsafe {
        asm!(
            "1:",
            "ldxr {obs:w}, [{p}]",
            "cmp {obs:w}, {o:w}",
            "b.ne 98f",
            "stlxr {st:w}, {n:w}, [{p}]",
            "cbz {st:w}, 2f",
            "subs {loops:w}, {loops:w}, #1",
            "b.ne 1b",
            "b 98f",
            "2:",
            "dmb ish",
            "98:",
            "clrex",
            p = in(reg) uaddr,
            o = in(reg) old,
            n = in(reg) new,
            obs = out(reg) observed,
            st = inout(reg) failed,
            loops = inout(reg) CMPXCHG_MAX_LOOPS => _,
            options(nostack),
        );
    }
    compiler_fence(Ordering::SeqCst);

    let caught = probe::disarm();
    set_guarded_copy_armed(false);

    // Restore IRQ mask exactly as found.
    if irqs_were_unmasked {
        // SAFETY: re-enabling interrupts we masked above.
        unsafe {
            crate::aarch64::asm::enable_interrupts();
        }
    }

    if caught.fired {
        return Err(());
    }
    Ok((failed == 0).then_some(observed))
}

/// One aligned, fault-contained user qword load-acquire or store-release.
/// `None` loads; `Some(value)` stores and returns that value.
///
/// # Safety
/// The caller must validate the entire user range and run in the trapping
/// task's address space, outside IRQ context. Racing unmaps return `Err`.
pub unsafe fn access_user_u64_guarded(address: *mut u64, write: Option<u64>) -> Result<u64, ()> {
    if address as usize & 7 != 0 {
        return Err(());
    }
    let saved_daif: u64;
    let recovery: u64;
    // SAFETY: EL1 IRQ posture and the local recovery address.
    unsafe {
        asm!("mrs {d}, daif", d = out(reg) saved_daif, options(nomem, nostack, preserves_flags));
        crate::aarch64::asm::disable_interrupts();
        asm!("adr {r}, 96f", r = out(reg) recovery, options(nostack, preserves_flags));
    }
    set_guarded_copy_armed(true);
    probe::arm(recovery);
    let mut value = write.unwrap_or(0);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: one aligned atomic access; an abort resumes at96 and the
    // probe result discards the value. LDAR/STLR supply the ordering.
    unsafe {
        asm!(
            "cbz {store:w}, 95f",
            "stlr {v}, [{p}]",
            "b 96f",
            "95:",
            "ldar {v}, [{p}]",
            "96:",
            p = in(reg) address,
            store = in(reg) u32::from(write.is_some()),
            v = inout(reg) value,
            options(nostack),
        );
    }
    compiler_fence(Ordering::SeqCst);
    let caught = probe::disarm();
    set_guarded_copy_armed(false);
    if saved_daif & (1 << 7) == 0 {
        // SAFETY: restore the caller's IRQ posture.
        unsafe { crate::aarch64::asm::enable_interrupts() };
    }
    if caught.fired {
        Err(())
    } else {
        Ok(value)
    }
}
