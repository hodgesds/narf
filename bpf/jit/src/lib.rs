// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! # `narf-bpf-jit` — native code generation for verified BPF programs
//!
//! Takes a [`VerifiedProgram`] and emits machine code into a buffer the caller
//! provides. Deliberately knows nothing about *where* that buffer lives: the
//! executable-text allocator, the RW→RX seal, and the exception-table
//! registration are `narf-bpf`'s and `narf-memory`'s business. That keeps this
//! crate dependency-free of the kernel and testable on the host against golden
//! encodings.
//!
//! ## The order that matters
//!
//! Codegen produces both the bytes and a [`FaultTable`]. The caller must
//! register the fault table **before** sealing the text as executable — spec
//! §4.3, enforced by `memory::bpf_text::seal` returning `ExtableMissing`
//! rather than trusted. This crate makes that hard to get wrong by returning
//! the two together from one call: there is no way to obtain the code without
//! also obtaining the table it requires.
//!
//! ## No sizing fixpoint on either backend
//!
//! Neither emitter runs a convergence loop, and each gets there a different
//! way:
//!
//! * **x86-64**: every branch is `rel32`, so nothing shrinks and nothing needs
//!   re-measuring. The convergence loop and the 123-byte short-branch cap
//!   borrowed from `arch/x86/net/bpf_jit_comp.c:70-113` were removed: the
//!   emitter never selected a short form, so the machinery guarded a hazard it
//!   was not exposed to. It comes back with `rel8` selection, if that ever
//!   lands.
//! * **aarch64**: fixed-size branch *shapes* rather than one branch width.
//!   `B` reaches ±128 MiB but `B.cond` only ±1 MiB, so a conditional jump
//!   always lowers to an inverted-condition `B.cond` over a `B` — two
//!   instructions whatever the distance. See [`aarch64`] for why a
//!   distance-dependent choice is what oscillates.
//!
//! ## Fuel, and how exhaustion is reported
//!
//! The verifier deliberately does not prove termination — fuel is the *only*
//! thing bounding a program's work (spec §4.9) — so native code must burn it or
//! `loop: r0 += 1; goto loop` runs forever on a hook that may have IRQs masked.
//!
//! Fuel is burned **per basic block**, decrementing by the block's instruction
//! count on entry: the same *total* as the interpreter's per-instruction burn,
//! at one subtract-and-branch per block instead of per instruction. Equal
//! totals is a correctness property, not an optimisation — a program that
//! completes JITed and exhausts fuel interpreted is a program whose verdict
//! depends on whether it happened to clear `jit_glue`'s gates. Both backends
//! compute the charge from the same `blocks` module so the two cannot drift.
//!
//! Exhaustion is reported **out of band**, in the second return register. An
//! in-band sentinel was tried and removed: the obvious choice, `u64::MAX`, is
//! exactly what `r0 = -1; exit` returns, so "ran out of fuel" and "returned -1"
//! would be the same answer. Both ABIs return a 128-bit value in a register
//! pair — SysV `rax:rdx`, AAPCS64 `x0:x1` — so the entry point is declared
//! `-> u128` and the high half carries the flag. The value and the verdict
//! travel together with no extra memory traffic and nothing to confuse.
//!
//! That flag is now a **status code** rather than a boolean ([`Status`]), for
//! the same reason it was out of band to begin with: the arena lowering below
//! needs a third way to stop, and squeezing it in band would repeat the mistake
//! the sentinel made.
//!
//! ## The arena lowering
//!
//! An in-program arena pointer is a slot-relative handle, so an arena access is
//! `slot_base + handle + off16` — Linux's `[r12 + reg + off]` shape. The slot
//! base is a **fourth entry argument**, because the same image must run against
//! whatever slot the program was given; each backend parks it in the one 8-byte
//! pad slot its prologue already claims for stack alignment and reloads it per
//! access, because neither register file has a callee-saved register spare.
//!
//! Two properties of the emitted sequence are load-bearing and are asserted by
//! golden tests rather than argued:
//!
//! * The handle is **zero-extended from 32 bits** into the index register. That
//!   is what makes the reachable set
//!   `[slot_base - 32768, slot_base + 2^32 + 32767)` a property of the emitted
//!   bytes rather than an inherited verifier invariant — it lands inside
//!   `memory::bpf_arena`'s
//!   `[slot_base - ARENA_MAX_UNDERSHOOT_BYTES, slot_base + ARENA_SLOT_STRIDE)`
//!   whatever the register happens to hold. No *legitimate* handle is affected:
//!   every byte any arena can occupy is below `ARENA_USABLE_BYTES`, which is
//!   4 GiB.
//! * The displacement is folded into the index register rather than left in the
//!   instruction, so at the moment of the fault that register holds exactly the
//!   handle the interpreter would have computed. The arena-fault epilogue moves
//!   it into the value half of the return, which is what lets the trap *name*
//!   the offending handle instead of reporting a zero.
//!
//! An arena access is identified by [`arena_access_map`] — the verifier already
//! records one as a fault site — and `narf_bpf::jit_glue`'s gate 5 consults the
//! *same* function, so the emitter and the gate cannot disagree about which
//! accesses get the arena shape.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use alloc::vec::Vec;

pub mod aarch64;
mod blocks;
pub mod x86_64;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_aarch64;

use narf_bpf_verifier::VerifiedProgram;

/// One instruction that may fault, and what to do about it.
///
/// The native counterpart of [`narf_bpf_verifier::FaultSite`]: the verifier
/// says *which BPF instruction*, codegen says *which native address*.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FaultEntry {
    /// Byte offset from the start of the emitted image to the faulting
    /// instruction. The caller adds the image's base address — codegen does
    /// not know it, which is what lets the same bytes be sized before they are
    /// placed.
    pub fault_off: u32,
    /// Byte offset to resume at: the instruction after the faulting one.
    pub fixup_off: u32,
    /// Host register to zero on fault, or `None` for a store.
    ///
    /// A host register number, not a BPF one — the trap handler writes the
    /// trap frame directly, so no translation table exists to drift out of
    /// step with the register allocation.
    ///
    /// Always `None` when [`arena`](Self::arena) is set: an arena fault does not
    /// resume into the program at all, so there is no destination whose value
    /// would ever be read.
    pub dst_host_reg: Option<u8>,
    /// Whether this is an arena access, which reports differently.
    ///
    /// A probe read zeroes its destination and carries on, which is Linux's
    /// `ex_handler_bpf`. An arena access must not: the interpreter stops the
    /// program with `Trap::ArenaOutOfBounds`, and a JIT that returned a value
    /// instead would make the same program produce two verdicts depending on
    /// whether it happened to clear `jit_glue`'s gates. So `fixup_off` for an
    /// arena entry names the **arena-fault epilogue**, not the next
    /// instruction, and the program stops.
    pub arena: bool,
    /// Whether this is a prologue memory instruction. A prologue
    /// fault resumes at a stage epilogue that undoes exactly the
    /// stack movement made before the faulting instruction and
    /// returns `DOMAIN_FAULT` — callee-saved registers are not yet
    /// clobbered, so no pops are needed (or possible: the saves
    /// themselves may be what faulted). Continuation-dispatch
    /// faults after the anchor is set resume at the ordinary fault
    /// epilogue instead. `fixup_off` is patched by `emit_pass`.
    pub prologue: bool,
}

/// The out-of-band verdict a compiled program returns in the high half of its
/// `u128`.
///
/// A code rather than a boolean since the arena lowering landed: "ran out of
/// fuel" and "walked out of its arena" are different diagnoses, and the low
/// half is not available to distinguish them — it is the program's return
/// value on the one path where there is one.
pub mod status {
    /// Ran to `exit`; the low half is R0.
    pub const OK: u64 = 0;
    /// Fuel ran out. The low half is meaningless.
    pub const OUT_OF_FUEL: u64 = 1;
    /// An arena access faulted and was recovered by the exception table. The
    /// low half carries the offending **handle**, so the trap can name it.
    pub const ARENA_FAULT: u64 = 2;
    /// An arena atomic's effective address was not naturally aligned. The low
    /// half carries the offending handle, as it does for [`ARENA_FAULT`].
    pub const ARENA_UNALIGNED: u64 = 3;
    /// Native execution reached a verifier-resolved `may_suspend` kfunc. The
    /// low half carries a compiler-issued resume id, never a program-supplied
    /// PC.
    pub const SUSPEND: u64 = 4;
    /// A continuation asked for an id not present in this image's compiler-
    /// emitted dispatch table. The low half carries the rejected id.
    pub const BAD_RESUME: u64 = 5;
    /// Compiler-managed BPF call state was inconsistent or exceeded its fixed
    /// bound. The low half carries the rejected depth or return id.
    pub const BAD_CALL_STATE: u64 = 6;
    /// A non-probe data fault inside the emitted body — a protection-key
    /// fault from the BPF domain fence, or any other fault at an access the
    /// verifier/JIT did not register — was recovered by the exception
    /// table's whole-body abort range and stopped the program at the fault
    /// epilogue. The low half is meaningless (zeroed). Distinct from
    /// [`ARENA_FAULT`]: that one names an arena handle the interpreter
    /// would also trap on; this one means native code touched memory it
    /// had no registered right to touch, which interpreted execution
    /// cannot reproduce, so it is its own trap.
    pub const DOMAIN_FAULT: u64 = 7;
}

/// Whole-body abort recovery offsets for one compiled image, registered
/// with `bpf_extable` beside the exact fault sites. Faults in
/// `[lo_off, hi_off)` with no exact entry resume at `resume_off`, the
/// fault epilogue. The span starts just past the prologue (entry stack
/// anchored; prologue faults carry exact entries to stage epilogues)
/// and ends at the fault epilogue itself, covering the body and every
/// other epilogue, so a fault while unwinding re-enters the fault
/// epilogue, which resets the stack pointer to the anchor and unwinds
/// the entry frame from any depth. A fault inside the fault epilogue
/// itself stays fatal: resuming there would loop.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AbortRange {
    /// First covered body offset.
    pub lo_off: u32,
    /// Fault-epilogue offset; the span ends here, not covered.
    pub hi_off: u32,
    /// Fault-epilogue offset to resume at.
    pub resume_off: u32,
}

/// Maximum number of caller frames retained by a native continuation.
///
/// The verifier's call-depth bound includes the root program, so a verified
/// image uses at most one fewer entries. Keeping the full bound here leaves a
/// fail-closed spare slot and makes malformed `VerifiedProgram` inputs trap
/// before writing outside this array.
pub const MAX_NATIVE_CALL_FRAMES: usize = narf_bpf_verifier::MAX_CALL_DEPTH as usize;

/// One compiler-managed BPF-to-BPF caller frame.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeCallFrame {
    /// BPF R6..R10, the callee-saved register set.
    pub saved: [u64; 5],
    /// Compiler-issued id for the instruction after this call.
    pub return_id: u64,
}

/// Register and fuel state retained by a sleepable native invocation.
///
/// This is hidden runtime state, not BPF-addressable memory. Native code only
/// receives its address through the fifth entry argument, parks that address
/// outside the BPF register map, and writes this fixed layout when it reaches
/// a suspending call. Rust owns the value in the invocation future across
/// every suspension.
#[repr(C)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeContinuation {
    /// BPF R0..R10. R0 is replaced with the completed kfunc result before
    /// resume, and R1..R5 are cleared according to the BPF call ABI.
    pub regs: [u64; 11],
    /// The one whole-program fuel tank, carried across every resume.
    pub fuel: u64,
    /// Zero for initial entry, otherwise a compiler-issued [`SuspendPoint`] id.
    pub resume_id: u64,
    /// Number of live entries in [`Self::call_frames`].
    pub call_depth: u64,
    /// Explicit BPF caller state. Native host return addresses never cross a
    /// suspension.
    pub call_frames: [NativeCallFrame; MAX_NATIVE_CALL_FRAMES],
}

pub(crate) const CONT_REGS_OFF: i32 = 0;
pub(crate) const CONT_FUEL_OFF: i32 = 11 * 8;
pub(crate) const CONT_RESUME_ID_OFF: i32 = 12 * 8;
pub(crate) const CONT_CALL_DEPTH_OFF: i32 = 13 * 8;
pub(crate) const CONT_CALL_FRAMES_OFF: i32 = 14 * 8;
pub(crate) const CALL_FRAME_SAVED_OFF: i32 = 0;
pub(crate) const CALL_FRAME_RETURN_ID_OFF: i32 = 5 * 8;
pub(crate) const CALL_FRAME_BYTES: i32 = 6 * 8;

const _: () = assert!(
    core::mem::offset_of!(NativeContinuation, regs) == CONT_REGS_OFF as usize
        && core::mem::offset_of!(NativeContinuation, fuel) == CONT_FUEL_OFF as usize
        && core::mem::offset_of!(NativeContinuation, resume_id) == CONT_RESUME_ID_OFF as usize
        && core::mem::offset_of!(NativeContinuation, call_depth) == CONT_CALL_DEPTH_OFF as usize
        && core::mem::offset_of!(NativeContinuation, call_frames) == CONT_CALL_FRAMES_OFF as usize
        && core::mem::offset_of!(NativeCallFrame, saved) == CALL_FRAME_SAVED_OFF as usize
        && core::mem::offset_of!(NativeCallFrame, return_id) == CALL_FRAME_RETURN_ID_OFF as usize
        && core::mem::size_of::<NativeCallFrame>() == CALL_FRAME_BYTES as usize
        && core::mem::size_of::<NativeContinuation>()
            == CONT_CALL_FRAMES_OFF as usize
                + MAX_NATIVE_CALL_FRAMES * core::mem::size_of::<NativeCallFrame>()
        && core::mem::align_of::<NativeContinuation>() == core::mem::align_of::<u64>(),
    "native continuation layout must match both emitters"
);

/// One verifier-resolved `may_suspend` call and its compiler-owned resume id.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SuspendPoint {
    /// One-based id embedded by codegen and accepted by its resume dispatcher.
    pub resume_id: u32,
    /// BPF instruction containing the suspending call.
    pub insn_index: u32,
    /// Exact kfunc id resolved by the verifier.
    pub kfunc_id: i32,
}

/// One BPF-to-BPF call and its compiler-owned return id.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReturnPoint {
    /// One-based id written into the explicit caller frame.
    pub return_id: u32,
    /// BPF instruction containing the call.
    pub insn_index: u32,
    /// Bytes by which this caller descends R10 for its callee.
    pub caller_stack_bytes: u32,
}

/// Build the continuation table shared by both backends.
///
/// Every verifier-resolved asynchronous call receives a portable one-based id.
pub(crate) fn suspend_points(prog: &VerifiedProgram) -> Result<Vec<SuspendPoint>, JitError> {
    let mut points = Vec::new();
    for call in &prog.kfunc_calls {
        if !call.may_suspend {
            continue;
        }
        if call.context != narf_bpf_verifier::Context::Sleepable
            || prog.context != narf_bpf_verifier::Context::Sleepable
        {
            return Err(JitError::Unsupported {
                at: call.insn_index,
                what: "an atomic image cannot contain a suspending call site",
            });
        }
        let resume_id = u32::try_from(points.len() + 1).map_err(|_| JitError::Unsupported {
            at: call.insn_index,
            what: "too many sleepable continuation sites",
        })?;
        if resume_id > i32::MAX as u32 {
            return Err(JitError::Unsupported {
                at: call.insn_index,
                what: "continuation id exceeds the portable emitter range",
            });
        }
        points.push(SuspendPoint {
            resume_id,
            insn_index: call.insn_index,
            kfunc_id: call.id,
        });
    }
    Ok(points)
}

/// Build the fixed return-id table used by continuation-enabled images.
pub(crate) fn return_points(prog: &VerifiedProgram) -> Result<Vec<ReturnPoint>, JitError> {
    let mut points = Vec::new();
    let mut i = 0usize;
    while i < prog.insns.len() {
        let (insn, width) =
            narf_bpf_isa::decode(&prog.insns, i).map_err(|_| JitError::Unsupported {
                at: i as u32,
                what: "undecodable instruction while building return ids",
            })?;
        if let narf_bpf_isa::Decoded::Call(narf_bpf_isa::CallTarget::Subprog(rel)) = insn {
            let at = i as u32;
            let target = i as i64 + width as i64 + i64::from(rel);
            if target < 0
                || !prog
                    .subprogs
                    .iter()
                    .any(|subprog| i64::from(subprog.start) == target)
            {
                return Err(JitError::BadTarget { at });
            }
            let Some(caller) = prog
                .subprogs
                .iter()
                .filter(|subprog| subprog.start <= at)
                .max_by_key(|subprog| subprog.start)
            else {
                return Err(JitError::Unsupported {
                    at,
                    what: "subprogram call has no containing caller",
                });
            };
            let return_id = u32::try_from(points.len() + 1).map_err(|_| JitError::Unsupported {
                at,
                what: "too many native subprogram return sites",
            })?;
            if return_id > i32::MAX as u32 {
                return Err(JitError::Unsupported {
                    at,
                    what: "subprogram return id exceeds the portable emitter range",
                });
            }
            points.push(ReturnPoint {
                return_id,
                insn_index: at,
                caller_stack_bytes: caller.stack_bytes,
            });
        }
        i += width;
    }
    Ok(points)
}

/// Which instructions are arena accesses, indexed by instruction.
///
/// The verifier records an arena access as a [`narf_bpf_verifier::FaultSite`]
/// with `arena` set, which is the only signal either the emitter or
/// `narf_bpf::jit_glue`'s gate 5 has for "this dereference is slot-relative and
/// must not be lowered as a bare one". Both call *this* function, so the two
/// cannot drift: a site the emitter would lower as an arena access is exactly a
/// site the gate stops demanding a certified base register for.
///
/// Deliberately a scan and not a binary search over `fault_sites`. That slice
/// happens to be sorted, but `VerifiedProgram` is a public struct any caller can
/// build by literal, and the failure mode of a missed lookup is the one that
/// matters: an arena access lowered as a bare dereference of a small integer.
/// A linear build cannot miss one.
#[must_use]
pub fn arena_access_map(prog: &VerifiedProgram) -> Vec<bool> {
    let mut map = alloc::vec![false; prog.insns.len()];
    for f in &prog.fault_sites {
        if f.arena {
            if let Some(slot) = map.get_mut(f.insn_index as usize) {
                *slot = true;
            }
        }
    }
    map
}

/// Every faulting site in an emitted image, sorted by `fault_off`.
#[derive(Clone, Debug, Default)]
pub struct FaultTable(pub Vec<FaultEntry>);

/// A completed compilation.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// The machine code.
    pub code: Vec<u8>,
    /// Faulting sites, which must be registered before the code is sealed.
    pub faults: FaultTable,
    /// Byte offset of the program's entry point within `code`.
    ///
    /// Non-zero once a CFI or endbr preamble is emitted; zero today. Returned
    /// explicitly rather than assumed, because Linux's equivalent assumption
    /// broke when FineIBT started placing its hash *before* the entry
    /// (`bpf_jit_comp.c:3902`).
    pub entry_off: u32,
    /// Compiler-issued suspension ids accepted by this image's entry
    /// dispatcher. Empty for an image that always runs to completion.
    pub suspend_points: Vec<SuspendPoint>,
    /// Compiler-issued BPF-to-BPF return ids. Present only when the image uses
    /// explicit continuation call frames.
    pub return_points: Vec<ReturnPoint>,
    /// Whole-body abort recovery, if the backend emitted a fault epilogue
    /// and anchored the entry stack for the whole body. Both backends do;
    /// `None` would mean a non-probe body fault stays fatal.
    pub abort: Option<AbortRange>,
}

/// Why compilation failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JitError {
    /// An instruction this backend does not emit yet. Falls back to the
    /// interpreter rather than refusing the program.
    Unsupported { at: u32, what: &'static str },
    /// A jump or call target outside the program.
    BadTarget { at: u32 },
    /// The instruction stream could not be decoded. Should be unreachable —
    /// the verifier decoded it already — so it means the image changed
    /// underneath us.
    Decode { at: u32 },
}

/// Whether this build has a native backend at all.
///
/// True on both supported architectures now that [`aarch64`] emits — spec §5's
/// "aarch64 runs interpreted" no longer holds. Kept as a predicate rather than
/// deleted: it is what lets a test tell "no backend on this architecture" — a
/// legitimate skip — from "there is a backend and this program did not
/// compile", which must stay a failure. Conflating the two is how a
/// differential test starts passing vacuously, and a third architecture would
/// bring the distinction straight back.
#[must_use]
pub const fn has_backend() -> bool {
    cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
}

/// Compile a verified program for the host architecture.
///
/// # Errors
///
/// [`JitError`]. `Unsupported` is not fatal to the caller — the interpreter
/// remains a complete implementation, so an un-emittable instruction means
/// "run this one interpreted", not "reject the program".
pub fn compile(prog: &VerifiedProgram) -> Result<Compiled, JitError> {
    compile_resolved(prog, &[])
}

/// As [`compile`], but with the loader-resolved addresses for map pseudo-form
/// `LD_IMM64`s — `(instruction index, address)` pairs, sorted by index. The
/// verifier does not have these (an `Arc` pointer is a runtime value), so the
/// loader supplies them; a map form whose index is absent runs interpreted, as
/// every one did before.
pub fn compile_resolved(
    prog: &VerifiedProgram,
    map_imm64: &[(u32, u64)],
) -> Result<Compiled, JitError> {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::compile_resolved(prog, map_imm64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        aarch64::compile_resolved(prog, map_imm64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        // Reported as `Unsupported` at instruction 0 so the caller's existing
        // fallback path handles it with no special case.
        let _ = (prog, map_imm64);
        Err(JitError::Unsupported {
            at: 0,
            what: "no native backend for this architecture",
        })
    }
}
