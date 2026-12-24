// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMP discovery + online-CPU accounting (cross-arch).
//!
//! The bookkeeping half of SMP — what CPUs exist, which ones the
//! kernel has actually brought up, and the bitmap drivers /
//! scheduler / RCU consult to size their per-CPU state. Lives in
//! `narf-lib` (the broadest lower-bound dep) so every subsystem
//! can see it without crate-cycle gymnastics.
//!
//! Bring-up — the trampoline assembly + INIT-SIPI-SIPI on x86_64
//! / PSCI CPU_ON on aarch64 — is layered on top of this surface
//! and lives in `frame/`.
//!
//! APs are brought up for real, so `cpu_count()` / `online_bitmap()`
//! report the discovered topology rather than a BSP-only stub, and user
//! tasks run on application processors (`narf_scheduler::enable_user_task_smp`).
//! The cross-CPU barrier rendezvous at the end of this file exists because
//! of that: primitives that were vacuous on a uniprocessor kernel now have
//! to be real.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::cpumask::{AtomicCpuMask, CpuMask, PendingCpus};
pub use crate::percpu::MAX_CPUS;

/// Total CPUs the firmware / DTB advertises.
static CPU_COUNT: AtomicU32 = AtomicU32::new(1);

/// One past the highest logical CPU id the firmware ever reported or that
/// was ever marked online, real or faked (Linux `nr_cpu_ids`, kept
/// monotonic so a test that shrinks the published topology cannot hide a
/// CPU from a scan). Scans over per-CPU state stop here instead of at
/// `MAX_CPUS`, so a small machine does not pay for the compile-time
/// capacity.
static CPU_ID_BOUND: AtomicU32 = AtomicU32::new(1);

/// Raise [`cpu_id_bound`] to cover `logical_id`. Bring-up and the online
/// fakes do this themselves; a subsystem that keeps live per-CPU state for
/// an id outside them (a test driving an offline CPU's slot) calls it first.
pub fn reserve_cpu_id(logical_id: u32) {
    let bound = logical_id.saturating_add(1).min(MAX_CPUS as u32);
    CPU_ID_BOUND.fetch_max(bound, Ordering::AcqRel);
}

/// One past the highest CPU id that can hold live per-CPU state: every id
/// the firmware reported and every id ever marked online (see
/// [`CPU_ID_BOUND`]). `1..=MAX_CPUS`, never shrinking.
#[inline]
pub fn cpu_id_bound() -> usize {
    CPU_ID_BOUND.load(Ordering::Acquire) as usize
}

/// Linux `cpumask_size()`: the bytes of a CPU mask crossing the user ABI
/// (`sched_{get,set}affinity`), whole 64-bit `unsigned long`s covering
/// [`cpu_id_bound`] (`nr_cpu_ids`). At most `MAX_CPUS / 8`.
#[inline]
pub fn cpumask_size() -> usize {
    cpu_id_bound().div_ceil(64) * 8
}

/// Bit i = 1 → logical CPU i is online (responding, executing
/// kernel code). The BSP (id 0) sets its bit at static-init time.
static ONLINE_BITMAP: AtomicCpuMask = AtomicCpuMask::from_mask(CpuMask::single(0));

/// Bit i = 1 → logical CPU i has EVER been genuinely online this boot
/// (Linux `cpu_present_mask` analogue). Monotonic: set by [`mark_online`]
/// and never cleared — not by [`mark_offline`], not by
/// [`__reset_for_test`]. A really-started AP stays parked in the
/// scheduler's `run_forever` idle loop (owning its `CPU_HALTED` slot,
/// polling its queue) even when a hotplug/sysfs test rewrites the online
/// bitmap, so tests that need exclusive control of a CPU's scheduler
/// state must consult THIS record, which the test-only topology fakes
/// ([`__test_fake_online`], [`__reset_for_test`]) cannot falsify.
static EVER_ONLINE_BITMAP: AtomicCpuMask = AtomicCpuMask::from_mask(CpuMask::single(0));

/// Mark this CPU as online. Called once per CPU during its
/// per-CPU bring-up path.
///
/// # Safety
/// `logical_id` must match the calling CPU. AP bring-up writes
/// `IA32_TSC_AUX` (x86_64) or registers in the MPIDR table
/// (aarch64) before calling this so `arch::current_cpu_id()`
/// agrees. Tests faking a topology must use [`__test_fake_online`]
/// instead, so the monotonic ever-online record stays truthful.
pub unsafe fn mark_online(logical_id: u32) {
    reserve_cpu_id(logical_id);
    ONLINE_BITMAP.set(logical_id as usize, Ordering::Release);
    EVER_ONLINE_BITMAP.set(logical_id as usize, Ordering::Release);
}

/// Mark this CPU as offline. Called by the cpu-lifecycle hot-unplug
/// path before the AP halts.
pub fn mark_offline(logical_id: u32) {
    ONLINE_BITMAP.clear(logical_id as usize, Ordering::Release);
}

/// Total CPUs the firmware / DTB reports.
pub fn cpu_count() -> u32 {
    CPU_COUNT.load(Ordering::Acquire)
}

/// Set the total CPU count post-discovery. Only the discovery path
/// should call this; AP bring-up reads `cpu_count()` to size its
/// stack pool.
pub fn set_cpu_count(n: u32) {
    let n = n.max(1).min(MAX_CPUS as u32);
    reserve_cpu_id(n - 1);
    CPU_COUNT.store(n, Ordering::Release);
}

/// Number of CPUs currently online.
pub fn online_count() -> u32 {
    ONLINE_BITMAP.count(Ordering::Acquire) as u32
}

/// Snapshot of the online-CPU set (Linux `cpu_online_mask`). Per-word, not
/// one atomic read: a CPU coming or going concurrently may or may not be in
/// it, as with Linux's mask.
pub fn online_bitmap() -> CpuMask {
    ONLINE_BITMAP.load(Ordering::Acquire)
}

/// `true` iff `logical_id` is online.
pub fn is_online(logical_id: u32) -> bool {
    ONLINE_BITMAP.contains(logical_id as usize, Ordering::Acquire)
}

/// CPUs the firmware reported, `0..cpu_count()` (Linux `cpu_possible_mask`;
/// logical ids are assigned densely at discovery).
pub fn possible_mask() -> CpuMask {
    CpuMask::first_n(cpu_count() as usize)
}

/// Snapshot of the monotonic ever-online set (see [`EVER_ONLINE_BITMAP`]).
/// Anything beyond `{0}` ⇒ at least one AP genuinely came up this boot,
/// whatever the (fakeable) online set currently claims.
pub fn ever_online_bitmap() -> CpuMask {
    EVER_ONLINE_BITMAP.load(Ordering::Acquire)
}

/// `true` iff an AP genuinely came up this boot ([`ever_online_bitmap`]
/// holds more than the BSP).
pub fn any_ap_ever_online() -> bool {
    ever_online_bitmap() != CpuMask::single(0)
}

/// Test-only: force `logical_id`'s bit in the ONLINE bitmap without
/// recording it as ever-genuinely-online. For smokes that fake a
/// topology (scheduler remote-kick, bitmap surface tests); pair with
/// [`mark_offline`] to undo. Real bring-up must use [`mark_online`].
#[doc(hidden)]
pub fn __test_fake_online(logical_id: u32) {
    reserve_cpu_id(logical_id);
    ONLINE_BITMAP.set(logical_id as usize, Ordering::Release);
}

/// Test-only: force the published topology to single-CPU (BSP only).
///
/// PREFER [`__reset_for_test_scoped`]: this variant does NOT restore the
/// real topology, so on an SMP boot every later test in the run sees a
/// falsified `online_count()`/`cpu_count()` while the really-started APs
/// keep running — that defeated the scheduler remote-kick smoke's
/// "SMP=1 only" guard and made it flake against a live AP.
#[doc(hidden)]
pub fn __reset_for_test() {
    CPU_COUNT.store(1, Ordering::Release);
    ONLINE_BITMAP.store(&CpuMask::single(0), Ordering::Release);
}

/// RAII restore for [`__reset_for_test_scoped`]: puts back the CPU count
/// and online bitmap captured before the fake, on every exit path.
#[doc(hidden)]
#[derive(Debug)]
pub struct TestTopologyReset {
    count: u32,
    bitmap: CpuMask,
}

impl Drop for TestTopologyReset {
    fn drop(&mut self) {
        CPU_COUNT.store(self.count, Ordering::Release);
        ONLINE_BITMAP.store(&self.bitmap, Ordering::Release);
    }
}

/// Test-only: force the published topology to single-CPU (BSP only) for
/// the lifetime of the returned guard, then RESTORE the real topology.
/// Use this (not [`__reset_for_test`]) from smokes that fake a CPU
/// count/bitmap — the kernel-test suite shares one boot, and a
/// left-falsified topology corrupts every later test's view of the
/// really-online CPUs.
#[doc(hidden)]
#[must_use = "the guard's Drop restores the real topology"]
pub fn __reset_for_test_scoped() -> TestTopologyReset {
    let snap = TestTopologyReset {
        count: CPU_COUNT.load(Ordering::Acquire),
        bitmap: ONLINE_BITMAP.load(Ordering::Acquire),
    };
    __reset_for_test();
    snap
}

/// Read CPUID leaf 0xB sub-leaf 1 EBX[15:0] for the logical-processor count
/// reported by the BSP. On QEMU `-smp N -cpu max` this matches `N`;
/// real hardware with multi-package topologies needs ACPI MADT
/// (later wave). Returns 1 when the leaf reports none.
///
/// # Safety
/// CPUID is always legal at CPL=0; the unsafe boundary is purely for the
/// privileged-instruction wrapper.
#[cfg(target_arch = "x86_64")]
pub unsafe fn count_x86_64_cpus_via_cpuid() -> u32 {
    // CPUID leaf 0xB sub 1 (Core level). EBX[15:0] = logical
    // processors at this level = total LPs in the package on
    // single-package systems. QEMU `-smp N -cpu max` populates
    // this correctly; CPUID leaf 1 EBX[23:16] is *not* reliable
    // under QEMU.
    // `core::arch`'s intrinsic rather than hand-rolled asm, for the reason
    // spelled out in `narf_arch::x86_64::cpuid`: EBX is not an allowed
    // inline-asm operand on x86_64, and the save/copy/restore dance that works
    // around that silently returns the PRE-CPUID RBX whenever the compiler
    // allocates RBX for the copy-out register. This sequence had the hazard
    // twice over — it also claimed `nostack` while pushing.
    //
    // SAFETY: CPUID is legal at CPL=0; leaf 0xB is zero-filled when absent.
    let b = unsafe { core::arch::x86_64::__cpuid_count(0xB, 1) }.ebx;
    let n = b & 0xFFFF;
    if n == 0 {
        1
    } else {
        n
    }
}

/// Walk an FDT blob counting `cpu@N` nodes under the `cpus` parent.
/// Returns 0 on bad magic / truncation. Used by aarch64's discovery
/// path; x86_64 grows ACPI MADT parsing instead.
///
/// # Safety
/// As [`for_each_aarch64_cpu_in_dtb`].
pub unsafe fn count_aarch64_cpus_in_dtb(dtb_phys: u64) -> u32 {
    let mut count = 0u32;
    // SAFETY: the caller's contract.
    unsafe { for_each_aarch64_cpu_in_dtb(dtb_phys, |_| count += 1) };
    count
}

/// Walk an FDT blob calling `f` once per `cpu@N` node under `/cpus`, in
/// blob order (the order Linux numbers CPUs in, `of_parse_and_init_cpus`),
/// with the node's `reg`: its MPIDR, read with the `#address-cells` of
/// `/cpus` (1 or 2). `None` when the node has no `reg` of that size. The
/// unit address is not the MPIDR: QEMU's virt board names nodes by index
/// (`cpu@16`) while CPU 16's MPIDR is `0x100` (Aff1 = 1).
///
/// # Safety
/// `dtb_phys` (when non-zero) must point at an identity-mapped DTB
/// blob the caller has confirmed valid. The walker self-validates
/// the magic + bails on malformed structure tokens, so a bogus
/// pointer that points at random memory degrades to no calls rather
/// than UB — *provided* the pointer is at least readable.
pub unsafe fn for_each_aarch64_cpu_in_dtb(dtb_phys: u64, mut f: impl FnMut(Option<u64>)) {
    const FDT_BEGIN_NODE: u32 = 0x1;
    const FDT_END_NODE: u32 = 0x2;
    const FDT_PROP: u32 = 0x3;
    const FDT_NOP: u32 = 0x4;
    const FDT_END: u32 = 0x9;
    const FDT_MAGIC: u32 = 0xd00d_feed;

    if dtb_phys == 0 {
        return;
    }
    let base = crate::directmap::pv_ptr::<u8>(dtb_phys).cast_const();
    // SAFETY: caller-asserted pointer; reads bounded to the FDT
    // header (40 bytes) before trusting offsets.
    let header: [u8; 40] = unsafe { core::ptr::read(base as *const [u8; 40]) };
    let be32 = |b: &[u8]| -> u32 { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) };
    if be32(&header[0..4]) != FDT_MAGIC {
        return;
    }
    let off_dt_struct = be32(&header[8..12]) as usize;
    let off_dt_strings = be32(&header[12..16]) as usize;
    let size_dt_strings = be32(&header[32..36]) as usize;
    let size_dt_struct = be32(&header[36..40]) as usize;

    // SAFETY: caller's DTB blob covers both blocks the header names.
    let s = unsafe { core::slice::from_raw_parts(base.add(off_dt_struct), size_dt_struct) };
    // SAFETY: as above.
    let strings = unsafe { core::slice::from_raw_parts(base.add(off_dt_strings), size_dt_strings) };
    let prop_name = |nameoff: usize| -> &[u8] {
        let tail = strings.get(nameoff..).unwrap_or(&[]);
        &tail[..tail.iter().position(|&b| b == 0).unwrap_or(tail.len())]
    };

    let mut cursor = 0usize;
    let mut depth: i32 = 0;
    let mut in_cpus = false;
    let mut cpus_depth = 0i32;
    // `/cpus` `#address-cells`; 2 is the arm64 binding's default.
    let mut addr_cells = 2u32;
    // Inside a `cpu@` node, the `reg` seen so far.
    let mut cpu_reg: Option<Option<u64>> = None;
    while cursor + 4 <= s.len() {
        let tok = be32(&s[cursor..cursor + 4]);
        cursor += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let name_start = cursor;
                let mut end = name_start;
                while end < s.len() && s[end] != 0 {
                    end += 1;
                }
                let name = &s[name_start..end];
                let nlen_with_nul = (end - name_start) + 1;
                cursor = name_start + ((nlen_with_nul + 3) & !3);
                depth += 1;
                if !in_cpus && name == b"cpus" {
                    in_cpus = true;
                    cpus_depth = depth;
                }
                if in_cpus && depth == cpus_depth + 1 && name.starts_with(b"cpu@") {
                    cpu_reg = Some(None);
                }
            }
            FDT_PROP => {
                if cursor + 8 > s.len() {
                    break;
                }
                let plen = be32(&s[cursor..cursor + 4]) as usize;
                let nameoff = be32(&s[cursor + 4..cursor + 8]) as usize;
                cursor += 8;
                let padded = (plen + 3) & !3;
                if cursor + padded > s.len() {
                    break;
                }
                let value = &s[cursor..cursor + plen];
                if in_cpus && depth == cpus_depth && prop_name(nameoff) == b"#address-cells" {
                    if plen >= 4 {
                        addr_cells = be32(value);
                    }
                } else if let Some(reg) = cpu_reg.as_mut() {
                    if depth == cpus_depth + 1 && prop_name(nameoff) == b"reg" {
                        *reg = match addr_cells {
                            1 if plen >= 4 => Some(u64::from(be32(value))),
                            2 if plen >= 8 => {
                                Some(u64::from(be32(value)) << 32 | u64::from(be32(&value[4..])))
                            }
                            _ => None,
                        };
                    }
                }
                cursor += padded;
            }
            FDT_END_NODE => {
                if in_cpus && depth == cpus_depth + 1 {
                    if let Some(reg) = cpu_reg.take() {
                        f(reg);
                    }
                }
                if in_cpus && depth == cpus_depth {
                    in_cpus = false;
                }
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }
}

// ── Cross-CPU barrier rendezvous ─────────────────────────────────
//
// The "interrupt a set of CPUs and wait until each has executed a full
// memory barrier" primitive behind `membarrier(2)`'s expedited commands.
// Linux spells this `smp_call_function_many(mask, ipi_mb, NULL, 1)`, where
// `ipi_mb()` is literally `smp_mb()` (kernel/sched/membarrier.c) — the
// load-bearing property is the synchronous rendezvous, not the work the
// handler does.
//
// The protocol is arch-neutral and lives here; only "poke this CPU set"
// is per-arch, and `narf-interrupts` installs it at boot (the same
// inversion `narf_memory::tlb_shootdown::set_ipi_fanout` uses, for the
// same reason: `narf-lib` sits below the interrupt controllers).
//
// The poke is allowed to be over-broad — aarch64's GICv3 `broadcast_others`
// has no target list, and a CPU that runs the handler without a pending
// request simply finds an empty bitmap. Under-poking is what would break
// the contract, so the ack set is tracked exactly and the wait covers only
// the CPUs the caller selected.

/// CPU `source` set ⇒ that source CPU is waiting for THIS target to
/// execute its barrier. A target claims the whole batch with
/// [`PendingCpus::take`], so one poke can discharge several concurrent
/// senders; [`PendingCpus::post`] tells the poster whether the target's
/// set was empty (only then does it need a new poke).
static BARRIER_PENDING: [PendingCpus; MAX_CPUS] = [const { PendingCpus::new() }; MAX_CPUS];

/// Per-source ack count. Each target bumps it once, only after its barrier
/// has executed. A source has at most one request in flight (it holds its
/// [`BARRIER_OUTGOING`] lane until every ack is in) and posts each target
/// once, so the count reaching the number of targets means exactly the
/// selected CPUs have acknowledged — without an N×N ack bitmap, which at
/// `MAX_CPUS` = 1024 would cost 128 KiB.
static BARRIER_ACKED: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Serializes nested/concurrent publishers on one CPU, and (being
/// IRQ-safe) keeps `current_cpu()` stable for the lifetime of the lane.
static BARRIER_OUTGOING: [crate::sync::IrqSafeSpinLock<()>; MAX_CPUS] =
    [const { crate::sync::IrqSafeSpinLock::new(()) }; MAX_CPUS];

/// Completed rendezvous count, for smokes and diagnostics.
static BARRIER_SENT: AtomicU64 = AtomicU64::new(0);

/// Handler invocations that found at least one pending source.
static BARRIER_SERVICED: AtomicU64 = AtomicU64::new(0);

/// Per-arch "raise the barrier IPI on this CPU set". Installed once at
/// boot by `narf-interrupts`; `0` means no interrupt controller has
/// claimed the vector yet (UP boot, or pre-bring-up).
static BARRIER_POKE: AtomicUsize = AtomicUsize::new(0);

type BarrierPokeFn = fn(targets: &CpuMask);

/// Wire the per-arch barrier poke. Called once, after the vector (x86_64)
/// or SGI handler (aarch64) is installed.
pub fn set_barrier_poke(f: BarrierPokeFn) {
    BARRIER_POKE.store(f as usize, Ordering::Release);
}

/// Whether [`remote_barrier`] can actually deliver its guarantee.
///
/// True on a single-CPU system (there is no peer to synchronize with, so
/// the guarantee is vacuous and Linux returns success early for the same
/// reason) and on an SMP system whose barrier IPI is wired. Callers that
/// advertise a capability to userspace — `membarrier(2)`'s QUERY mask and
/// its registration commands — must gate on this rather than claim support
/// they cannot honour.
pub fn remote_barrier_available() -> bool {
    cpu_count() <= 1 || BARRIER_POKE.load(Ordering::Acquire) != 0
}

/// Whether an interrupt controller delivers the barrier IPI, which
/// [`crate::smp_call`] also rides.
pub(crate) fn barrier_poke_installed() -> bool {
    BARRIER_POKE.load(Ordering::Acquire) != 0
}

/// Raise the barrier IPI on `targets` (no-op before it is wired): the
/// target runs [`service_pending_barriers`], which also drains
/// [`crate::smp_call`]'s mailbox.
pub(crate) fn barrier_poke(targets: &CpuMask) {
    let poke = BARRIER_POKE.load(Ordering::Acquire);
    if poke != 0 {
        // SAFETY: only `BarrierPokeFn as usize` is ever stored, and it is
        // non-null here.
        let poke: BarrierPokeFn = unsafe { core::mem::transmute(poke) };
        poke(targets);
    }
}

/// Execute a full memory barrier on every online CPU in `targets`, and
/// return only once all of them have done so.
///
/// The calling CPU is excluded (it executes its own barrier inline, and a
/// migration mid-call implies a context switch, which is itself a barrier).
/// Offline CPUs are dropped: they cannot hold user state, and their next
/// dispatch goes through a context switch.
///
/// Returns `false` without waiting when the rendezvous is unavailable —
/// see [`remote_barrier_available`]. Callers must not report success to
/// userspace in that case.
pub fn remote_barrier(targets: &CpuMask) -> bool {
    let source = crate::percpu::current_cpu().min(MAX_CPUS - 1);

    // (a) in Linux's ordering table: the caller's own writes must precede
    // the IPI, since system-call entry is not a barrier.
    core::sync::atomic::fence(Ordering::SeqCst);

    let targets = (*targets & online_bitmap()).without(source);
    if targets.is_empty() {
        // Nothing to rendezvous with. The fence above and the one below
        // still give the caller the local half of the guarantee.
        core::sync::atomic::fence(Ordering::SeqCst);
        return true;
    }

    let poke = BARRIER_POKE.load(Ordering::Acquire);
    if poke == 0 {
        return false;
    }
    // SAFETY: only `BarrierPokeFn as usize` is ever stored, and it is
    // non-null here.
    let poke: BarrierPokeFn = unsafe { core::mem::transmute(poke) };

    // IRQs stay masked for the lane's lifetime, so `source` cannot change
    // under us and a local nested publisher cannot reuse the ack cell.
    let _outgoing = BARRIER_OUTGOING[source].lock();
    BARRIER_ACKED[source].store(0, Ordering::Relaxed);
    let want = targets.count() as u32;

    let mut kick = CpuMask::EMPTY;
    for target in targets.iter() {
        // Only an empty→non-empty transition needs a new poke; an
        // in-flight IPI or a spinning peer will drain the added bit.
        if BARRIER_PENDING[target].post(source) {
            kick.set(target);
        }
    }
    if !kick.is_empty() {
        poke(&kick);
    }

    // Two senders that pick each other as targets would otherwise wait
    // forever: both spin with IRQs masked, so neither can take the other's
    // IPI. Servicing our own inbox inside the spin breaks that cycle —
    // the same reason the TLB shootdown sender polls. A target may also be
    // such a sender, so its shootdown is served here as well.
    while BARRIER_ACKED[source].load(Ordering::Acquire) < want {
        crate::sync::service_masked_spin();
        core::hint::spin_loop();
    }

    // (c) in Linux's ordering table: exit from the system call is not a
    // barrier either, so the caller's subsequent loads must not be
    // reordered before the last ack.
    core::sync::atomic::fence(Ordering::SeqCst);
    BARRIER_SENT.fetch_add(1, Ordering::Relaxed);
    true
}

/// Target side of the rendezvous. Executes this CPU's barrier and
/// acknowledges every source waiting on it.
///
/// Idempotent and safe to call with nothing pending, so it doubles as the
/// sender's anti-deadlock poll. Called from the barrier IPI handler
/// (x86_64 vector / aarch64 SGI), from [`remote_barrier`]'s wait, and from
/// the lock spin path in `crate::sync` — a CPU spinning with IRQs masked
/// cannot take the IPI, and unlike a shootdown the sender here never gives
/// up, so a stranded request would hang it.
///
/// The caller may have interrupts on. The request is claimed and
/// acknowledged with them masked, so both happen on the CPU the source named,
/// as Linux runs `ipi_mb` on the target.
pub fn service_pending_barriers() {
    // The same IPI and spin paths carry `smp_call`'s single-CPU calls.
    crate::smp_call::service_pending_calls();
    // Unmasked hint first, so a wait's polls pay one load. After a migration
    // this only skips one pass; the IPI handler runs masked.
    let hint = crate::percpu::current_cpu().min(MAX_CPUS - 1);
    if BARRIER_PENDING[hint].is_empty() {
        return;
    }
    crate::sync::without_interrupts(|| {
        let target = crate::percpu::current_cpu().min(MAX_CPUS - 1);
        let sources = BARRIER_PENDING[target].take();
        if sources.is_empty() {
            return;
        }

        // THE barrier. Claiming the batch above and acknowledging below must
        // sandwich a full fence, or an ack could be observed by the source
        // before this CPU's prior accesses are globally visible.
        core::sync::atomic::fence(Ordering::SeqCst);

        // Counted BEFORE the acknowledgements, not after. The ack is what
        // releases the sender, so a counter bumped afterwards can still be
        // invisible to it when `remote_barrier` returns — the release/acquire
        // pair on BARRIER_ACKED is what publishes this store. Ordering it the
        // other way made the rendezvous smoke fail on aarch64 and pass on
        // x86_64, which is the signature of exactly this mistake.
        BARRIER_SERVICED.fetch_add(1, Ordering::Relaxed);

        for source in sources.iter() {
            BARRIER_ACKED[source].fetch_add(1, Ordering::Release);
        }
    });
}

/// Completed [`remote_barrier`] rendezvous since boot.
pub fn barrier_sent_count() -> u64 {
    BARRIER_SENT.load(Ordering::Relaxed)
}

/// Barrier handler invocations that found work, since boot.
pub fn barrier_serviced_count() -> u64 {
    BARRIER_SERVICED.load(Ordering::Relaxed)
}
