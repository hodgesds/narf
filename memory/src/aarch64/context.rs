// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2002-2003 Deep Blue Solutions Ltd, all rights reserved.
// Copyright (C) 2012 ARM Ltd.
// Linux sources for portions of this file:
// - arch/arm64/mm/context.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/mm/context.c
//   Original authors: Russell King, Catalin Marinas, Will Deacon
// Modified for NARF. Attribution updated 2026-12-29.

//! ASIDs of address spaces, and the loads of `TTBR0_EL1` that use them.
//!
//! Spec: `memory/specification/asid-pcid-isolation.md`.
//!
//! An address space keeps a context id: its ASID in the low 16 bits, and above
//! them the generation that the ASID was given out in. When a generation has no
//! ASID left, the next one begins (a rollover): the ASIDs that CPUs run on right
//! now stay with their address spaces, all others are free again, and every CPU
//! drops its TLB before it loads the next root. An address space with an id of an
//! older generation gets a new one when it is next loaded. So ASIDs need not be
//! given back, and there may be more address spaces than ASIDs.
//!
//! ASIDs 0 to 16 are never given out. 0 is for the kernel's low root and for
//! `reserved_pg_dir`, which map nothing, and 1 to 16 are for the roots of domains
//! (`crate::asid_alloc`).

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_arch::aarch64::sysreg;
use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{without_interrupts, IrqSafeSpinLock};

use crate::aarch64::cnp::{reserved_ttbr, system_supports_cnp};
use crate::asid_alloc::PROCESS_CONTEXT_FIRST;
use crate::PhysAddr;

/// `ASID_FIRST_VERSION`: one generation, above the widest ASID.
const GENERATION: u64 = 1 << 16;
/// The ASID in a context id, and `TTBR0_EL1.ASID` shifted down.
const ASID_MASK: u64 = GENERATION - 1;
/// `TTBR0_EL1.BADDR` of a 4 KiB aligned root.
const ROOT_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Under the lock of [`Asids`], Linux's `cpu_asid_lock`.
struct Table<const WORDS: usize, const CPUS: usize> {
    /// `asid_map`: given out in this generation, or reserved.
    used: [u64; WORDS],
    /// `reserved_asids`: the id each CPU was running at the last rollover.
    reserved: [u64; CPUS],
    /// `tlb_flush_pending`: the CPUs that have not dropped their TLB since the last
    /// rollover.
    flush_pending: CpuMask,
    /// `cur_idx`: where the search for a free ASID goes on.
    next: usize,
}

/// On a line of its own: its CPU writes it at every switch.
#[repr(align(64))]
struct ActiveId(AtomicU64);

/// The allocator, for at most `WORDS * 64` ASIDs and `CPUS` CPUs.
struct Asids<const WORDS: usize, const CPUS: usize> {
    /// `asid_bits`, 0 before [`Self::init`].
    bits: AtomicU8,
    /// `asid_generation`.
    generation: AtomicU64,
    /// `active_asids`: the id each CPU runs on. 0 when a rollover has taken it.
    active: [ActiveId; CPUS],
    /// One past the last CPU that can have run an address space.
    cpus: fn() -> usize,
    table: IrqSafeSpinLock<Table<WORDS, CPUS>>,
}

/// What a CPU must do for the root it is about to load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Switch {
    /// The context id to load the root with.
    id: u64,
    /// Drop this CPU's TLB first.
    flush: bool,
}

impl<const WORDS: usize, const CPUS: usize> Asids<WORDS, CPUS> {
    const fn new(cpus: fn() -> usize) -> Self {
        Self {
            bits: AtomicU8::new(0),
            generation: AtomicU64::new(GENERATION),
            active: [const { ActiveId(AtomicU64::new(0)) }; CPUS],
            cpus,
            table: IrqSafeSpinLock::new(Table {
                used: [0; WORDS],
                reserved: [0; CPUS],
                flush_pending: CpuMask::EMPTY,
                next: PROCESS_CONTEXT_FIRST as usize,
            }),
        }
    }

    /// `asids_init`. No address space may have an id yet.
    fn init(&self, bits: u8) {
        let mut table = self.table.lock();
        Self::reserve_fixed(&mut table);
        table.reserved.fill(0);
        table.flush_pending = CpuMask::EMPTY;
        table.next = PROCESS_CONTEXT_FIRST as usize;
        for active in &self.active {
            active.0.store(0, Ordering::Relaxed);
        }
        self.generation.store(GENERATION, Ordering::Relaxed);
        self.bits.store(bits, Ordering::Release);
    }

    /// `NUM_USER_ASIDS`.
    fn count(&self) -> usize {
        (1usize << self.bits.load(Ordering::Relaxed)).min(WORDS * 64)
    }

    /// Whether an ASID is left after a rollover when `cpu` and all CPUs before it run
    /// an address space each (`asids_update_limit`).
    fn suffices_for(&self, cpu: usize) -> bool {
        PROCESS_CONTEXT_FIRST as usize + cpu + 1 < self.count()
    }

    /// `asid_gen_match`.
    #[inline]
    fn is_current(&self, id: u64) -> bool {
        (id ^ self.generation.load(Ordering::Relaxed)) & !ASID_MASK == 0
    }

    /// `set_reserved_asid_bits`.
    fn reserve_fixed(table: &mut Table<WORDS, CPUS>) {
        table.used.fill(0);
        for asid in 0..PROCESS_CONTEXT_FIRST as usize {
            Self::take(table, asid);
        }
    }

    /// `__test_and_set_bit`: whether `asid` was free.
    fn take(table: &mut Table<WORDS, CPUS>, asid: usize) -> bool {
        let bit = 1u64 << (asid % 64);
        let word = &mut table.used[asid / 64];
        let free = *word & bit == 0;
        *word |= bit;
        free
    }

    /// `find_next_zero_bit(asid_map, NUM_USER_ASIDS, from)`.
    fn find_free(&self, table: &Table<WORDS, CPUS>, from: usize) -> Option<usize> {
        let count = self.count();
        let mut asid = from;
        while asid < count {
            let free = !table.used[asid / 64] >> (asid % 64);
            if free != 0 {
                asid += free.trailing_zeros() as usize;
                return (asid < count).then_some(asid);
            }
            asid = (asid / 64 + 1) * 64;
        }
        None
    }

    /// `flush_context`, and the generation that begins with it.
    fn roll_over(&self, table: &mut Table<WORDS, CPUS>) -> u64 {
        let generation = self.generation.fetch_add(GENERATION, Ordering::Relaxed) + GENERATION;
        Self::reserve_fixed(table);
        for cpu in 0..(self.cpus)().min(CPUS) {
            // A CPU that has not loaded a root since the rollover before keeps what
            // was reserved for it: it is the only trace of what it runs.
            let id = match self.active[cpu].0.swap(0, Ordering::Relaxed) {
                0 => table.reserved[cpu],
                id => id,
            };
            Self::take(table, (id & ASID_MASK) as usize);
            table.reserved[cpu] = id;
        }
        table.flush_pending = CpuMask::FULL;
        generation
    }

    /// `check_update_reserved_asid`: whether some CPU ran on `id` at the rollover.
    /// Every copy is renewed, or a later rollover would miss one.
    fn renew_reserved(&self, table: &mut Table<WORDS, CPUS>, id: u64, renewed: u64) -> bool {
        let mut hit = false;
        for reserved in table.reserved.iter_mut().take((self.cpus)()) {
            if *reserved == id {
                *reserved = renewed;
                hit = true;
            }
        }
        hit
    }

    /// `new_context` for an address space whose id is `id`, 0 if it never had one.
    fn new_context(&self, table: &mut Table<WORDS, CPUS>, id: u64) -> u64 {
        let mut generation = self.generation.load(Ordering::Relaxed);
        if id != 0 {
            let renewed = (id & ASID_MASK) | generation;
            // It ran during the rollover and goes on with its ASID, or it takes the
            // one that it had before, if nobody else has.
            if self.renew_reserved(table, id, renewed)
                || Self::take(table, (id & ASID_MASK) as usize)
            {
                return renewed;
            }
        }
        let asid = self.find_free(table, table.next).unwrap_or_else(|| {
            generation = self.roll_over(table);
            // No CPU is online that there is no ASID for: `suffices_for`.
            self.find_free(table, PROCESS_CONTEXT_FIRST as usize)
                .expect("more ASIDs than CPUs")
        });
        Self::take(table, asid);
        table.next = asid;
        asid as u64 | generation
    }

    /// The fast path of `check_and_switch_context`: `id` is of this generation and no
    /// rollover has taken this CPU's active id.
    ///
    /// Racing with a rollover, either the exchange finds the 0 it left, and the lock
    /// makes the new generation visible, or [`Self::roll_over`] finds `id` here and
    /// reserves it, since read-modify-writes of one word have one order.
    #[inline]
    fn switch_fast(&self, cpu: usize, id: u64) -> bool {
        let active = self.active[cpu].0.load(Ordering::Relaxed);
        active != 0
            && self.is_current(id)
            && self.active[cpu]
                .0
                .compare_exchange(active, id, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    /// `check_and_switch_context`: `cpu`, which is this one and has interrupts masked,
    /// is about to run the address space whose id is in `context`.
    #[inline]
    fn switch(&self, cpu: usize, context: &AtomicU64) -> Switch {
        let id = context.load(Ordering::Relaxed);
        if self.switch_fast(cpu, id) {
            return Switch { id, flush: false };
        }
        self.switch_slow(cpu, context)
    }

    /// Whether `cpu`, which is this one and has interrupts masked, runs on `id`, and no
    /// rollover has taken it.
    #[inline]
    fn is_active(&self, cpu: usize, id: u64) -> bool {
        self.active[cpu].0.load(Ordering::Relaxed) == id
    }

    #[cold]
    #[inline(never)]
    fn switch_slow(&self, cpu: usize, context: &AtomicU64) -> Switch {
        let mut table = self.table.lock();
        let mut id = context.load(Ordering::Relaxed);
        if !self.is_current(id) {
            id = self.new_context(&mut table, id);
            context.store(id, Ordering::Relaxed);
        }
        let flush = table.flush_pending.contains(cpu);
        table.flush_pending.clear(cpu);
        self.active[cpu].0.store(id, Ordering::Relaxed);
        Switch { id, flush }
    }

    /// The id that `cpu`, which is this one and has interrupts masked, runs `asid`
    /// with. 0 if it runs another one.
    fn running(&self, cpu: usize, asid: u64) -> u64 {
        let id = match self.active[cpu].0.load(Ordering::Relaxed) {
            0 => self.table.lock().reserved[cpu],
            id => id,
        };
        if id & ASID_MASK == asid {
            id
        } else {
            0
        }
    }
}

/// 65536 ASIDs, the most there are.
static ASIDS: Asids<1024, MAX_CPUS> = Asids::new(narf_lib::smp::cpu_id_bound);

/// Settle how wide ASIDs are. The boot CPU calls it once, before any other CPU starts
/// and before there is an address space.
pub fn init() {
    ASIDS.init(sysreg::asid_bits());
}

/// Whether `cpu`, which is this one, can run address spaces: it tells apart all ASIDs
/// that are given out (`verify_cpu_asid_bits`), and there are enough for it. If not, it
/// must not come online, and the error says why.
pub fn verify_cpu(cpu: usize) -> Result<(), &'static str> {
    if sysreg::asid_bits() < ASIDS.bits.load(Ordering::Acquire) {
        return Err("smaller ASID size than boot CPU");
    }
    if !ASIDS.suffices_for(cpu) {
        return Err("no ASID left for this CPU");
    }
    Ok(())
}

/// `TTBR0_EL1` for `root` under the ASID of `id`, with CnP if it is in use, but never for
/// ASID 0 (`cpu_do_switch_mm`).
#[inline]
fn ttbr0_of(root: PhysAddr, id: u64, cnp: bool) -> u64 {
    let asid = id & ASID_MASK;
    let ttbr0 = (root.raw() & ROOT_MASK) | (asid << 48);
    if cnp && asid != 0 {
        ttbr0 | sysreg::TTBR_EL1_CNP
    } else {
        ttbr0
    }
}

/// Load `TTBR0_EL1` (`cpu_do_switch_mm`), dropping this CPU's TLB first if `flush`. What
/// is there already is not loaded again: the scheduler and the user-task wrapper
/// activate the same address space.
///
/// # Safety
/// EL1 with interrupts masked. The root in `ttbr0` is live, and after the flush this
/// CPU has nothing cached under its ASID that belongs to another root.
unsafe fn load(ttbr0: u64, flush: bool) {
    // SAFETY: the caller vouches for EL1 and the root, and the kernel runs in TTBR1.
    // The barriers in here complete earlier table writes before the switch, and the
    // switch before later accesses.
    unsafe {
        if flush {
            sysreg::tlbi_all_local();
        }
        if sysreg::read_ttbr0_el1() != ttbr0 {
            sysreg::write_ttbr0_el1(ttbr0);
        }
    }
}

/// Run on `root`, whose address space keeps its id in `context` (`switch_mm`).
///
/// # Safety
/// EL1. `root` is a low-half root that stays live until this CPU has loaded another
/// one, and no other root uses `context`.
pub(crate) unsafe fn activate(root: PhysAddr, context: &AtomicU64) {
    // The id and the register must change on the same CPU, and so must the flush.
    without_interrupts(|| {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        let cnp = system_supports_cnp();
        if cnp {
            let id = context.load(Ordering::Relaxed);
            // SAFETY: EL1.
            let running = unsafe { sysreg::read_ttbr0_el1() };
            if ASIDS.is_active(cpu, id) && running == ttbr0_of(root, id, true) {
                return;
            }
            // As `check_and_switch_context` does first: once another id is active, a
            // rollover may give the ASID that is loaded to another root, and CPUs that
            // load one ASID with CnP must have the same tables.
            // SAFETY: a root of the kernel's own that maps nothing.
            unsafe { sysreg::write_ttbr0_el1(reserved_ttbr()) };
        }
        let next = ASIDS.switch(cpu, context);
        let ttbr0 = ttbr0_of(root, next.id, cnp);
        // SAFETY: the caller's root. The allocator gave the ASID to it alone, and has
        // told of the flush if this CPU can have older translations under it.
        unsafe { load(ttbr0, next.flush) };
    });
}

/// Run on the root of a domain, whose ASID is its own for good. Without CnP: the domain
/// may get another root while a CPU still runs on this one.
///
/// # Safety
/// As for [`activate`]; `asid` is what [`crate::asid_alloc::asid_for`] gave the domain.
pub(crate) unsafe fn activate_domain(root: PhysAddr, asid: u16) {
    debug_assert!((1..PROCESS_CONTEXT_FIRST).contains(&asid));
    let ttbr0 = ttbr0_of(root, u64::from(asid), false);
    without_interrupts(|| {
        // SAFETY: the caller's root and ASID.
        unsafe { load(ttbr0, false) };
    });
}

/// What a CPU ran on, to go back to with [`restore`].
#[derive(Copy, Clone, Debug)]
pub struct SavedRoot {
    ttbr0: u64,
    /// The context id of an address space's root, 0 for another one.
    id: u64,
}

/// The root of this CPU.
///
/// # Safety
/// EL1. The caller restores it on this CPU.
pub unsafe fn save() -> SavedRoot {
    without_interrupts(|| {
        // SAFETY: caller-asserted EL1.
        let ttbr0 = unsafe { sysreg::read_ttbr0_el1() };
        let asid = ttbr0 >> 48;
        let id = if asid < u64::from(PROCESS_CONTEXT_FIRST) {
            0
        } else {
            ASIDS.running(current_cpu().min(MAX_CPUS - 1), asid)
        };
        SavedRoot { ttbr0, id }
    })
}

/// Go back to `saved`. If a rollover took the ASID of an address space's root meanwhile,
/// the root gets another one, until its address space is next activated: a root may be
/// cached under two ASIDs, but never two roots under one.
///
/// # Safety
/// EL1, on the CPU of [`save`], whose root must still be live.
pub unsafe fn restore(saved: SavedRoot) {
    if saved.ttbr0 >> 48 < u64::from(PROCESS_CONTEXT_FIRST) {
        // The kernel's root or a domain's. As in Linux's switch to `init_mm`, the id of
        // the address space that ran last stays active.
        without_interrupts(|| {
            // SAFETY: the caller's root, whose ASID is its own.
            unsafe { load(saved.ttbr0, false) };
        });
    } else {
        let root = PhysAddr::new(saved.ttbr0 & ROOT_MASK);
        // SAFETY: the caller's root, and an id that only this root had.
        unsafe { activate(root, &AtomicU64::new(saved.id)) };
    }
}

/// The ASID of an address space whose id is in `context`, 0 if it was never loaded.
pub(crate) fn asid_of(context: &AtomicU64) -> u16 {
    (context.load(Ordering::Relaxed) & ASID_MASK) as u16
}

/// Drop what any CPU cached of the address space of `context`, table walks included,
/// before its frames are freed (`tlb_flush` with `fullmm`).
///
/// What is left under an ASID that it had before, or that [`restore`] gave its root,
/// needs nothing: nobody else has that ASID in its generation, and in the next one each
/// CPU drops its TLB before it loads a root.
///
/// # Safety
/// No CPU runs on the address space any more.
pub(crate) unsafe fn retire(context: &mut AtomicU64) {
    let asid = asid_of(context);
    if asid != 0 {
        // SAFETY: invalidation by ASID is always legal at EL1.
        unsafe { sysreg::tlbi_asid_inner_shareable(asid) };
        *context.get_mut() = 0;
    }
}

/// Test-only: begin a generation as if this one had no ASID left.
#[cfg(feature = "kernel-test")]
pub(crate) fn roll_over_for_test() {
    ASIDS.roll_over(&mut ASIDS.table.lock());
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const FIRST: u64 = PROCESS_CONTEXT_FIRST as u64;

    fn asid(id: u64) -> u64 {
        id & ASID_MASK
    }

    /// 32 ASIDs, 15 of them for address spaces, and four CPUs.
    fn smoke_asid_rollover() -> TestResult {
        static SMALL: Asids<1, 4> = Asids::new(|| 4);
        SMALL.init(5);
        let spaces = [const { AtomicU64::new(0) }; 17];
        // CPU 1 and 2 run the first two and go on running them.
        let a = SMALL.switch(1, &spaces[0]);
        let b = SMALL.switch(2, &spaces[1]);
        if asid(a.id) != FIRST || asid(b.id) != FIRST + 1 || a.flush || b.flush {
            return TestResult::Fail("the first two ASIDs follow the reserved ones");
        }
        for space in &spaces[2..15] {
            if SMALL.switch(0, space).flush {
                return TestResult::Fail("nothing is flushed within a generation");
            }
        }
        let full = SMALL.generation.load(Ordering::Relaxed);
        if asid(spaces[14].load(Ordering::Relaxed)) != 31 {
            return TestResult::Fail("fifteen spaces must use fifteen ASIDs");
        }
        // The sixteenth rolls over.
        let next = SMALL.switch(0, &spaces[15]);
        if SMALL.generation.load(Ordering::Relaxed) != full + GENERATION || !next.flush {
            return TestResult::Fail("the CPU that rolls over must flush its TLB");
        }
        // The two running ones, and what CPU 0 ran itself, are taken.
        if asid(next.id) != FIRST + 2 {
            return TestResult::Fail("an ASID in use by a CPU was given out again");
        }
        // A thread of the first space on another CPU: same ASID, new generation.
        let again = SMALL.switch(3, &spaces[0]);
        if asid(again.id) != FIRST || !SMALL.is_current(again.id) || !again.flush {
            return TestResult::Fail("a space that runs keeps its ASID across a rollover");
        }
        // CPU 1 itself: not flushed until it loads a root, then once.
        let own = SMALL.switch(1, &spaces[0]);
        if own.id != again.id || !own.flush || SMALL.switch(1, &spaces[0]).flush {
            return TestResult::Fail("each CPU flushes once after a rollover");
        }
        // One that did not run gets its old ASID back while nobody has it.
        if asid(SMALL.switch(0, &spaces[9]).id) != FIRST + 9 {
            return TestResult::Fail("a free ASID goes back to who had it");
        }
        // The third lost its ASID to the sixteenth.
        if asid(SMALL.switch(0, &spaces[2]).id) == FIRST + 2 {
            return TestResult::Fail("two spaces have one ASID");
        }
        // CPU 2 has not switched. After more rollovers its ASID is still kept.
        let before = SMALL.generation.load(Ordering::Relaxed);
        for _ in 0..64 {
            if asid(SMALL.switch(0, &AtomicU64::new(0)).id) == FIRST + 1 {
                return TestResult::Fail("the ASID of an idle CPU's space was given out");
            }
        }
        if SMALL.generation.load(Ordering::Relaxed) < before + 2 * GENERATION {
            return TestResult::Fail("64 spaces must exhaust 15 ASIDs more than once");
        }
        if asid(SMALL.switch(2, &spaces[1]).id) != FIRST + 1 {
            return TestResult::Fail("a space must keep its ASID across two rollovers");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/asid", smoke_asid_rollover);

    /// Going back to a root by its id, and as many CPUs as there may be.
    fn smoke_asid_resume_and_limit() -> TestResult {
        static SMALL: Asids<1, 14> = Asids::new(|| 14);
        SMALL.init(5);
        if !SMALL.suffices_for(13) || SMALL.suffices_for(14) {
            return TestResult::Fail("fifteen ASIDs are for fourteen CPUs");
        }
        let (outer, inner) = (AtomicU64::new(0), AtomicU64::new(0));
        let id = SMALL.switch(0, &outer).id;
        if SMALL.running(0, asid(id)) != id || SMALL.running(0, asid(id) + 1) != 0 {
            return TestResult::Fail("the running id is found by its ASID");
        }
        SMALL.switch(0, &inner);
        if SMALL.switch(0, &AtomicU64::new(id)) != (Switch { id, flush: false }) {
            return TestResult::Fail("a current id is resumed as it is");
        }
        SMALL.switch(0, &inner);
        for _ in 0..32 {
            SMALL.switch(1, &AtomicU64::new(0));
        }
        if SMALL.is_current(id) {
            return TestResult::Fail("32 spaces must roll 15 ASIDs over");
        }
        if asid(SMALL.running(0, asid(inner.load(Ordering::Relaxed)))) == 0 {
            return TestResult::Fail("a CPU knows what it runs after a rollover");
        }
        let resumed = SMALL.switch(0, &AtomicU64::new(id));
        if !SMALL.is_current(resumed.id) || asid(resumed.id) < FIRST || !resumed.flush {
            return TestResult::Fail("an old id is resumed with one of this generation");
        }
        for space in [&outer, &inner] {
            if asid(SMALL.switch(2, space).id) == asid(resumed.id) {
                return TestResult::Fail("an ASID was given out twice");
            }
        }
        // Whatever the other CPUs run, there is an ASID, and it is none of theirs.
        let mut running = [0; 14];
        for _ in 0..8 {
            for cpu in 0..running.len() {
                let id = asid(SMALL.switch(cpu, &AtomicU64::new(0)).id);
                if id < FIRST || running.contains(&id) {
                    return TestResult::Fail("fourteen CPUs must find an ASID each");
                }
                running[cpu] = id;
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/asid", smoke_asid_resume_and_limit);

    /// The bit goes with an ASID, and is no part of the root nor of the ASID.
    fn smoke_ttbr0_has_cnp_with_an_asid_only() -> TestResult {
        let root = PhysAddr::new(0x0000_1234_5678_9000);
        let id = (7 * GENERATION) | FIRST;
        let (private, common) = (ttbr0_of(root, id, false), ttbr0_of(root, id, true));
        if private != (FIRST << 48) | root.raw() || common != private | 1 {
            return TestResult::Fail("TTBR0_EL1 is not the root, the ASID and CnP");
        }
        if common & ROOT_MASK != root.raw() || common >> 48 != FIRST {
            return TestResult::Fail("CnP changes the root or the ASID that is read");
        }
        if ttbr0_of(root, 0, true) != root.raw() || reserved_ttbr() & !ROOT_MASK != 0 {
            return TestResult::Fail("ASID 0 is loaded with CnP");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/asid", smoke_ttbr0_has_cnp_with_an_asid_only);
}
