// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2002-2003 Deep Blue Solutions Ltd, all rights reserved.
// Copyright (C) 2012 ARM Ltd.
// Linux sources for portions of this file:
// - arch/arm64/mm/context.c (GPL-2.0-only)
//   Original authors: Russell King, Catalin Marinas, Will Deacon
// Modified for NARF. Attribution updated 2026-12-28.

//! ASIDs of process address spaces, and the loads of `TTBR0_EL1` that use them.
//!
//! Spec: `memory/specification/asid-pcid-isolation.md`.
//!
//! An address space keeps a context id: its ASID in the low 16 bits, and above
//! them the generation that the ASID was given out in. When a generation has no
//! ASID left, the next one begins (a rollover): the ASIDs that CPUs run on
//! right now stay with their address spaces, all others are free again, and
//! every CPU drops its TLB before it loads the next root. An address space with
//! an id of an older generation gets a new one when it is next loaded. So ASIDs
//! need not be freed, and there may be more address spaces than ASIDs.
//!
//! ASIDs 0 to 16 are never given out. 0 is for the boot root, and for a process
//! root while there is no ASID for it. Such a root shares ASID 0 with every other
//! one, so the CPU drops its TLB on the way in and on the way out. 1 to 16 are
//! the domain roots' (`crate::asid_alloc`).

use core::arch::asm;
use core::sync::atomic::{compiler_fence, AtomicU64, AtomicU8, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{without_interrupts, IrqSafeSpinLock};

use crate::asid_alloc::PROCESS_CONTEXT_FIRST;
use crate::PhysAddr;

/// `ASID_FIRST_VERSION`: one generation, above the widest ASID.
const GENERATION: u64 = 1 << 16;
/// The ASID in a context id, and `TTBR0_EL1.ASID` shifted down.
const ASID_MASK: u64 = GENERATION - 1;
/// `TTBR0_EL1.BADDR` of a 4 KiB aligned root.
const ROOT_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Under the lock of [`Asids`].
struct Table<const WORDS: usize, const CPUS: usize> {
    /// `asid_map`: given out in this generation, or reserved.
    used: [u64; WORDS],
    /// `reserved_asids`: the id each CPU was running at the last rollover, until
    /// it loads another root.
    reserved: [u64; CPUS],
    /// `tlb_flush_pending`: the CPUs that have not dropped their TLB since the
    /// last rollover.
    flush_pending: CpuMask,
    /// `cur_idx`: where the search for a free ASID goes on.
    next: usize,
}

/// On a line of its own: its CPU writes it at every switch.
#[repr(align(64))]
struct ActiveId(AtomicU64);

/// `new_context` and what it works on, for `WORDS * 64` ASIDs and `CPUS` CPUs at
/// most.
struct Asids<const WORDS: usize, const CPUS: usize> {
    /// `asid_bits`, 0 before [`Self::init`].
    bits: AtomicU8,
    /// `asid_generation`.
    generation: AtomicU64,
    /// `active_asids`: the id each CPU runs on. 0 when a rollover has taken it, or
    /// when the CPU loaded a root that has none.
    active: [ActiveId; CPUS],
    /// How many of `CPUS` there are.
    cpus: fn() -> usize,
    table: IrqSafeSpinLock<Table<WORDS, CPUS>>,
}

/// What a CPU must do for the root it is about to load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Switch {
    /// The context id to load the root with, or 0 if all ASIDs are in use.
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
                flush_pending: CpuMask::new(),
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

    fn count(&self) -> usize {
        (1usize << self.bits.load(Ordering::Relaxed)).min(WORDS * 64)
    }

    /// `asid_gen_match`.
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

    /// `flush_context`.
    fn flush_context(&self, table: &mut Table<WORDS, CPUS>) {
        Self::reserve_fixed(table);
        for cpu in 0..(self.cpus)().min(CPUS) {
            // A CPU that has not loaded a root since the rollover before keeps
            // what was reserved for it: it is the only trace of what it runs.
            let id = match self.active[cpu].0.swap(0, Ordering::Relaxed) {
                0 => table.reserved[cpu],
                id => id,
            };
            Self::take(table, (id & ASID_MASK) as usize);
            table.reserved[cpu] = id;
        }
        table.flush_pending = CpuMask::FULL;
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
    /// `None` when more CPUs run processes than there are ASIDs, which Linux warns
    /// of at boot.
    fn new_context(&self, table: &mut Table<WORDS, CPUS>, id: u64) -> Option<u64> {
        let generation = self.generation.load(Ordering::Relaxed);
        if id != 0 {
            let renewed = (id & ASID_MASK) | generation;
            if self.renew_reserved(table, id, renewed) {
                return Some(renewed);
            }
            // The ASID it had before, if nobody took it.
            if Self::take(table, (id & ASID_MASK) as usize) {
                return Some(renewed);
            }
        }
        let (asid, generation) = match self.find_free(table, table.next) {
            Some(asid) => (asid, generation),
            None => {
                let generation =
                    self.generation.fetch_add(GENERATION, Ordering::Relaxed) + GENERATION;
                self.flush_context(table);
                let first = PROCESS_CONTEXT_FIRST as usize;
                table.next = first;
                (self.find_free(table, first)?, generation)
            }
        };
        Self::take(table, asid);
        table.next = asid;
        Some(asid as u64 | generation)
    }

    /// The fast path of `check_and_switch_context`: `id` is of this generation and
    /// no rollover has taken this CPU's active id.
    ///
    /// Racing with a rollover, either the exchange finds the 0 it left, and the
    /// lock makes the new generation visible, or `flush_context` finds `id` here
    /// and reserves it, since read-modify-writes of one word have one order.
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

    /// Note under the lock that `cpu` goes on with `id`.
    fn install(&self, table: &mut Table<WORDS, CPUS>, cpu: usize, id: u64) -> Switch {
        let flush = table.flush_pending.contains(cpu);
        table.flush_pending.clear(cpu);
        self.active[cpu].0.store(id, Ordering::Relaxed);
        if id == 0 {
            // It runs on no ASID, so the next rollover has none to keep for it.
            table.reserved[cpu] = 0;
        }
        Switch { id, flush }
    }

    /// `check_and_switch_context`: `cpu`, which is this one and has interrupts
    /// masked, is about to run the address space whose id is in `context`.
    #[inline]
    fn switch(&self, cpu: usize, context: &AtomicU64) -> Switch {
        let id = context.load(Ordering::Relaxed);
        if self.switch_fast(cpu, id) {
            return Switch { id, flush: false };
        }
        self.switch_slow(cpu, context)
    }

    #[cold]
    #[inline(never)]
    fn switch_slow(&self, cpu: usize, context: &AtomicU64) -> Switch {
        let mut table = self.table.lock();
        let mut id = context.load(Ordering::Relaxed);
        if !self.is_current(id) {
            match self.new_context(&mut table, id) {
                Some(new) => {
                    id = new;
                    context.store(id, Ordering::Relaxed);
                }
                None => id = 0,
            }
        }
        self.install(&mut table, cpu, id)
    }

    /// Go back to a root that `cpu` ran with `id` before. With no address space
    /// to give a new id to, that works only in the generation of `id`; otherwise
    /// the id in the result is 0.
    fn resume(&self, cpu: usize, id: u64) -> Switch {
        if self.switch_fast(cpu, id) {
            return Switch { id, flush: false };
        }
        let mut table = self.table.lock();
        let id = if self.is_current(id) { id } else { 0 };
        self.install(&mut table, cpu, id)
    }

    /// The id that `cpu`, which is this one, runs `asid` with, or 0.
    fn running(&self, cpu: usize, asid: u64) -> u64 {
        let active = self.active[cpu].0.load(Ordering::Relaxed);
        let id = if active == 0 {
            self.table.lock().reserved[cpu]
        } else {
            active
        };
        if id & ASID_MASK == asid {
            id
        } else {
            0
        }
    }
}

/// 65536 ASIDs, the most there are.
static ASIDS: Asids<1024, MAX_CPUS> = Asids::new(possible_cpus);

fn possible_cpus() -> usize {
    narf_lib::smp::cpu_count().max(1) as usize
}

/// The CPUs whose TLB may hold translations of a process root under ASID 0.
static ASID0_USED: AtomicCpuMask = AtomicCpuMask::new();

/// Take the ASID width from the boot CPU. The others must have as many
/// ([`cpu_has_enough_asids`]).
pub(crate) fn init() {
    ASIDS.init(narf_arch::aarch64::sysreg::asid_bits());
}

/// `verify_cpu_asid_bits`: whether this CPU can tell apart all ASIDs that are
/// given out. One that cannot must not run user tasks.
pub fn cpu_has_enough_asids() -> bool {
    narf_arch::aarch64::sysreg::asid_bits() >= ASIDS.bits.load(Ordering::Acquire)
}

/// Load `TTBR0_EL1`, dropping this CPU's TLB first if `flush`.
///
/// # Safety
/// EL1 with interrupts masked. The root in `ttbr0` is live, and its ASID is not in
/// use for another root in this CPU's TLB.
unsafe fn load(ttbr0: u64, flush: bool) {
    // SAFETY: TTBR0_EL1 is readable at EL1.
    let current = unsafe { narf_arch::aarch64::sysreg::read_ttbr0_el1() };
    compiler_fence(Ordering::SeqCst);
    // SAFETY: TLB maintenance and barriers are always legal at EL1, and the
    // caller vouches for the root. The kernel runs in TTBR1.
    unsafe {
        if flush {
            // `local_flush_tlb_all`
            asm!(
                "dsb nshst",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                options(nostack, preserves_flags),
            );
        }
        if current != ttbr0 {
            // The tables were written before this.
            asm!(
                "dsb ish",
                "msr ttbr0_el1, {ttbr0}",
                "isb",
                ttbr0 = in(reg) ttbr0,
                options(nostack, preserves_flags),
            );
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Load `root` under ASID 0, with none of its translations or of another root's
/// left behind.
///
/// # Safety
/// As [`load`], except for the ASID.
#[cold]
unsafe fn load_asid0(root: u64) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: as in `load`. Nothing uses a low address between the load and the
    // invalidation.
    unsafe {
        asm!(
            "dsb ish",
            "msr ttbr0_el1, {root}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            root = in(reg) root,
            options(nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Run on `root`, whose address space keeps its id in `context`
/// (`switch_mm`).
///
/// # Safety
/// EL1. `root` is a low-half root that stays live until this CPU has loaded
/// another one, and no other root uses `context`.
pub(crate) unsafe fn activate(root: PhysAddr, context: &AtomicU64) {
    let root = root.raw() & ROOT_MASK;
    // The id and the register must change on the same CPU.
    without_interrupts(|| {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        let next = ASIDS.switch(cpu, context);
        if next.id != 0 {
            // SAFETY: the caller's root; the allocator gave the ASID to it alone.
            unsafe { load(root | (next.id & ASID_MASK) << 48, next.flush) };
        } else {
            ASID0_USED.set(cpu, Ordering::Relaxed);
            // SAFETY: the caller's root.
            unsafe { load_asid0(root) };
        }
    });
}

/// What a CPU ran on, to go back to with [`restore`].
#[derive(Copy, Clone, Debug)]
pub struct SavedRoot {
    ttbr0: u64,
    /// The context id of a process root, 0 for one without.
    id: u64,
    /// A process root under ASID 0.
    shares_asid0: bool,
}

/// The root of this CPU.
///
/// # Safety
/// EL1. The caller restores it on this CPU.
pub unsafe fn save() -> SavedRoot {
    without_interrupts(|| {
        // SAFETY: TTBR0_EL1 is readable at EL1.
        let ttbr0 = unsafe { narf_arch::aarch64::sysreg::read_ttbr0_el1() };
        let cpu = current_cpu().min(MAX_CPUS - 1);
        let asid = ttbr0 >> 48;
        SavedRoot {
            ttbr0,
            id: if asid < u64::from(PROCESS_CONTEXT_FIRST) {
                0
            } else {
                ASIDS.running(cpu, asid)
            },
            shares_asid0: asid == 0 && ASID0_USED.contains(cpu, Ordering::Relaxed),
        }
    })
}

/// Go back to `saved`. If a rollover took the ASID of a process root meanwhile,
/// the root runs under ASID 0 until its address space is next activated.
///
/// # Safety
/// EL1, on the CPU of [`save`], whose root must still be live.
pub unsafe fn restore(saved: SavedRoot) {
    let root = saved.ttbr0 & ROOT_MASK;
    let asid = saved.ttbr0 >> 48;
    without_interrupts(|| {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        if asid >= u64::from(PROCESS_CONTEXT_FIRST) || saved.shares_asid0 {
            let next = ASIDS.resume(cpu, saved.id);
            if next.id != 0 {
                // SAFETY: the caller's root, and `resume` found its ASID current.
                unsafe { load(saved.ttbr0, next.flush) };
            } else {
                ASID0_USED.set(cpu, Ordering::Relaxed);
                // SAFETY: the caller's root.
                unsafe { load_asid0(root) };
            }
        } else if asid == 0 && ASID0_USED.contains(cpu, Ordering::Relaxed) {
            ASID0_USED.clear(cpu, Ordering::Relaxed);
            // SAFETY: the caller's root.
            unsafe { load_asid0(root) };
        } else {
            // The boot root or a domain's. As in Linux's switch to `init_mm`, the
            // id of the process that ran last stays active.
            // SAFETY: the caller's root, whose ASID is its own.
            unsafe { load(saved.ttbr0, false) };
        }
    });
}

/// The ASID of an address space whose id is in `context`, 0 if it was never
/// loaded.
pub(crate) fn asid_of(context: &AtomicU64) -> u16 {
    (context.load(Ordering::Relaxed) & ASID_MASK) as u16
}

/// Drop what any CPU cached of the address space of `context`, table walks
/// included, before its frames are freed (`tlb_flush` with `fullmm`).
///
/// Entries it left under an ASID of an earlier generation need nothing: each CPU
/// drops them before it loads a root with that ASID again. So do those under
/// ASID 0.
///
/// # Safety
/// No CPU runs on the address space any more.
pub(crate) unsafe fn retire(context: &mut AtomicU64) {
    let asid = asid_of(context);
    if asid != 0 {
        // SAFETY: invalidation by ASID is always legal at EL1.
        unsafe { narf_arch::aarch64::sysreg::tlbi_asid_inner_shareable(asid) };
        *context.get_mut() = 0;
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const FIRST: u64 = PROCESS_CONTEXT_FIRST as u64;

    fn asid(id: u64) -> u64 {
        id & ASID_MASK
    }

    /// 32 ASIDs, 15 of them for processes, and four CPUs.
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
        // CPU 2 has not switched. After another rollover its ASID is still kept.
        let before = SMALL.generation.load(Ordering::Relaxed);
        for round in 0..64 {
            SMALL.switch(0, &AtomicU64::new(0));
            if SMALL.generation.load(Ordering::Relaxed) != before {
                break;
            }
            if round == 63 {
                return TestResult::Fail("64 spaces must exhaust 15 ASIDs");
            }
        }
        for _ in 0..40 {
            if asid(SMALL.switch(0, &AtomicU64::new(0)).id) == FIRST + 1 {
                return TestResult::Fail("the ASID of an idle CPU's space was given out");
            }
        }
        if asid(SMALL.switch(2, &spaces[1]).id) != FIRST + 1 {
            return TestResult::Fail("a space must keep its ASID across two rollovers");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/aarch64_context", smoke_asid_rollover);

    /// Going back to a root by its id, and more CPUs than ASIDs.
    fn smoke_asid_resume_and_shortage() -> TestResult {
        static SMALL: Asids<1, 16> = Asids::new(|| 16);
        SMALL.init(5);
        let outer = AtomicU64::new(0);
        let inner = AtomicU64::new(0);
        let id = SMALL.switch(0, &outer).id;
        if SMALL.running(0, asid(id)) != id || SMALL.running(0, asid(id) + 1) != 0 {
            return TestResult::Fail("the running id is found by its ASID");
        }
        SMALL.switch(0, &inner);
        if SMALL.resume(0, id) != (Switch { id, flush: false }) {
            return TestResult::Fail("a current id is resumed as it is");
        }
        SMALL.switch(0, &inner);
        for _ in 0..32 {
            SMALL.switch(1, &AtomicU64::new(0));
        }
        if SMALL.is_current(id) {
            return TestResult::Fail("32 spaces must roll 15 ASIDs over");
        }
        let resumed = SMALL.resume(0, id);
        if resumed.id != 0 || !resumed.flush {
            return TestResult::Fail("an id of an old generation must not be resumed");
        }
        // Fifteen CPUs, fifteen ASIDs: the sixteenth CPU finds none.
        let spaces = [const { AtomicU64::new(0) }; 16];
        for (cpu, space) in spaces.iter().enumerate().take(15) {
            SMALL.switch(cpu, space);
        }
        for (cpu, space) in spaces.iter().enumerate().take(15) {
            if SMALL.switch(cpu, space).id == 0 {
                return TestResult::Fail("fifteen CPUs must find an ASID each");
            }
        }
        if SMALL.switch(15, &spaces[15]).id != 0 {
            return TestResult::Fail("a sixteenth running space cannot have an ASID");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/aarch64_context", smoke_asid_resume_and_shortage);

    /// The real thing: a root is loaded with the ASID of its address space, and
    /// saving and restoring it brings back both.
    fn smoke_ttbr0_carries_the_asid() -> TestResult {
        use narf_arch::aarch64::sysreg::{read_tcr_el1, read_ttbr0_el1};
        /// `TCR_EL1.AS`
        const TCR_AS: u64 = 1 << 36;
        // SAFETY: the tests run at EL1 with the MMU on.
        let (a, b) = unsafe {
            let (Ok(a), Ok(b)) = (
                crate::AddressSpace::new_for_user(),
                crate::AddressSpace::new_for_user(),
            ) else {
                return TestResult::Fail("no memory for two address spaces");
            };
            (a, b)
        };
        // SAFETY: EL1, and nothing here leaves this CPU or uses a low address
        // while a root is loaded; `outer` is what the test runner ran on.
        unsafe {
            if read_tcr_el1() & TCR_AS == 0 {
                return TestResult::Fail("TCR_EL1.AS must select 16-bit ASIDs");
            }
            narf_lib::sync::without_interrupts(|| {
                let outer = save();
                let result = (|| {
                    if a.translation_tag() != 0 {
                        return Err("an address space has no ASID before it runs");
                    }
                    a.activate().map_err(|_| "activate")?;
                    let ttbr0 = read_ttbr0_el1();
                    let (root, tag) = (ttbr0 & ROOT_MASK, ttbr0 >> 48);
                    if root != a.root.raw() || tag != u64::from(a.translation_tag()) {
                        return Err("TTBR0_EL1 must hold the root and its ASID");
                    }
                    if tag < FIRST {
                        return Err("a process has an ASID above the domains'");
                    }
                    let saved = save();
                    b.activate().map_err(|_| "activate")?;
                    if b.translation_tag() == a.translation_tag() {
                        return Err("two address spaces have one ASID");
                    }
                    restore(saved);
                    if read_ttbr0_el1() != ttbr0 {
                        return Err("restore must bring back root and ASID");
                    }
                    Ok(())
                })();
                restore(outer);
                match result {
                    Ok(()) if read_ttbr0_el1() == outer.ttbr0 => TestResult::Pass,
                    Ok(()) => TestResult::Fail("the outer root must be back"),
                    Err(why) => TestResult::Fail(why),
                }
            })
        }
    }
    kernel_test_in!("memory/aarch64_context", smoke_ttbr0_carries_the_asid);
}
