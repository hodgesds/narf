// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 CPU-identity primitive.
//!
//! Read `MPIDR_EL1` and project it through a small lookup that the
//! kernel populates during AP bring-up.
//!
//! ARM's `MPIDR_EL1` returns affinity bits (Aff0..Aff3) — not a
//! dense [0, N) index. The kernel's PerCpu storage wants a dense
//! index, so we keep a translation table populated at boot:
//! `MPIDR_AFF -> logical id`, filled as each AP registers itself
//! (the BSP never does: an unregistered affinity reads as CPU 0).

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Maximum logical CPUs: narf-lib's single definition, re-exported.
pub use narf_lib::percpu::MAX_CPUS;

/// Affinity-id → logical-id table. Initialised to all-1s (sentinel
/// "unmapped"). The BSP is registered at boot via
/// `set_current_cpu(mpidr_aff(), 0)`. Subsequent APs register
/// themselves on first entry.
static MPIDR_TABLE: [AtomicU32; MAX_CPUS] = {
    let mut t: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];
    // SAFETY: const-init places sentinel u32::MAX everywhere; the
    // populator writes real affinity values during AP bring-up.
    t[0] = AtomicU32::new(0); // BSP slot — mapped post-init
    t
};

/// [`MPIDR_TABLE`] inverted, affinity → logical id, so [`current_cpu`]
/// costs a hash probe rather than a scan of up to `MAX_CPUS` entries
/// (Linux keeps the id in a per-CPU offset register instead; here
/// `TPIDR_EL1` points at the per-CPU entry-stack block). Open
/// addressing with linear
/// probing over twice `MAX_CPUS` slots. A slot packs `aff << 32 | logical`;
/// a key, once inserted, is never removed, only given a new logical id
/// ([`NO_LOGICAL`] once that id moved to another affinity), so the table
/// holds at most one key per CPU that ever registered and stays at most
/// half full.
static MPIDR_INDEX: [AtomicU64; INDEX_SLOTS] = [const { AtomicU64::new(INDEX_EMPTY) }; INDEX_SLOTS];
const INDEX_SLOTS: usize = (2 * MAX_CPUS).next_power_of_two();
/// An unused slot: its logical half, `u32::MAX`, is neither a CPU id nor
/// [`NO_LOGICAL`].
const INDEX_EMPTY: u64 = u64::MAX;
/// The logical half of a key whose CPU id now belongs to another affinity.
const NO_LOGICAL: u32 = u32::MAX - 1;

const fn index_pack(aff: u32, logical: u32) -> u64 {
    ((aff as u64) << 32) | logical as u64
}

/// The slots of `table` (a power of two of them) to probe for `aff`, in
/// order: Fibonacci hashing, then linear probing.
fn index_probes(table: &[AtomicU64], aff: u32) -> impl Iterator<Item = &AtomicU64> {
    let bits = table.len().trailing_zeros();
    let home = if bits == 0 {
        0
    } else {
        (aff.wrapping_mul(0x9E37_79B9) >> (32 - bits)) as usize
    };
    (0..table.len()).map(move |probe| &table[(home + probe) & (table.len() - 1)])
}

/// The logical id `table` holds for `aff`.
fn index_lookup(table: &[AtomicU64], aff: u32) -> Option<u32> {
    for slot in index_probes(table, aff) {
        let packed = slot.load(Ordering::Acquire);
        if packed == INDEX_EMPTY {
            return None;
        }
        if (packed >> 32) as u32 == aff {
            let logical = packed as u32;
            return (logical != NO_LOGICAL).then_some(logical);
        }
    }
    None
}

/// Point `aff` at `logical` in `table`, adding the key if it is new; with
/// `only_if`, only while the key exists and still points at that id.
fn index_update(table: &[AtomicU64], aff: u32, logical: u32, only_if: Option<u32>) {
    for slot in index_probes(table, aff) {
        loop {
            let packed = slot.load(Ordering::Acquire);
            if packed == INDEX_EMPTY {
                if only_if.is_some() {
                    return;
                }
                let new = index_pack(aff, logical);
                if slot
                    .compare_exchange(INDEX_EMPTY, new, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return;
                }
                // Another CPU claimed the slot: look at it again.
                continue;
            }
            if (packed >> 32) as u32 != aff {
                break;
            }
            match only_if {
                Some(expected) => {
                    let _ = slot.compare_exchange(
                        index_pack(aff, expected),
                        index_pack(aff, logical),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
                None => slot.store(index_pack(aff, logical), Ordering::Release),
            }
            return;
        }
    }
}

/// Logical CPU id corresponding to the executing core.
///
/// A CPU whose affinity was never registered is the BSP, which runs
/// before any AP registers and never registers itself: 0.
#[inline]
pub fn current_cpu() -> u32 {
    index_lookup(&MPIDR_INDEX, mpidr_aff()).unwrap_or(0)
}

/// Read MPIDR_EL1 and pack the affinity bits into a single u32:
///   bits[7:0]   = Aff0  (thread within core)
///   bits[15:8]  = Aff1  (core within cluster)
///   bits[23:16] = Aff2  (cluster within group)
///   bits[31:24] = Aff3  (group, MPIDR bits[39:32])
#[inline]
pub fn mpidr_aff() -> u32 {
    let mpidr: u64;
    // SAFETY: MRS MPIDR_EL1 is always legal at EL1.
    unsafe {
        asm!(
            "mrs {v}, mpidr_el1",
            v = out(reg) mpidr,
            options(nomem, nostack, preserves_flags),
        );
    }
    #[allow(clippy::identity_op)] // `>> 0` kept for symmetry with aff1/aff2/aff3 extractions
    let aff0 = ((mpidr >> 0) & 0xFF) as u32;
    let aff1 = ((mpidr >> 8) & 0xFF) as u32;
    let aff2 = ((mpidr >> 16) & 0xFF) as u32;
    let aff3 = ((mpidr >> 32) & 0xFF) as u32;
    (aff3 << 24) | (aff2 << 16) | (aff1 << 8) | aff0
}

/// Pack an MPIDR's affinity fields the way [`mpidr_aff`] does: Aff3
/// (MPIDR bits 39:32) moves to bits 31:24 above Aff2..Aff0.
#[inline]
pub const fn aff_of_mpidr(mpidr: u64) -> u32 {
    (((mpidr >> 32) & 0xFF) << 24 | (mpidr & 0xFF_FFFF)) as u32
}

/// The MPIDR value (the PSCI `CPU_ON` target) of a packed affinity:
/// the inverse of [`aff_of_mpidr`].
#[inline]
pub const fn mpidr_of_aff(aff: u32) -> u64 {
    ((aff as u64 >> 24) << 32) | (aff as u64 & 0xFF_FFFF)
}

/// Record logical CPU `logical`'s affinity from the firmware tables
/// before that CPU runs (Linux `set_cpu_logical_map` in `smp_init_cpus`),
/// so bring-up and the GIC can address it. The CPU itself confirms it in
/// [`set_current_cpu`] when it starts.
pub fn set_cpu_logical_map(logical: u32, aff: u32) {
    if let Some(slot) = MPIDR_TABLE.get(logical as usize) {
        slot.store(aff, Ordering::Release);
    }
}

/// MPIDR affinity of logical CPU `logical`, as [`set_cpu_logical_map`]
/// recorded it or [`set_current_cpu`] registered it (`cpu_logical_map`);
/// `None` before that CPU is mapped.
#[inline]
pub fn mpidr_aff_of(logical: u32) -> Option<u32> {
    let aff = MPIDR_TABLE.get(logical as usize)?.load(Ordering::Acquire);
    (aff != u32::MAX).then_some(aff)
}

/// Register `(mpidr_aff, logical_id)` in the translation table.
///
/// # Safety
/// Must run on the CPU whose mapping is being set, exactly once
/// per AP during bring-up.
#[inline]
pub unsafe fn set_current_cpu(mpidr_aff: u32, logical: u32) {
    let slot = (logical as usize).min(MAX_CPUS - 1);
    let prior = MPIDR_TABLE[slot].swap(mpidr_aff, Ordering::AcqRel);
    index_update(&MPIDR_INDEX, mpidr_aff, slot as u32, None);
    if prior != u32::MAX && prior != mpidr_aff {
        // The id moved: the old affinity no longer names it.
        index_update(&MPIDR_INDEX, prior, NO_LOGICAL, Some(slot as u32));
    }
}

#[cfg(feature = "kernel-test")]
mod index_tests {
    use super::{index_lookup, index_update, AtomicU64, INDEX_EMPTY};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The affinity index finds every key past collisions, re-points a key
    /// in place, and forgets an affinity whose id moved elsewhere.
    fn smoke_aarch64_mpidr_index() -> TestResult {
        let table = [const { AtomicU64::new(INDEX_EMPTY) }; 16];
        // Eight keys in sixteen slots, several on one cluster.
        let affs = [
            0x0,
            0x1,
            0x100,
            0x101,
            0x1_0000,
            0x1_0001,
            0x0100_0000,
            0x0302_0100,
        ];
        for (logical, &aff) in affs.iter().enumerate() {
            index_update(&table, aff, logical as u32, None);
        }
        for (logical, &aff) in affs.iter().enumerate() {
            if index_lookup(&table, aff) != Some(logical as u32) {
                return TestResult::Fail("a registered affinity did not map to its CPU");
            }
        }
        if index_lookup(&table, 0x2).is_some() {
            return TestResult::Fail("an unregistered affinity mapped to a CPU");
        }
        // CPU 3 moves from 0x101 to 0x2: 0x101 is forgotten, 0x2 found.
        index_update(&table, 0x2, 3, None);
        index_update(&table, 0x101, super::NO_LOGICAL, Some(3));
        if index_lookup(&table, 0x2) != Some(3) || index_lookup(&table, 0x101).is_some() {
            return TestResult::Fail("a moved CPU id kept its old affinity");
        }
        // A conditional update leaves a key that points elsewhere alone.
        index_update(&table, 0x100, super::NO_LOGICAL, Some(7));
        if index_lookup(&table, 0x100) != Some(2) {
            return TestResult::Fail("a conditional update overwrote another CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!("aarch64", smoke_aarch64_mpidr_index);
}
