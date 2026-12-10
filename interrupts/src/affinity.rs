// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Interrupt affinity: Linux `kernel/irq/manage.c` `irq_update_affinity_hint`
//! (`__irq_apply_affinity_hint(irq, m, false)`), the `desc->affinity_hint` a
//! driver publishes for each of its vectors and user space (`irqbalance`,
//! `/proc/irq/N/affinity_hint`) reads; `irq_set_affinity`
//! (`__irq_set_affinity` → `irq_do_set_affinity` → the chip's
//! `irq_set_affinity`), which really moves an interrupt; and
//! `irq_set_affinity_and_hint` / `irq_set_affinity_hint`, which do both.
//!
//! Everything is keyed by the allocated vector ([`crate::vector::alloc`] /
//! [`crate::vector::reserve`]), NARF's interrupt number, and a CPU mask is
//! a [`CpuMask`] (Linux `struct cpumask`). A vector can be moved once whoever
//! programmed its message installed a [`Retarget`] chip hook
//! (`narf_bus::msix` does for every MSI-X entry: x86_64 rewrites the
//! entry's APIC destination, aarch64 issues an ITS MOVI to the target CPU's
//! collection). [`crate::vector::free`] drops the descriptor with the
//! vector, as `irq_free_descs` does.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

/// Why an affinity call was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AffinityError {
    /// No interrupt is allocated at the vector (`irq_get_desc_lock` found
    /// no descriptor: `-EINVAL`).
    NoVector,
    /// The vector's chip cannot move it (`!irq_can_set_affinity`:
    /// `-EINVAL`).
    NotSettable,
    /// The mask holds no online CPU (`-EINVAL`).
    NoOnlineCpu,
    /// The chip failed to move it (`-EIO`).
    Chip,
    /// No CPU of the mask has a free vector (`irq_matrix_alloc`:
    /// `-ENOSPC`).
    NoSpace,
}

impl AffinityError {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        match self {
            AffinityError::Chip => 5,
            AffinityError::NoSpace => 28,
            _ => 22,
        }
    }
}

static HINTS: IrqSafeSpinLock<[Option<CpuMask>; 256]> = IrqSafeSpinLock::new([None; 256]);

/// `irq_update_affinity_hint(irq, m)`: record (`Some`) or clear (`None`)
/// the hint of an allocated vector.
pub fn irq_update_affinity_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    HINTS.lock()[usize::from(vector)] = mask.copied();
    Ok(())
}

/// `desc->affinity_hint` of `vector`.
pub fn affinity_hint(vector: u8) -> Option<CpuMask> {
    HINTS.lock()[usize::from(vector)]
}

/// How a vector's interrupt is moved to another CPU: the MSI domain's
/// `irq_chip::irq_set_affinity` (x86 `msi_set_affinity` → vector domain →
/// `irq_chip_write_msi_msg`; arm64 `its_set_affinity` → MOVI). Registered by
/// whoever programmed the vector's MSI-X entry (`narf_bus::msix`); a vector
/// without one cannot be moved (`!irq_can_set_affinity`).
#[derive(Copy, Clone, Debug)]
pub struct Retarget {
    /// Diagnostic name (`irq_chip::name`).
    pub kind: &'static str,
    /// Deliver `vector` to logical CPU `cpu` from now on; `false` when the
    /// chip cannot (no APIC ID, a destination the message cannot encode, an
    /// ITS command failure).
    pub retarget: fn(cookie: u64, vector: u8, cpu: usize) -> bool,
    /// Chip data (`irq_data::chip_data`), e.g. the entry's MMIO address.
    pub cookie: u64,
}

/// Per-vector `irq_desc` affinity state: `irq_common_data.affinity`
/// (`None`: `irq_default_affinity`, every CPU) and the effective CPU.
#[derive(Copy, Clone, Debug, Default)]
struct Desc {
    retarget: Option<Retarget>,
    affinity: Option<CpuMask>,
    effective: Option<u16>,
}

/// The per-CPU half of Linux's `struct irq_matrix` (`kernel/irq/matrix.c`
/// `struct cpumap`): how many device vectors each CPU is the effective
/// target of (`cm->allocated`; on aarch64 the ITS's `cpu_lpi_count`
/// `unmanaged` count, kept the same way). NARF's vectors are global — the
/// same IDT slot / LPI on every CPU — so only the count, not a per-CPU
/// bitmap, is kept; `available` is [`MATRIX_ALLOC_SIZE`] minus it.
struct Matrix {
    descs: [Desc; 256],
    allocated: [u16; MAX_CPUS],
}

static DESCS: IrqSafeSpinLock<Matrix> = IrqSafeSpinLock::new(Matrix {
    descs: [Desc {
        retarget: None,
        affinity: None,
        effective: None,
    }; 256],
    allocated: [0; MAX_CPUS],
});

/// `irq_matrix_alloc_init`'s `matrix_bits - ...`: the device vectors one CPU
/// can hold (`m->alloc_end - m->alloc_start`, x86 `FIRST_EXTERNAL_VECTOR`
/// .. `FIRST_SYSTEM_VECTOR` without the system vectors in between).
pub const MATRIX_ALLOC_SIZE: u16 = {
    let mut n = 0u16;
    let mut v = crate::vector::ALLOC_BASE as u16;
    while v <= crate::vector::ALLOC_MAX as u16 {
        if crate::vector::allocatable(v as u8) {
            n += 1;
        }
        v += 1;
    }
    n
};

impl Matrix {
    /// Move `vector`'s accounting to `cpu` (`irq_matrix_free` on the old
    /// CPU, `irq_matrix_assign` / `cm->allocated++` on the new one).
    fn set_effective(&mut self, vector: u8, cpu: Option<usize>) {
        let d = &mut self.descs[usize::from(vector)];
        if let Some(old) = d.effective {
            if let Some(n) = self.allocated.get_mut(usize::from(old)) {
                *n = n.saturating_sub(1);
            }
        }
        d.effective = cpu.and_then(|c| u16::try_from(c).ok());
        if let Some(new) = d.effective {
            if let Some(n) = self.allocated.get_mut(usize::from(new)) {
                *n = n.saturating_add(1);
            }
        }
    }
}

/// `matrix_find_best_cpu(m, msk)`: the CPU of `msk` (already narrowed to the
/// online CPUs) with the most available vectors, the lowest-numbered on a
/// tie (`cm->available <= maxavl` skips equals); a CPU with none available
/// is never chosen.
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn find_best_cpu(allocated: &[u16; MAX_CPUS], msk: &CpuMask) -> Option<usize> {
    let mut best = None;
    let mut maxavl = 0u16;
    for cpu in msk.iter() {
        let n = allocated[cpu];
        let avl = MATRIX_ALLOC_SIZE.saturating_sub(n);
        if avl <= maxavl {
            continue;
        }
        best = Some(cpu);
        maxavl = avl;
    }
    best
}

/// `cpumask_pick_least_loaded(d, msk)` (`irq-gic-v3-its.c`): the CPU of
/// `msk` with the fewest LPIs (`its_read_lpi_count`), the lowest-numbered on
/// a tie.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn pick_least_loaded(counts: &[u16; MAX_CPUS], msk: &CpuMask) -> Option<usize> {
    let mut best = None;
    let mut count = u32::MAX;
    for cpu in msk.iter() {
        let n = counts[cpu];
        if u32::from(n) < count {
            best = Some(cpu);
            count = u32::from(n);
        }
    }
    best
}

/// `irq_matrix_allocated(vector_matrix)` for one CPU: the device vectors
/// delivered to `cpu`.
pub fn irq_matrix_allocated(cpu: usize) -> u16 {
    DESCS.lock().allocated.get(cpu).copied().unwrap_or(0)
}

/// Install the chip hook that moves `vector` (its MSI-X entry was just
/// programmed for `cpu`, the vector's effective CPU, which the vector
/// matrix now counts against `cpu`).
pub fn set_retarget(vector: u8, retarget: Retarget, cpu: usize) {
    let mut m = DESCS.lock();
    m.descs[usize::from(vector)].retarget = Some(retarget);
    m.set_effective(vector, Some(cpu));
}

/// Drop `vector`'s chip hook (its entry was torn down); the matrix stops
/// counting it (`irq_matrix_free`).
pub fn clear_retarget(vector: u8) {
    let mut m = DESCS.lock();
    m.descs[usize::from(vector)].retarget = None;
    m.set_effective(vector, None);
}

/// The chip's CPU choice for a move of `vector` to the online CPUs
/// `usable`; `Ok(None)` keeps the current target.
///
/// x86_64 `apic_set_affinity` → `assign_vector_locked`: a vector whose
/// current CPU is online and in the mask stays where it is; otherwise
/// `irq_matrix_alloc` picks the CPU with the most available vectors
/// (`matrix_find_best_cpu`), `-ENOSPC` when none has one.
///
/// aarch64 `its_set_affinity` → `its_select_cpu`: the event's own LPI is
/// uncounted first (`its_dec_lpi_count`), then the least-loaded CPU of the
/// mask is picked (`cpumask_pick_least_loaded`, lowest on a tie), so a
/// vector can move off a CPU that is in the mask; the same CPU means no
/// MOVI.
fn choose_cpu(m: &Matrix, vector: u8, usable: &CpuMask) -> Result<Option<usize>, AffinityError> {
    let current = m.descs[usize::from(vector)].effective.map(usize::from);
    #[cfg(target_arch = "aarch64")]
    {
        let mut counts = m.allocated;
        if let Some(n) = current.and_then(|c| counts.get_mut(c)) {
            *n = n.saturating_sub(1);
        }
        let cpu = pick_least_loaded(&counts, usable).ok_or(AffinityError::NoOnlineCpu)?;
        Ok((Some(cpu) != current).then_some(cpu))
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if current.is_some_and(|c| usable.contains(c)) {
            return Ok(None);
        }
        find_best_cpu(&m.allocated, usable)
            .map(Some)
            .ok_or(AffinityError::NoSpace)
    }
}

/// `irq_set_affinity(irq, cpumask)` (`__irq_set_affinity(irq, mask, false)`
/// → `irq_set_affinity_locked` → `irq_do_set_affinity`): the mask is
/// narrowed to the online CPUs, the chip picks one of them from the vector
/// matrix ([`choose_cpu`]: x86 keeps a CPU already in the mask, else the one
/// with the most free vectors; the ITS the least-loaded) and moves the
/// vector there, and the mask becomes the vector's affinity. `-EINVAL` for a
/// free vector, one whose chip cannot set affinity, or a mask with no online
/// CPU; `-ENOSPC` when no CPU of the mask has a free vector; `-EIO` when the
/// chip fails.
pub fn irq_set_affinity(vector: u8, mask: &CpuMask) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    let online = narf_lib::smp::online_bitmap();
    let usable = *mask & online;
    // A device vector can only move to a CPU its message can name: an
    // x86 MSI or IOAPIC destination without interrupt remapping is 8 bits.
    #[cfg(target_arch = "x86_64")]
    let usable: CpuMask = usable
        .iter()
        .filter(|&cpu| crate::msi_reaches_cpu(cpu))
        .collect();
    // One descriptor lock across choice, move and accounting, as
    // `irq_set_affinity_locked` holds `desc->lock` (and x86 `vector_lock`).
    let mut m = DESCS.lock();
    let retarget = m.descs[usize::from(vector)]
        .retarget
        .ok_or(AffinityError::NotSettable)?;
    if usable.is_empty() {
        return Err(AffinityError::NoOnlineCpu);
    }
    if let Some(cpu) = choose_cpu(&m, vector, &usable)? {
        if !(retarget.retarget)(retarget.cookie, vector, cpu) {
            return Err(AffinityError::Chip);
        }
        m.set_effective(vector, Some(cpu));
    }
    m.descs[usize::from(vector)].affinity = Some(*mask);
    Ok(())
}

/// `irq_set_affinity_and_hint(irq, m)` (`__irq_apply_affinity_hint(irq, m,
/// true)`; `irq_set_affinity_hint` is its deprecated name): the hint is
/// recorded, then a non-`None` mask is applied as the affinity; as in
/// Linux, an affinity that cannot be applied does not fail the call.
pub fn irq_set_affinity_and_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError> {
    irq_update_affinity_hint(vector, mask)?;
    if let Some(mask) = mask {
        let _ = irq_set_affinity(vector, mask);
    }
    Ok(())
}

/// `irq_set_affinity_hint` (deprecated alias of [`irq_set_affinity_and_hint`]).
pub fn irq_set_affinity_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError> {
    irq_set_affinity_and_hint(vector, mask)
}

/// `irq_get_affinity_mask(irq)` / `/proc/irq/N/smp_affinity`: the mask set
/// by [`irq_set_affinity`], the `irq_default_affinity` the descriptor was
/// allocated with before, every CPU for a free vector.
pub fn irq_get_affinity(vector: u8) -> CpuMask {
    DESCS.lock().descs[usize::from(vector)]
        .affinity
        .unwrap_or(CpuMask::FULL)
}

/// `irq_data_get_effective_affinity_mask`'s CPU: where the vector is
/// delivered, if a chip hook recorded it.
pub fn irq_effective_cpu(vector: u8) -> Option<usize> {
    DESCS.lock().descs[usize::from(vector)]
        .effective
        .map(usize::from)
}

/// `irq_default_affinity`: the mask a new descriptor starts with
/// (`desc_smp_init`), every CPU until `/proc/irq/default_smp_affinity` is
/// written.
static DEFAULT_AFFINITY: AtomicCpuMask = AtomicCpuMask::from_mask(CpuMask::FULL);

/// `irq_default_affinity`.
pub fn irq_default_affinity() -> CpuMask {
    DEFAULT_AFFINITY.load(Ordering::Acquire)
}

/// `default_affinity_write`: at least one online CPU must stay targeted
/// (`-EINVAL` otherwise).
pub fn set_irq_default_affinity(mask: &CpuMask) -> Result<(), AffinityError> {
    if !mask.intersects(&narf_lib::smp::online_bitmap()) {
        return Err(AffinityError::NoOnlineCpu);
    }
    DEFAULT_AFFINITY.store(mask, Ordering::Release);
    Ok(())
}

/// `irq_can_set_affinity_usr(irq)`: an allocated vector whose chip can move
/// it (`__irq_can_set_affinity`; NARF has no managed or `IRQF_NOBALANCING`
/// vectors).
pub fn irq_can_set_affinity_usr(vector: u8) -> bool {
    crate::vector::is_allocated(vector)
        && DESCS.lock().descs[usize::from(vector)].retarget.is_some()
}

/// `desc_smp_init(desc, node, NULL)` for a freshly allocated vector: its
/// affinity starts as `irq_default_affinity`.
pub(crate) fn desc_init(vector: u8) {
    let default = irq_default_affinity();
    DESCS.lock().descs[usize::from(vector)].affinity = Some(default);
}

/// `/proc/irq/<n>/` (`register_irq_proc` / `unregister_irq_proc`), which
/// procfs installs at `init_irq_proc` time. Zero until then.
static PROC_REGISTER: AtomicUsize = AtomicUsize::new(0);
static PROC_UNREGISTER: AtomicUsize = AtomicUsize::new(0);
/// Vectors whose `/proc/irq/<n>` exists (`desc->dir`).
static PROC_DIRS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// `init_irq_proc`: install procfs's `register_irq_proc` /
/// `unregister_irq_proc` and register every descriptor that already
/// exists. From then on [`crate::vector`] registers each new descriptor and
/// unregisters it when freed.
pub fn set_irq_proc_hooks(register: fn(u8), unregister: fn(u8)) {
    PROC_REGISTER.store(register as usize, Ordering::Release);
    PROC_UNREGISTER.store(unregister as usize, Ordering::Release);
    for v in 0..=u8::MAX {
        if crate::vector::allocatable(v) && crate::vector::is_allocated(v) {
            register_irq_proc(v);
        }
    }
}

/// `register_irq_proc(irq, desc)`: once per descriptor (`if (desc->dir)
/// return`).
pub(crate) fn register_irq_proc(vector: u8) {
    let f = PROC_REGISTER.load(Ordering::Acquire);
    if f == 0 {
        return;
    }
    let (w, bit) = (usize::from(vector >> 6), 1u64 << (vector & 63));
    if PROC_DIRS[w].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        return;
    }
    // SAFETY: only `set_irq_proc_hooks` stores this cell, from a `fn(u8)`.
    let f: fn(u8) = unsafe { core::mem::transmute(f) };
    f(vector);
}

/// `unregister_irq_proc(irq, desc)`: only a registered directory.
pub(crate) fn unregister_irq_proc(vector: u8) {
    let f = PROC_UNREGISTER.load(Ordering::Acquire);
    let (w, bit) = (usize::from(vector >> 6), 1u64 << (vector & 63));
    if f == 0 || PROC_DIRS[w].fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
        return;
    }
    // SAFETY: only `set_irq_proc_hooks` stores this cell, from a `fn(u8)`.
    let f: fn(u8) = unsafe { core::mem::transmute(f) };
    f(vector);
}

/// The vector's descriptor goes away with it.
pub(crate) fn forget(vector: u8) {
    HINTS.lock()[usize::from(vector)] = None;
    let mut m = DESCS.lock();
    m.set_effective(vector, None);
    m.descs[usize::from(vector)] = Desc::default();
}

fn smoke_interrupts_affinity_hint_follows_the_vector() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        // irq_update_affinity_hint(pci_irq_vector(pdev, i), aff_mask).
        irq_update_affinity_hint(v, Some(&CpuMask::single(2))).map_err(|_| "hint refused")?;
        if affinity_hint(v) != Some(CpuMask::single(2)) {
            return Err("hint not recorded");
        }
        let wide = CpuMask::single(MAX_CPUS - 1).with(1);
        irq_update_affinity_hint(v, Some(&wide)).map_err(|_| "update refused")?;
        if affinity_hint(v) != Some(wide) {
            return Err("hint not replaced");
        }
        // aq_pci_func_free_irqs: irq_update_affinity_hint(irq, NULL).
        irq_update_affinity_hint(v, None).map_err(|_| "clear refused")?;
        if affinity_hint(v).is_some() {
            return Err("hint not cleared");
        }
        irq_update_affinity_hint(v, Some(&CpuMask::single(0))).map_err(|_| "re-hint refused")?;
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    // A freed vector forgets its hint and refuses a new one (-EINVAL).
    if affinity_hint(v).is_some()
        || irq_update_affinity_hint(v, Some(&CpuMask::single(0))) != Err(AffinityError::NoVector)
        || AffinityError::NoVector.errno() != 22
    {
        return TestResult::Fail("a freed vector kept or accepted a hint");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_affinity_hint_follows_the_vector
);

fn smoke_interrupts_set_affinity_moves_through_the_chip() -> narf_kernel_test::TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_kernel_test::TestResult;
    static MOVED: AtomicU64 = AtomicU64::new(0);
    fn chip(cookie: u64, vector: u8, cpu: usize) -> bool {
        MOVED.store(
            cookie << 16 | u64::from(vector) << 8 | cpu as u64,
            Ordering::Release,
        );
        cookie != 0xbad
    }
    // A CPU index that is never online here, in the last mask word.
    let Some(off) = (1..MAX_CPUS)
        .rev()
        .find(|&c| !narf_lib::smp::ever_online_bitmap().contains(c))
    else {
        return TestResult::Skip("every CPU index has been online");
    };
    let cpu0 = CpuMask::single(0);
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        // No chip hook: irq_can_set_affinity is false.
        if irq_set_affinity(v, &cpu0) != Err(AffinityError::NotSettable) {
            return Err("a vector without a chip must refuse affinity");
        }
        // Programmed for `off`, which is never online here.
        set_retarget(
            v,
            Retarget {
                kind: "test",
                retarget: chip,
                cookie: 0x51,
            },
            off,
        );
        if irq_get_affinity(v) != CpuMask::FULL || irq_effective_cpu(v) != Some(off) {
            return Err("a fresh descriptor has the default affinity");
        }
        // CPU 0 (the BSP) is online: the chip moves the vector there.
        MOVED.store(0, Ordering::Release);
        let both = cpu0.with(off);
        if irq_set_affinity(v, &both).is_err()
            || MOVED.load(Ordering::Acquire) != 0x51 << 16 | u64::from(v) << 8
            || irq_get_affinity(v) != both
            || irq_effective_cpu(v) != Some(0)
        {
            return Err("irq_do_set_affinity must narrow to online CPUs and call the chip");
        }
        // Already on CPU 0, which the new mask holds: assign_vector_locked
        // keeps the vector there and its_set_affinity sends no MOVI.
        MOVED.store(0, Ordering::Release);
        if irq_set_affinity(v, &cpu0).is_err()
            || MOVED.load(Ordering::Acquire) != 0
            || irq_get_affinity(v) != cpu0
        {
            return Err("a vector already on a CPU of the mask must not move");
        }
        if irq_set_affinity(v, &CpuMask::single(off)) != Err(AffinityError::NoOnlineCpu) {
            return Err("a mask without an online CPU is -EINVAL");
        }
        // __irq_apply_affinity_hint(irq, m, true): hint, then affinity.
        if irq_set_affinity_and_hint(v, Some(&cpu0)).is_err()
            || affinity_hint(v) != Some(cpu0)
            || irq_get_affinity(v) != cpu0
        {
            return Err("irq_set_affinity_and_hint differs from Linux");
        }
        // A failing chip leaves the affinity as it was.
        set_retarget(
            v,
            Retarget {
                kind: "test",
                retarget: chip,
                cookie: 0xbad,
            },
            off,
        );
        if irq_set_affinity(v, &cpu0) != Err(AffinityError::Chip)
            || AffinityError::Chip.errno() != 5
            || irq_get_affinity(v) != cpu0
        {
            return Err("a chip failure must be -EIO and keep the affinity");
        }
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if irq_get_affinity(v) != CpuMask::FULL
        || irq_set_affinity(v, &cpu0) != Err(AffinityError::NoVector)
    {
        return TestResult::Fail("a freed vector must drop its descriptor");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_set_affinity_moves_through_the_chip
);

/// The vector matrix's CPU choice, on synthetic per-CPU counts: Linux
/// `matrix_find_best_cpu` (most available, lowest CPU on a tie, never a CPU
/// with nothing free) and the ITS's `cpumask_pick_least_loaded` (fewest
/// LPIs, lowest on a tie); then the accounting of one vector as it is
/// assigned, moved and freed.
fn smoke_interrupts_matrix_picks_the_least_loaded_cpu() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    fn chip(_: u64, _: u8, _: usize) -> bool {
        true
    }
    let m = CpuMask::from_u64;
    let top = MAX_CPUS - 1;
    let mut counts = [0u16; MAX_CPUS];
    counts[0] = 3;
    counts[1] = 1;
    counts[2] = 1;
    counts[3] = MATRIX_ALLOC_SIZE;
    if find_best_cpu(&counts, &m(0b1111)) != Some(1) {
        return TestResult::Fail("matrix_find_best_cpu: most available, lowest on a tie");
    }
    if find_best_cpu(&counts, &m(0b1001)) != Some(0) || find_best_cpu(&counts, &m(0b1000)).is_some()
    {
        return TestResult::Fail("matrix_find_best_cpu never picks a full CPU");
    }
    if find_best_cpu(&counts, &CpuMask::EMPTY).is_some() {
        return TestResult::Fail("an empty mask has no best CPU");
    }
    if pick_least_loaded(&counts, &m(0b0111)) != Some(1)
        || pick_least_loaded(&counts, &m(0b1001)) != Some(0)
        || pick_least_loaded(&counts, &CpuMask::EMPTY).is_some()
    {
        return TestResult::Fail("cpumask_pick_least_loaded: fewest, lowest on a tie");
    }
    // The last CPU index is a candidate like any other.
    if find_best_cpu(&counts, &m(0b1001).with(top)) != Some(top)
        || pick_least_loaded(&counts, &m(0b0001).with(top)) != Some(top)
    {
        return TestResult::Fail("the vector matrix skipped a CPU in a later mask word");
    }
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let before = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    set_retarget(
        v,
        Retarget {
            kind: "test",
            retarget: chip,
            cookie: 0,
        },
        62,
    );
    let assigned = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    let moved = irq_set_affinity(v, &CpuMask::single(0)).is_ok();
    let after_move = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    let _ = crate::vector::free(v);
    let freed = (irq_matrix_allocated(0), irq_matrix_allocated(62));
    if assigned != (before.0, before.1 + 1)
        || !moved
        || after_move != (before.0 + 1, before.1)
        || freed != before
    {
        return TestResult::Fail("irq_matrix accounting must follow the effective CPU");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_matrix_picks_the_least_loaded_cpu
);
