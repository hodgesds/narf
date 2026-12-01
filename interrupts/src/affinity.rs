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
//! a `u64` (CPU `n` = bit `n`). A vector can be moved once whoever
//! programmed its message installed a [`Retarget`] chip hook
//! (`narf_bus::msix` does for every MSI-X entry: x86_64 rewrites the
//! entry's APIC destination, aarch64 issues an ITS MOVI to the target CPU's
//! collection). [`crate::vector::free`] drops the descriptor with the
//! vector, as `irq_free_descs` does.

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
}

impl AffinityError {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        match self {
            AffinityError::Chip => 5,
            _ => 22,
        }
    }
}

static HINTS: IrqSafeSpinLock<[Option<u64>; 256]> = IrqSafeSpinLock::new([None; 256]);

/// `irq_update_affinity_hint(irq, m)`: record (`Some`) or clear (`None`)
/// the hint of an allocated vector.
pub fn irq_update_affinity_hint(vector: u8, mask: Option<u64>) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    HINTS.lock()[usize::from(vector)] = mask;
    Ok(())
}

/// `desc->affinity_hint` of `vector`.
pub fn affinity_hint(vector: u8) -> Option<u64> {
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
    affinity: Option<u64>,
    effective: Option<u16>,
}

static DESCS: IrqSafeSpinLock<[Desc; 256]> = IrqSafeSpinLock::new(
    [Desc {
        retarget: None,
        affinity: None,
        effective: None,
    }; 256],
);

/// Install the chip hook that moves `vector` (its MSI-X entry was just
/// programmed for `cpu`, the vector's effective CPU).
pub fn set_retarget(vector: u8, retarget: Retarget, cpu: usize) {
    let mut descs = DESCS.lock();
    let d = &mut descs[usize::from(vector)];
    d.retarget = Some(retarget);
    d.effective = u16::try_from(cpu).ok();
}

/// Drop `vector`'s chip hook (its entry was torn down).
pub fn clear_retarget(vector: u8) {
    let mut descs = DESCS.lock();
    let d = &mut descs[usize::from(vector)];
    d.retarget = None;
    d.effective = None;
}

/// `irq_set_affinity(irq, cpumask)` (`__irq_set_affinity(irq, mask, false)`
/// → `irq_set_affinity_locked` → `irq_do_set_affinity`): the mask is
/// narrowed to the online CPUs, the chip moves the vector to one of them
/// (the first; Linux's x86 vector matrix picks the least-loaded CPU of the
/// mask, which is the same CPU while no other vector competes), and the
/// mask becomes the vector's affinity. `-EINVAL` for a free vector, one
/// whose chip cannot set affinity, or a mask with no online CPU; `-EIO`
/// when the chip fails.
pub fn irq_set_affinity(vector: u8, mask: u64) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    let retarget = DESCS.lock()[usize::from(vector)]
        .retarget
        .ok_or(AffinityError::NotSettable)?;
    let online = narf_lib::smp::online_bitmap();
    let usable = mask & online;
    if usable == 0 {
        return Err(AffinityError::NoOnlineCpu);
    }
    let cpu = usable.trailing_zeros() as usize;
    if !(retarget.retarget)(retarget.cookie, vector, cpu) {
        return Err(AffinityError::Chip);
    }
    let mut descs = DESCS.lock();
    let d = &mut descs[usize::from(vector)];
    d.affinity = Some(mask);
    d.effective = u16::try_from(cpu).ok();
    Ok(())
}

/// `irq_set_affinity_and_hint(irq, m)` (`__irq_apply_affinity_hint(irq, m,
/// true)`; `irq_set_affinity_hint` is its deprecated name): the hint is
/// recorded, then a non-`None` mask is applied as the affinity; as in
/// Linux, an affinity that cannot be applied does not fail the call.
pub fn irq_set_affinity_and_hint(vector: u8, mask: Option<u64>) -> Result<(), AffinityError> {
    irq_update_affinity_hint(vector, mask)?;
    if let Some(mask) = mask {
        let _ = irq_set_affinity(vector, mask);
    }
    Ok(())
}

/// `irq_set_affinity_hint` (deprecated alias of [`irq_set_affinity_and_hint`]).
pub fn irq_set_affinity_hint(vector: u8, mask: Option<u64>) -> Result<(), AffinityError> {
    irq_set_affinity_and_hint(vector, mask)
}

/// `irq_get_affinity_mask(irq)` / `/proc/irq/N/smp_affinity`: the mask set
/// by [`irq_set_affinity`], every CPU (`irq_default_affinity`) before.
pub fn irq_get_affinity(vector: u8) -> u64 {
    DESCS.lock()[usize::from(vector)]
        .affinity
        .unwrap_or(u64::MAX)
}

/// `irq_data_get_effective_affinity_mask`'s CPU: where the vector is
/// delivered, if a chip hook recorded it.
pub fn irq_effective_cpu(vector: u8) -> Option<usize> {
    DESCS.lock()[usize::from(vector)].effective.map(usize::from)
}

/// The vector's descriptor goes away with it.
pub(crate) fn forget(vector: u8) {
    HINTS.lock()[usize::from(vector)] = None;
    DESCS.lock()[usize::from(vector)] = Desc::default();
}

fn smoke_interrupts_affinity_hint_follows_the_vector() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        // irq_update_affinity_hint(pci_irq_vector(pdev, i), aff_mask).
        irq_update_affinity_hint(v, Some(1 << 2)).map_err(|_| "hint refused")?;
        if affinity_hint(v) != Some(1 << 2) {
            return Err("hint not recorded");
        }
        irq_update_affinity_hint(v, Some(0b1010)).map_err(|_| "update refused")?;
        if affinity_hint(v) != Some(0b1010) {
            return Err("hint not replaced");
        }
        // aq_pci_func_free_irqs: irq_update_affinity_hint(irq, NULL).
        irq_update_affinity_hint(v, None).map_err(|_| "clear refused")?;
        if affinity_hint(v).is_some() {
            return Err("hint not cleared");
        }
        irq_update_affinity_hint(v, Some(1)).map_err(|_| "re-hint refused")?;
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    // A freed vector forgets its hint and refuses a new one (-EINVAL).
    if affinity_hint(v).is_some()
        || irq_update_affinity_hint(v, Some(1)) != Err(AffinityError::NoVector)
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
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let r = (|| {
        // No chip hook: irq_can_set_affinity is false.
        if irq_set_affinity(v, 1) != Err(AffinityError::NotSettable) {
            return Err("a vector without a chip must refuse affinity");
        }
        set_retarget(
            v,
            Retarget {
                kind: "test",
                retarget: chip,
                cookie: 0x51,
            },
            0,
        );
        if irq_get_affinity(v) != u64::MAX || irq_effective_cpu(v) != Some(0) {
            return Err("a fresh descriptor has the default affinity");
        }
        // CPU 0 (the BSP) is online: the chip moves the vector there.
        MOVED.store(0, Ordering::Release);
        if irq_set_affinity(v, 1 | 1 << 63).is_err()
            || MOVED.load(Ordering::Acquire) != 0x51 << 16 | u64::from(v) << 8
            || irq_get_affinity(v) != 1 | 1 << 63
            || irq_effective_cpu(v) != Some(0)
        {
            return Err("irq_do_set_affinity must narrow to online CPUs and call the chip");
        }
        if irq_set_affinity(v, 1 << 63) != Err(AffinityError::NoOnlineCpu) {
            return Err("a mask without an online CPU is -EINVAL");
        }
        // __irq_apply_affinity_hint(irq, m, true): hint, then affinity.
        if irq_set_affinity_and_hint(v, Some(1)).is_err()
            || affinity_hint(v) != Some(1)
            || irq_get_affinity(v) != 1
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
            0,
        );
        if irq_set_affinity(v, 1) != Err(AffinityError::Chip)
            || AffinityError::Chip.errno() != 5
            || irq_get_affinity(v) != 1
        {
            return Err("a chip failure must be -EIO and keep the affinity");
        }
        Ok(())
    })();
    let _ = crate::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if irq_get_affinity(v) != u64::MAX || irq_set_affinity(v, 1) != Err(AffinityError::NoVector) {
        return TestResult::Fail("a freed vector must drop its descriptor");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts",
    smoke_interrupts_set_affinity_moves_through_the_chip
);
