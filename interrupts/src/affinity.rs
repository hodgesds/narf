//! Interrupt affinity hints: Linux `kernel/irq/manage.c`
//! `irq_update_affinity_hint` (`__irq_apply_affinity_hint(irq, m, false)`),
//! the `desc->affinity_hint` a driver publishes for each of its vectors
//! and user space (`irqbalance`, `/proc/irq/N/affinity_hint`) reads.
//!
//! The hint is keyed by the allocated vector ([`crate::vector::alloc`] /
//! [`crate::vector::reserve`]), NARF's interrupt number, and a CPU mask is
//! a `u64` (CPU `n` = bit `n`). A hint never moves the interrupt: Linux's
//! `irq_set_affinity_and_hint` retargeting (`__irq_set_affinity`) has no
//! NARF counterpart here; an MSI / MSI-X owner programs its own target.
//! [`crate::vector::free`] drops the hint with the vector, as
//! `irq_free_descs` drops the descriptor.

use narf_lib::sync::IrqSafeSpinLock;

/// Why a hint was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AffinityError {
    /// No interrupt is allocated at the vector (`irq_get_desc_lock` found
    /// no descriptor: `-EINVAL`).
    NoVector,
}

impl AffinityError {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        22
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

/// The vector's descriptor goes away with it.
pub(crate) fn forget(vector: u8) {
    HINTS.lock()[usize::from(vector)] = None;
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
