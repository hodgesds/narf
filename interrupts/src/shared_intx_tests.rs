// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared INTx descriptors (group `interrupts/shared_intx`): `__setup_irq`'s
//! IRQF_SHARED flags check, the shared handler chain with `note_interrupt`
//! accounting, and descriptor lifetime. Sources above any IOAPIC GSI / GIC
//! INTID keep the registry logic off real lines.

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

const LEVEL_LOW: Trigger = Trigger {
    level: true,
    active_low: true,
};
const EDGE_HIGH: Trigger = Trigger {
    level: false,
    active_low: false,
};

fn action(
    name: &'static str,
    cookie: u64,
    handler: crate::dispatch::SyncHandler,
    domain: DomainId,
) -> IrqAction {
    IrqAction {
        name,
        cookie,
        handler,
        domain,
    }
}

fn smoke_interrupts_shared_intx_flags_and_chain() -> TestResult {
    static A: AtomicU32 = AtomicU32::new(0);
    static B: AtomicU32 = AtomicU32::new(0);
    fn dev_a(cookie: u64) -> IrqStatus {
        A.fetch_add(1, Ordering::AcqRel);
        if cookie == 1 {
            IrqStatus::Handled
        } else {
            IrqStatus::None
        }
    }
    fn dev_b(_: u64) -> IrqStatus {
        B.fetch_add(1, Ordering::AcqRel);
        IrqStatus::None
    }
    const SRC: u32 = 0x7fff_0001;
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let Some(first) = SharedLine::publish(SRC, v, LEVEL_LOW) else {
        let _ = crate::vector::free(v);
        return TestResult::Fail("the descriptor registry refused a line");
    };
    let r = (|| {
        // A second function on the same pin joins the descriptor.
        let second = SharedLine::join(SRC, LEVEL_LOW)
            .ok_or("no descriptor")?
            .map_err(|_| "a matching sharer must join")?;
        if second.vector() != v {
            return Err("sharers must share the vector");
        }
        // __setup_irq: a different trigger is "Flags mismatch" (-EBUSY).
        if !matches!(SharedLine::join(SRC, EDGE_HIGH), Some(Err(Error::Mismatch)))
            || Error::Mismatch.errno() != 16
        {
            return Err("a trigger mismatch must refuse to share");
        }
        first
            .request_irq(action("dev-a", 1, dev_a, DomainId::DRIVER_0))
            .map_err(|_| "request a")?;
        second
            .request_irq(action("dev-b", 2, dev_b, DomainId::DRIVER_1))
            .map_err(|_| "request b")?;
        if first.actions() != 2 {
            return Err("both actions must be on the chain");
        }
        // Each runs in the domain its driver declared, not in FRAME's.
        if crate::dispatch::installed_handler_domains(v)
            != [DomainId::DRIVER_0.raw(), DomainId::DRIVER_1.raw()]
        {
            return Err("a shared action lost its domain");
        }
        // Every sharer's handler sees every delivery.
        A.store(0, Ordering::Release);
        B.store(0, Ordering::Release);
        let spurious = crate::dispatch::spurious_count(v);
        crate::dispatch::on_irq(v);
        if A.load(Ordering::Acquire) != 1 || B.load(Ordering::Acquire) != 1 {
            return Err("a shared delivery runs every action");
        }
        if crate::dispatch::spurious_count(v) != spurious {
            return Err("a delivery one action handled is not spurious");
        }
        first.free_irq("dev-a", 1).map_err(|_| "free a")?;
        if first.free_irq("dev-a", 1) != Err(Error::NotRequested) {
            return Err("a second free_irq is not a requested action");
        }
        // Only dev-b is left, which never claims: note_interrupt counts it.
        crate::dispatch::on_irq(v);
        if crate::dispatch::spurious_count(v) != spurious + 1
            || A.load(Ordering::Acquire) != 1
            || B.load(Ordering::Acquire) != 2
        {
            return Err("free_irq must remove only that action");
        }
        drop(second);
        if first.actions() != 1 || !crate::vector::is_allocated(v) {
            return Err("the descriptor lives while a reference does");
        }
        Ok(())
    })();
    drop(first);
    if let Err(e) = r {
        let _ = crate::vector::free(v);
        return TestResult::Fail(e);
    }
    if crate::vector::is_allocated(v)
        || !crate::dispatch::installed_handler_names(v).is_empty()
        || SharedLine::join(SRC, LEVEL_LOW).is_some()
    {
        return TestResult::Fail("the last reference frees the vector and its actions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/shared_intx",
    smoke_interrupts_shared_intx_flags_and_chain
);

/// A oneshot (exclusive) owner and a shared user exclude each other.
fn smoke_interrupts_shared_intx_exclusive_owner_refuses() -> TestResult {
    const SRC: u32 = 0x7fff_0002;
    if claim_exclusive(SRC, 0).is_err() {
        return TestResult::Fail("an unused source can be claimed");
    }
    let busy = matches!(SharedLine::join(SRC, LEVEL_LOW), Some(Err(Error::Busy)));
    let twice = claim_exclusive(SRC, 0) == Err(Error::Busy);
    release_exclusive(SRC);
    if !busy || !twice || Error::Busy.errno() != 16 {
        return TestResult::Fail("an exclusive owner refuses sharers (-EBUSY)");
    }
    if SharedLine::join(SRC, LEVEL_LOW).is_some() {
        return TestResult::Fail("release_exclusive must drop the claim");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/shared_intx",
    smoke_interrupts_shared_intx_exclusive_owner_refuses
);
