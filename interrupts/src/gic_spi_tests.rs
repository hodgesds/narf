// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 GIC (v2 + v3) SPI and SGI smokes (QEMU virt).

use narf_kernel_test::{kernel_test_in, TestResult};

/// End-to-end: reserve the dispatch slot, configure an SPI no virt
/// device uses (edge, routed to this CPU), software-pend it at the
/// distributor and see the trap deliver it to the handler on
/// `intid & 0xFF`.
#[cfg(target_arch = "aarch64")]
fn smoke_gic_spi_configure_and_deliver() -> TestResult {
    use crate::aarch64::gic;
    use core::sync::atomic::{AtomicU64, Ordering};
    static HITS: AtomicU64 = AtomicU64::new(0);
    fn handler(cookie: u64) -> crate::IrqStatus {
        HITS.fetch_add(cookie, Ordering::AcqRel);
        crate::IrqStatus::Handled
    }
    if gic::configure_spi(16, gic::SpiTrigger::Edge).is_ok() {
        return TestResult::Fail("PPI INTID accepted as SPI");
    }
    if gic::configure_spi(gic::spi_limit(), gic::SpiTrigger::Edge).is_ok() {
        return TestResult::Fail("INTID past ITLinesNumber accepted");
    }
    // A high SPI whose dispatch slot is free (virt devices sit low; the
    // on_irq scratch vectors are 100..=130).
    let Some(intid) = (200u32..240)
        .filter(|i| *i < gic::spi_limit())
        .find(|i| crate::vector::reserve(gic::spi_vector(*i)).is_ok())
    else {
        return TestResult::Skip("no free SPI dispatch slot");
    };
    let v = gic::spi_vector(intid);
    if crate::vector::reserve(v).is_ok() {
        return TestResult::Fail("vector reserved twice");
    }
    crate::dispatch::install_handler_named(v, "gic-spi-test", 1, handler);
    let before = crate::dispatch::fire_count(v);
    HITS.store(0, Ordering::Release);
    let was = narf_arch::interrupts_enabled();
    let ok =
        gic::configure_spi(intid, gic::SpiTrigger::Edge).is_ok() && gic::pend_spi(intid).is_ok();
    // SAFETY: the GIC is initialised at boot and the SPI is ours.
    unsafe { narf_arch::enable_interrupts() };
    let start = narf_time::Instant::now();
    while HITS.load(Ordering::Acquire) == 0
        && narf_time::Instant::now().cycles_since(start) < narf_time::ns_to_cycles(500_000_000)
    {
        core::hint::spin_loop();
    }
    // check_irq_resend: an edge line is made pending again, a level line not.
    crate::dispatch::resend_edge(v);
    let resent = narf_scheduler::responsive_spin_until(
        || HITS.load(Ordering::Acquire) == 2,
        narf_time::Deadline::after_ms(500),
    );
    let level = gic::configure_spi(intid, gic::SpiTrigger::Level).is_ok();
    crate::dispatch::resend_edge(v);
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(5));
    if !was {
        // SAFETY: restore the caller's mask.
        unsafe { narf_arch::disable_interrupts() };
    }
    let _ = gic::mask_spi(intid);
    crate::dispatch::remove_handler(v, "gic-spi-test", 1);
    let _ = crate::vector::free(v);
    if !ok {
        return TestResult::Fail("configure/pend refused a valid SPI");
    }
    if !resent || !level || HITS.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("SPI not delivered once for the pend and once for the resend");
    }
    if crate::dispatch::fire_count(v) != before + 2 {
        return TestResult::Fail("fire_count did not advance by one for each");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("interrupts", smoke_gic_spi_configure_and_deliver);

/// A device's SPI goes where the interrupt core sends it (`gic_set_affinity`),
/// and leaves a CPU that goes offline (`migrate_one_irq`). A masked one stays
/// masked, and what was pending goes along.
#[cfg(target_arch = "aarch64")]
fn smoke_gic_spi_follows_its_affinity() -> TestResult {
    use crate::aarch64::gic;
    use crate::affinity;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_lib::cpumask::CpuMask;
    const NOBODY: usize = usize::MAX;
    static TAKEN_BY: AtomicUsize = AtomicUsize::new(NOBODY);
    fn handler(_: u64) -> crate::IrqStatus {
        TAKEN_BY.store(narf_lib::percpu::current_cpu(), Ordering::Release);
        crate::IrqStatus::Handled
    }
    /// The CPU that takes it, on a machine as slow as it likes.
    fn taken_by() -> usize {
        let deadline = narf_time::Deadline::after_ms(20_000);
        while TAKEN_BY.load(Ordering::Acquire) == NOBODY && !deadline.expired() {
            core::hint::spin_loop();
        }
        TAKEN_BY.swap(NOBODY, Ordering::AcqRel)
    }
    // Aff3 is not next to the others.
    if gic::irouter(0x8103_0201) != 0x81_0003_0201 {
        return TestResult::Fail("GICD_IROUTER of an affinity");
    }
    let online = narf_lib::smp::online_bitmap();
    let (Some(first), Some(last)) = (online.first(), online.last()) else {
        return TestResult::Skip("no online CPU");
    };
    if first == last {
        return TestResult::Skip("needs two online CPUs");
    }
    let Some(intid) = (200u32..240)
        .filter(|i| *i < gic::spi_limit())
        .find(|i| crate::vector::reserve(gic::spi_vector(*i)).is_ok())
    else {
        return TestResult::Skip("no free SPI dispatch slot");
    };
    let v = gic::spi_vector(intid);
    crate::dispatch::install_handler_named(v, "gic-spi-affinity", 0, handler);
    TAKEN_BY.store(NOBODY, Ordering::Release);
    let was = narf_arch::interrupts_enabled();
    // SAFETY: the GIC is initialised at boot, and the caller's mask comes back.
    unsafe { narf_arch::enable_interrupts() };
    let result = (|| {
        let lpis = affinity::irq_matrix_cpu(last);
        gic::activate_spi(intid, gic::SpiTrigger::Edge, true).map_err(|_| "not activated")?;
        let at = |cpu: Option<usize>| {
            affinity::irq_effective_cpu(v) == cpu && gic::spi_cpu(intid) == cpu
        };
        let default = (affinity::irq_default_affinity() & online).first();
        if !at(default.or(Some(first))) {
            return Err("an SPI starts on the first CPU of the default affinity");
        }
        affinity::irq_set_affinity(v, &CpuMask::single(last)).map_err(|_| "not moved")?;
        if !at(Some(last)) || affinity::irq_matrix_cpu(last) != lpis {
            return Err("an SPI goes to the CPU of its mask, and counts as no LPI");
        }
        if gic::pend_spi(intid).is_err() || taken_by() != last {
            return Err("another CPU than the one of its route took the SPI");
        }
        // `last` goes offline, and nothing else is in the affinity.
        let away = online.without(last).first();
        let moved = affinity::__test_migrate_one_irq(v, last).ok_or("the SPI stayed")?;
        if moved.cpu != away || !moved.broken || moved.error.is_some() || !at(away) {
            return Err("an SPI does not leave a CPU that goes offline");
        }
        if gic::pend_spi(intid).is_err() || Some(taken_by()) != away {
            return Err("the SPI is not taken where it moved to");
        }
        // Masked and pending, as a oneshot line can be.
        if gic::mask_spi(intid).is_err() || gic::pend_spi(intid).is_err() {
            return Err("not masked");
        }
        affinity::irq_set_affinity(v, &CpuMask::single(last)).map_err(|_| "not moved")?;
        if !at(Some(last)) || TAKEN_BY.load(Ordering::Acquire) != NOBODY {
            return Err("moving a masked SPI unmasked it");
        }
        if gic::unmask_spi(intid).is_err() || taken_by() != last {
            return Err("a pending SPI did not go along");
        }
        Ok(())
    })();
    if !was {
        // SAFETY: restore the caller's mask.
        unsafe { narf_arch::disable_interrupts() };
    }
    let _ = gic::mask_spi(intid);
    crate::dispatch::remove_handler(v, "gic-spi-affinity", 0);
    crate::dispatch::synchronize_irq(v);
    let _ = crate::vector::free(v);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("interrupts", smoke_gic_spi_follows_its_affinity);

/// Both SGI send paths reach the AP on whichever backend probe chose
/// (GICv3 `ICC_SGI1R_EL1`, GICv2 `GICD_SGIR` target list / all-but-self),
/// and the backend the trap acknowledges through is the probed one.
#[cfg(target_arch = "aarch64")]
fn smoke_gic_sgi_unicast_and_broadcast_reach_ap() -> TestResult {
    use crate::aarch64::{gic, sgi};
    match gic::version() {
        Some(gic::GicVersion::V2) if !gic::is_v2() => {
            return TestResult::Fail("probed v2 but trap backend is v3")
        }
        Some(gic::GicVersion::V3) if gic::is_v2() => {
            return TestResult::Fail("probed v3 but trap backend is v2")
        }
        None => return TestResult::Fail("GIC never probed"),
        _ => {}
    }
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip("AP CPU 1 offline");
    }
    if narf_lib::percpu::current_cpu() == 1 {
        return TestResult::Skip("running on the target AP");
    }
    fn wait_rx(intid: u8, before: u64) -> bool {
        let start = narf_time::Instant::now();
        while narf_time::Instant::now().cycles_since(start) < narf_time::ns_to_cycles(500_000_000) {
            if sgi::rx_count(1, intid) > before {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
    // INTIDs 9 and 10 have no handler (reserved range): only the
    // receive counter moves.
    let before = sgi::rx_count(1, 9);
    // SAFETY: GIC initialised at boot; affinity 1 = AP 1 on QEMU virt.
    unsafe { sgi::send_to_cpu_aff(9, 1) };
    if !wait_rx(9, before) {
        return TestResult::Fail("unicast SGI did not reach AP 1");
    }
    let self_before = sgi::rx_count(narf_lib::percpu::current_cpu() as u32, 10);
    let before = sgi::rx_count(1, 10);
    // SAFETY: as above.
    unsafe { sgi::broadcast_others(10) };
    if !wait_rx(10, before) {
        return TestResult::Fail("broadcast SGI did not reach AP 1");
    }
    if sgi::rx_count(narf_lib::percpu::current_cpu() as u32, 10) != self_before {
        return TestResult::Fail("all-but-self SGI was delivered to the sender");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("interrupts", smoke_gic_sgi_unicast_and_broadcast_reach_ap);

fn smoke_vector_reserve_specific() -> TestResult {
    use crate::vector::{free, is_allocated, reserve, VectorError};
    if reserve(250) != Err(VectorError::OutOfRange) {
        return TestResult::Fail("reserve(250) must be OutOfRange");
    }
    let Some(v) = (190u8..200).find(|v| reserve(*v).is_ok()) else {
        return TestResult::Skip("no free vector in 190..200");
    };
    let twice = reserve(v);
    let marked = is_allocated(v);
    let _ = free(v);
    if twice != Err(VectorError::Exhausted) {
        return TestResult::Fail("second reserve must be Exhausted");
    }
    if !marked {
        return TestResult::Fail("reserved vector not marked");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_reserve_specific);
