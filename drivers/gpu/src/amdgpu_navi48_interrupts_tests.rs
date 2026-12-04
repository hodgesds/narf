// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn event(seq: u32) -> ih::Event {
    ih::Event {
        ih_ring: (seq % 2) as u8,
        vector: ih::Vector::decode([0x0000b50a, seq, 0, 0, seq, 0, 0, 0]),
    }
}
fn navi48_interrupt_history_is_bounded_ordered_and_retains_fault_diagnostics() -> TestResult {
    let mut h = History::new();
    assert!(h.pop().is_empty());
    let fault = ih::Event {
        ih_ring: 1,
        vector: ih::Vector::decode([0x8100000a, 1, 0, 3, 0xdead, 0xbeef, 0, 0]),
    };
    h.push(fault);
    for seq in 0..80 {
        h.push(event(seq));
    }
    assert_eq!(h.received, 81);
    assert_eq!(h.evicted, 17);
    assert_eq!(h.vm_faults, 1);
    assert_eq!(h.last_fault, Some(fault));
    let first = h.pop();
    assert!(first.pending);
    for (i, v) in first.events().enumerate() {
        assert_eq!(*v, event(i as u32 + 16));
    }
    let second = h.pop();
    assert!(!second.pending);
    for (i, v) in second.events().enumerate() {
        assert_eq!(*v, event(i as u32 + 48));
    }
    assert!(h.pop().is_empty());
    assert_eq!(h.last_fault, Some(fault));
    for seq in 80..83 {
        h.push(event(seq));
    }
    for (i, v) in h.pop().events().enumerate() {
        assert_eq!(*v, event(i as u32 + 80));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_interrupt_history_is_bounded_ordered_and_retains_fault_diagnostics
);

fn navi48_irq_wait_snapshot_precedes_draining_and_cancellation_cleans_waker() -> TestResult {
    use core::{
        future::Future,
        task::{Context, Waker},
    };
    let vector = narf_interrupts::vector::alloc().unwrap();
    {
        let wait = narf_interrupts::wait_for_irq(vector);
        // Arrival during hardware draining, before first future poll.
        narf_interrupts::on_irq(vector);
        let mut wait = core::pin::pin!(wait);
        assert!(wait
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready());
    }
    {
        let mut wait = core::pin::pin!(narf_interrupts::wait_for_irq(vector));
        assert!(wait
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        assert_eq!(narf_interrupts::dispatch::wakers_len(vector), 1);
    }
    assert_eq!(narf_interrupts::dispatch::wakers_len(vector), 0);
    narf_interrupts::vector::free(vector).unwrap();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_irq_wait_snapshot_precedes_draining_and_cancellation_cleans_waker
);

fn navi48_eop_counters_match_only_owned_vmid_pasid_me_pipe_queue() -> TestResult {
    let mut h = History::new();
    for ring in 0..=255u8 {
        let mut e = event(0);
        e.vector.ring = ring;
        // Payload is not a kernel queue identity; accept a zero doorbell.
        e.vector.data[0] = 0;
        h.push(e);
    }
    assert_eq!(h.kernel_eop, [2, 2]); // bit 7 is reserved, as in Linux.
    for case in 0..4 {
        let mut e = event(0);
        match case {
            0 => e.vector.client = 0x12,
            1 => e.vector.source = 180,
            2 => e.vector.vmid = 1,
            _ => e.vector.pasid = 1,
        }
        h.push(e);
    }
    while !h.pop().is_empty() {}
    assert_eq!(h.kernel_eop, [2, 2]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_eop_counters_match_only_owned_vmid_pasid_me_pipe_queue
);

fn navi48_eop_observation_rejects_partial_history_duplicates_faults_and_route_changes() -> TestResult
{
    let s = Sample {
        source: Source::Graphics,
        count: 5,
        cpu: 7,
        vector: Some(0x60),
    };
    assert_eq!(s.observed(6, Some(0x60), 8, false, 0), Ok(true));
    assert_eq!(s.observed(6, Some(0x60), 8, true, 0), Ok(false));
    assert_eq!(s.observed(6, Some(0x60), 7, false, 0), Ok(false));
    assert_eq!(s.observed(5, Some(0x60), 8, false, 0), Ok(false));
    assert_eq!(
        s.observed(7, Some(0x60), 8, false, 0),
        Err(ih::Error::Protocol)
    );
    assert_eq!(
        s.observed(6, Some(0x60), 8, false, 1),
        Err(ih::Error::Protocol)
    );
    assert_eq!(
        s.observed(6, Some(0x61), 8, false, 0),
        Err(ih::Error::Protocol)
    );
    assert_eq!(s.observed(6, None, 8, false, 0), Err(ih::Error::Protocol));
    assert_eq!(
        Sample { vector: None, ..s }.observed(6, None, 7, false, 0),
        Ok(true)
    );
    assert_eq!(
        Sample {
            count: u64::MAX,
            ..s
        }
        .observed(0, s.vector, 8, false, 0),
        Err(ih::Error::Invalid)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_eop_observation_rejects_partial_history_duplicates_faults_and_route_changes
);

fn navi48_worker_wakes_distinguish_msi_watchdog_and_polling() -> TestResult {
    let mut w = Wakes::default();
    w.record(Cause::Start, 3);
    w.record(Cause::Pending, 16);
    assert_eq!(w, Wakes::default());
    w.record(Cause::Irq, 2);
    w.record(Cause::Irq, 0);
    w.record(Cause::Watchdog, 0);
    w.record(Cause::Watchdog, 1);
    w.record(Cause::Poll, 0);
    assert_eq!(
        w,
        Wakes {
            irq: 2,
            irq_empty: 1,
            watchdog: 2,
            watchdog_found: 1,
            polls: 1,
        }
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_worker_wakes_distinguish_msi_watchdog_and_polling
);

fn navi48_sdma_traps_require_exact_instance_queue_vmid_pasid_and_source() -> TestResult {
    let mut h = History::new();
    for ring in 0..=255 {
        let mut e = event(0);
        e.vector.source = 49;
        e.vector.ring = ring;
        h.push(e);
    }
    assert_eq!(h.sdma0_traps, 1); // bit 7 is part of the SDMA instance.
    assert_eq!(h.kernel_eop, [0, 0]);
    for case in 0..5 {
        let mut e = event(0);
        e.vector.source = 49;
        match case {
            0 => e.vector.client = 0x12,
            1 => e.vector.source = 70, // user queue fence is not a kernel trap
            2 => e.vector.source = 48,
            3 => e.vector.vmid = 1,
            _ => e.vector.pasid = 1,
        }
        h.push(e);
    }
    while !h.pop().is_empty() {}
    assert_eq!(h.count(Source::Sdma0), 1);
    assert_eq!(h.count(Source::Graphics), 0);
    assert_eq!(h.count(Source::Compute), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_sdma_traps_require_exact_instance_queue_vmid_pasid_and_source
);

fn navi48_jpeg_trap_history_requires_exact_source_instance_and_kernel_context() -> TestResult {
    let mut h = History::new();
    for (client, source, vmid, pasid) in [
        (0x10, 154, 0, 0),
        (0x10, 119, 0, 0),
        (0x0e, 153, 0, 0),
        (0x10, 153, 1, 0),
        (0x10, 153, 0, 1),
        (0x10, 153, 0, 0),
    ] {
        let mut e = event(0);
        e.vector.client = client;
        e.vector.source = source;
        e.vector.vmid = vmid;
        e.vector.pasid = pasid;
        h.push(e);
    }
    while !h.pop().is_empty() {}
    assert_eq!(h.count(Source::Jpeg0), 1);
    assert_eq!(h.count(Source::Vcn0), 1);
    assert_eq!(h.count(Source::Sdma0), 0);
    assert_eq!(h.kernel_eop, [0; 2]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_jpeg_trap_history_requires_exact_source_instance_and_kernel_context
);

fn navi48_vcn_trap_history_requires_unified_source_and_kernel_context() -> TestResult {
    let mut h = History::new();
    for (client, source, vmid, pasid) in [
        (0x10, 114, 0, 0),
        (0x10, 120, 0, 0),
        (0x10, 153, 0, 0),
        (0x0e, 119, 0, 0),
        (0x10, 119, 1, 0),
        (0x10, 119, 0, 1),
        (0x10, 119, 0, 0),
    ] {
        let mut e = event(0);
        e.vector.client = client;
        e.vector.source = source;
        e.vector.vmid = vmid;
        e.vector.pasid = pasid;
        h.push(e);
    }
    while !h.pop().is_empty() {}
    assert_eq!(h.count(Source::Vcn0), 1);
    assert_eq!(h.count(Source::Sdma0), 0);
    assert_eq!(h.kernel_eop, [0; 2]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48-interrupts",
    navi48_vcn_trap_history_requires_unified_source_and_kernel_context
);
