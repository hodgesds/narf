// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate kernel-test smokes for `narf-abi`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"abi"`. Bodies are copied verbatim
//! from `verification/src/lib.rs` — only paths change
//! (`narf_abi::xxx` → `crate::xxx`).

extern crate alloc;

#[cfg(feature = "kernel-test")]
#[cfg(feature = "native-ring")]
mod authority_lifecycle {
    use super::*;
    use crate::{completion_channel, submission_channel, Completion, Dispatcher, Submission, Tag};
    use alloc::{sync::Arc, task::Wake};
    use core::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };

    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn owner(id: u64) -> narf_lib::tcb_arena::TcbArc<narf_scheduler::CallerAuthority> {
        let id = narf_scheduler::TaskId(id);
        let owner = narf_scheduler::prepare_user_authority(id);
        narf_scheduler::__set_task_active_domain_for_test(id, narf_lib::id::DomainId::USERSPACE_K);
        owner
    }

    fn smoke_abi_retirement_wakes_empty_submission_queue() -> TestResult {
        let owner = owner(0xfa02_0001);
        let (_producer, receiver) = submission_channel::<2>();
        let (completions, _consumer) = completion_channel::<2>();
        let mut dispatcher = Dispatcher::for_authority(receiver, completions, owner.clone(), None);
        let count = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut running = core::pin::pin!(dispatcher.run());
        if running.as_mut().poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("empty SQ did not wait");
        }
        owner.__retire_for_test();
        if count.0.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("retirement did not wake SQ waiter");
        }
        if running.as_mut().poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("retired dispatcher remained blocked");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "abi/authority",
        smoke_abi_retirement_wakes_empty_submission_queue
    );

    fn smoke_abi_exec_wakes_full_completion_queue() -> TestResult {
        let owner = owner(0xfa02_0002);
        let (mut producer, receiver) = submission_channel::<2>();
        let (mut completions, _consumer) = completion_channel::<2>();
        completions.try_send(Completion::ok(Tag::new(1))).unwrap();
        completions.try_send(Completion::ok(Tag::new(2))).unwrap();
        producer.try_send(Submission::noop(Tag::new(3))).unwrap();
        let mut dispatcher = Dispatcher::for_authority(receiver, completions, owner.clone(), None);
        let count = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut running = core::pin::pin!(dispatcher.run());
        if running.as_mut().poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("full CQ did not wait");
        }
        owner.__replace_image_for_test();
        if count.0.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("exec did not wake CQ waiter");
        }
        if running.as_mut().poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("old image dispatcher remained blocked");
        }
        owner.__retire_for_test();
        TestResult::Pass
    }
    kernel_test_in!("abi/authority", smoke_abi_exec_wakes_full_completion_queue);
}

#[cfg(feature = "native-ring")]
use core::future::Future;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Spawn a fixture owner task in the user domain (`USERSPACE_K`).
/// Fixture owners play the role of a submitting user task, so they
/// run on their own stack with `StackfulOptions::domain` stamped —
/// task-owned caller authority starts in `USERSPACE_K` for
/// them at spawn and the §8 step-5 leg passes. A plain `spawn`ed
/// owner would be recorded as `FRAME` and every submission would
/// complete `Forbidden`.
#[cfg(feature = "native-ring")]
fn spawn_owner<F>(f: F) -> narf_scheduler::TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    narf_scheduler::spawn_stackful_with_options(
        f,
        narf_scheduler::StackfulOptions {
            domain: narf_lib::id::DomainId::USERSPACE_K,
            ..Default::default()
        },
    )
}

// ── layout / wire-format pins ──────────────────────────────────────

fn smoke_abi_submission_layout() -> TestResult {
    // Wire-format pin. Spec §3 field order is op, flags, caps, tag,
    // inline; under `#[repr(C)]` the 16-aligned `CapSlot` forces an
    // 8-byte interior pad and an 8-byte tail pad, for 144 bytes total
    // at 16-byte alignment. The naive 4+4+64+8+48=128 undercounts both.
    use core::mem::{align_of, size_of};
    if size_of::<crate::Submission>() != 144 {
        return TestResult::Fail("Submission size drifted from 144");
    }
    if align_of::<crate::Submission>() != 16 {
        return TestResult::Fail("Submission alignment drifted from 16");
    }
    // Every OpCode discriminant must match the spec-pinned wire tag.
    // Adding a variant is fine; changing one of these is an ABI break.
    let opcode_pins: &[(crate::OpCode, u32)] = &[
        (crate::OpCode::Noop, 0x0000),
        (crate::OpCode::Cancel, 0x0001),
        (crate::OpCode::RingSend, 0x0002),
        (crate::OpCode::RingRecv, 0x0003),
        (crate::OpCode::Yield, 0x0004),
        (crate::OpCode::DomainEnter, 0x0005),
        (crate::OpCode::DomainExit, 0x0006),
        (crate::OpCode::CapTransfer, 0x0007),
    ];
    for &(op, wire) in opcode_pins {
        if op.as_u32() != wire {
            return TestResult::Fail("OpCode wire discriminant drifted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_submission_layout);

fn smoke_abi_completion_layout() -> TestResult {
    // Same pin for completions: 64 bytes, 8-byte aligned (status is u32
    // at offset 8, Rust inserts 4 bytes of tail padding before result).
    use core::mem::{align_of, size_of};
    if size_of::<crate::Completion>() != 64 {
        return TestResult::Fail("Completion size drifted from 64");
    }
    if align_of::<crate::Completion>() != 8 {
        return TestResult::Fail("Completion alignment drifted from 8");
    }
    let status_pins: &[(crate::NarfStatus, u32)] = &[
        (crate::NarfStatus::Ok, 0x0000),
        (crate::NarfStatus::Pending, 0x0001),
        (crate::NarfStatus::Cancelled, 0x0002),
        (crate::NarfStatus::CancelRequested, 0x0003),
        (crate::NarfStatus::CapRevoked, 0x0004),
        (crate::NarfStatus::InvalidOp, 0x0005),
        (crate::NarfStatus::Busy, 0x0006),
        (crate::NarfStatus::Closed, 0x0007),
        (crate::NarfStatus::Forbidden, 0x0008),
        (crate::NarfStatus::Unsupported, 0x0009),
    ];
    for &(st, wire) in status_pins {
        if st.as_u32() != wire {
            return TestResult::Fail("NarfStatus wire discriminant drifted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_completion_layout);

// ── ring round-trip / dispatcher ───────────────────────────────────

fn smoke_abi_ring_roundtrip() -> TestResult {
    // Submit a Submission through the submission ring, on the kernel
    // side turn it into a Completion, then verify the tag round-trips
    // through the completion ring. This proves the `narf_ipc` SPSC ring
    // happily carries the wire-layout-pinned `Submission`/`Completion`
    // types at their declared sizes (i.e. we haven't accidentally made
    // the payload an un-transferable type).
    use core::sync::atomic::{AtomicU64, Ordering};
    static RECEIVED_TAG: AtomicU64 = AtomicU64::new(0);

    RECEIVED_TAG.store(0, Ordering::Relaxed);
    narf_scheduler::__reset_queues_for_test();

    let (mut sq_tx, mut sq_rx) = crate::submission_channel::<4>();
    let (mut cq_tx, mut cq_rx) = crate::completion_channel::<4>();

    // Userland side: submit, await completion, stash the tag.
    narf_scheduler::spawn(async move {
        let sub = crate::Submission::noop(crate::Tag::new(0xDEADBEEF));
        let _ = sq_tx.send(sub).await;
        if let Ok(c) = cq_rx.recv().await {
            RECEIVED_TAG.store(c.tag, Ordering::Relaxed);
        }
    });

    // Kernel side: drain one submission, emit a matching completion.
    narf_scheduler::spawn(async move {
        if let Ok(sub) = sq_rx.recv().await {
            let c = crate::Completion::ok(sub.tag());
            let _ = cq_tx.send(c).await;
        }
    });

    narf_scheduler::run_until_empty();
    if RECEIVED_TAG.load(Ordering::Relaxed) == 0xDEADBEEF {
        TestResult::Pass
    } else {
        TestResult::Fail("submission→completion tag did not round-trip")
    }
}
kernel_test_in!("abi", smoke_abi_ring_roundtrip);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_roundtrip() -> TestResult {
    use crate::{
        completion_channel, submission_channel, Dispatcher, NarfStatus, OpCode, Submission, Tag,
    };
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();

    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    // 1. Spawn "Kernel" task: the dispatcher.
    narf_scheduler::spawn(async move {
        let mut dispatcher = Dispatcher::new(sq_rx, cq_tx);
        dispatcher.run().await;
    });

    // 2. Spawn "Userland" task: the producer.
    narf_scheduler::spawn(async move {
        // Op 1: Noop
        let tag1 = Tag::new(0x1111);
        sq_tx.send(Submission::noop(tag1)).await.unwrap();

        let c1 = cq_rx.recv().await.unwrap();
        if c1.tag() != tag1 || c1.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }

        // Op 2: Yield
        let tag2 = Tag::new(0x2222);
        let mut sub2 = Submission::noop(tag2);
        sub2.op = OpCode::Yield;
        sq_tx.send(sub2).await.unwrap();

        let c2 = cq_rx.recv().await.unwrap();
        if c2.tag() != tag2 || c2.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }

        OUTCOME.store(1, Ordering::Relaxed);

        // Signal termination by dropping SQ/CQ.
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();

    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("Noop failed or tag mismatch"),
        3 => TestResult::Fail("Yield failed or tag mismatch"),
        _ => TestResult::Fail("Dispatcher never completed roundtrip"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatcher_roundtrip);

// ── cancel protocol ────────────────────────────────────────────────

#[cfg(feature = "native-ring")]
fn smoke_abi_cancel_before_target_marks_cancelled() -> TestResult {
    // §3.1 protocol: a Cancel submitted *before* its target is drained
    // must complete the target with `Cancelled` (when CANCELLABLE is
    // set on the target). The cancel op itself always completes `Ok`.
    use crate::{
        completion_channel, submission_channel, Dispatcher, NarfStatus, Submission,
        SubmissionFlags, Tag,
    };
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let target = Tag::new(0x7777);
        let canceller = Tag::new(0xC001);

        // 1. Submit the cancel first — dispatcher records the target.
        sq_tx
            .send(Submission::cancel(canceller, target))
            .await
            .unwrap();
        let c1 = cq_rx.recv().await.unwrap();
        if c1.tag() != canceller || c1.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }

        // 2. Submit the target with CANCELLABLE — must come back Cancelled.
        let mut sub = Submission::noop(target);
        sub.flags = SubmissionFlags::CANCELLABLE;
        sq_tx.send(sub).await.unwrap();
        let c2 = cq_rx.recv().await.unwrap();
        if c2.tag() != target || c2.status != NarfStatus::Cancelled {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }

        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("cancel submission did not complete Ok"),
        3 => TestResult::Fail("cancellable target did not complete Cancelled"),
        _ => TestResult::Fail("cancel protocol round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_cancel_before_target_marks_cancelled);

#[cfg(feature = "native-ring")]
fn smoke_abi_cancel_non_cancellable_marks_request() -> TestResult {
    // §3.1: a target without CANCELLABLE completes with
    // `CancelRequested` so the caller knows the op ran to completion.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let target = Tag::new(0x8888);
        let canceller = Tag::new(0xC002);

        sq_tx
            .send(Submission::cancel(canceller, target))
            .await
            .unwrap();
        let _ = cq_rx.recv().await.unwrap();

        // No CANCELLABLE flag on the target.
        sq_tx.send(Submission::noop(target)).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.tag() != target || c.status != NarfStatus::CancelRequested {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }

        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("non-cancellable target did not surface CancelRequested"),
        _ => TestResult::Fail("dispatcher did not run the protocol"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_cancel_non_cancellable_marks_request);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_latency_accumulates() -> TestResult {
    // The Dispatcher wraps each dispatch_one in a FnTime::scope guard,
    // so after N successful submissions the public ABI_DISPATCH_LATENCY
    // accumulator reports at least N samples. Welford's mean must be
    // non-zero (the measured elapsed cycle-count per dispatch is
    // non-zero on any real timer source).
    use crate::{
        completion_channel, submission_channel, Dispatcher, Submission, Tag, ABI_DISPATCH_LATENCY,
    };
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    let before = ABI_DISPATCH_LATENCY.welford().count;

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        for i in 0..3 {
            sq_tx
                .send(Submission::noop(Tag::new(0xF00 + i)))
                .await
                .unwrap();
            let _ = cq_rx.recv().await.unwrap();
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    if OUTCOME.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("producer did not round-trip all three ops");
    }

    let w = ABI_DISPATCH_LATENCY.welford();
    if w.count < before + 3 {
        return TestResult::Fail("FnTime sample count did not grow by the number of dispatches");
    }
    if w.mean <= 0.0 {
        return TestResult::Fail("FnTime mean dispatch latency was non-positive");
    }
    // Histogram must have registered non-zero samples too.
    let hist = ABI_DISPATCH_LATENCY.histogram();
    if hist.count() < before + 3 {
        return TestResult::Fail("FnTime histogram missed samples");
    }
    TestResult::Pass
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_latency_accumulates);

#[cfg(feature = "native-ring")]
fn smoke_abi_linked_chain_cancels_forward() -> TestResult {
    // §3.1 "Linked submissions": cancelling any member of a LINKED
    // chain auto-cancels the rest of the chain. Here the producer
    // submits A (starts a chain), then B (LINKED, inherits A's chain),
    // then Cancel(A), then C (LINKED, still same chain). The chain
    // registry flagged chain_id when Cancel(A) ran; C must short-
    // circuit with Cancelled even though it was never named directly.
    use crate::{
        completion_channel, submission_channel, Dispatcher, NarfStatus, Submission,
        SubmissionFlags, Tag,
    };
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<8>();
    let (cq_tx, mut cq_rx) = completion_channel::<8>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let ta = Tag::new(0xA0);
        let tb = Tag::new(0xB0);
        let tc = Tag::new(0xC0);
        let tcan = Tag::new(0xCA);

        // A — fresh chain, CANCELLABLE. Runs to completion before the
        // cancel arrives (serial dispatch) → Ok.
        let mut a = Submission::noop(ta);
        a.flags = SubmissionFlags::CANCELLABLE;
        sq_tx.send(a).await.unwrap();

        // B — LINKED, CANCELLABLE. Part of A's chain.
        let mut b = Submission::noop(tb);
        b.flags = SubmissionFlags::CANCELLABLE | SubmissionFlags::LINKED;
        sq_tx.send(b).await.unwrap();

        // Cancel A. The Dispatcher marks A's chain_id pending.
        sq_tx.send(Submission::cancel(tcan, ta)).await.unwrap();

        // C — LINKED, CANCELLABLE. Must short-circuit with Cancelled.
        let mut c = Submission::noop(tc);
        c.flags = SubmissionFlags::CANCELLABLE | SubmissionFlags::LINKED;
        sq_tx.send(c).await.unwrap();

        // Drain: A (Ok), B (Ok — entered chain before cancel marked it),
        // cancel (Ok), C (Cancelled).
        let ca = cq_rx.recv().await.unwrap();
        if ca.tag() != ta || ca.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let cb = cq_rx.recv().await.unwrap();
        if cb.tag() != tb || cb.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        let ccan = cq_rx.recv().await.unwrap();
        if ccan.tag() != tcan || ccan.status != NarfStatus::Ok {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        let cc = cq_rx.recv().await.unwrap();
        if cc.tag() != tc || cc.status != NarfStatus::Cancelled {
            OUTCOME.store(5, Ordering::Relaxed);
            return;
        }

        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("A did not complete Ok"),
        3 => TestResult::Fail("B did not complete Ok (chain not yet cancelled when B dispatched)"),
        4 => TestResult::Fail("Cancel op did not complete Ok"),
        5 => TestResult::Fail("C was not auto-cancelled via its chain"),
        _ => TestResult::Fail("linked chain roundtrip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_linked_chain_cancels_forward);

#[cfg(feature = "native-ring")]
fn smoke_abi_cancel_stale_tag_is_noop() -> TestResult {
    // §3.1: the cancel op is non-blocking and always succeeds even
    // when the target tag never shows up. A subsequent unrelated
    // submission must not inherit the cancel.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let stale = Tag::new(0xDEAD);
        let other = Tag::new(0xAAAA);
        let canceller = Tag::new(0xC003);

        // Cancel a tag the producer will never submit.
        sq_tx
            .send(Submission::cancel(canceller, stale))
            .await
            .unwrap();
        let c1 = cq_rx.recv().await.unwrap();
        if c1.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }

        // Now submit an unrelated tag — must complete Ok.
        sq_tx.send(Submission::noop(other)).await.unwrap();
        let c2 = cq_rx.recv().await.unwrap();
        if c2.tag() != other || c2.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }

        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("cancel for a never-submitted tag did not return Ok"),
        3 => TestResult::Fail("unrelated tag inherited a stale cancel"),
        _ => TestResult::Fail("dispatcher never drained"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_cancel_stale_tag_is_noop);

// ── extended abi coverage ──────────────────────────────────────────
//
// Existing smokes pin layout + dispatcher round-trip + the cancel
// protocol. These close the remaining wire-stability and accessor
// surfaces: per-field offsets, every OpCode/NarfStatus discriminant,
// SubmissionFlags algebra, accessor invariants, and Dispatcher
// behaviour on more than one consecutive submission.

fn smoke_abi_submission_field_offsets() -> TestResult {
    // Per-field offset pin. The total size is checked above; this
    // catches a reorder that preserves total size but shifts a
    // single field — e.g. swapping `tag` and `inline` would keep
    // 144 bytes but break every wire consumer.
    use core::mem::offset_of;
    let pins: &[(usize, usize, &str)] = &[
        (offset_of!(crate::Submission, op), 0, "op"),
        (offset_of!(crate::Submission, flags), 4, "flags"),
        (offset_of!(crate::Submission, caps), 16, "caps"),
        (offset_of!(crate::Submission, tag), 80, "tag"),
        (offset_of!(crate::Submission, inline), 88, "inline"),
    ];
    for &(got, want, name) in pins {
        if got != want {
            // Box::leak gives the message a 'static lifetime.
            let msg = alloc::format!("Submission::{} offset {} (expected {})", name, got, want);
            let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
            return TestResult::Fail(s);
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_submission_field_offsets);

fn smoke_abi_completion_field_offsets() -> TestResult {
    // Completion layout: tag(0), status(8), result(16). Catches a
    // reorder of `result` ahead of `status` (would silently shift
    // every payload word).
    use core::mem::offset_of;
    let pins: &[(usize, usize, &str)] = &[
        (offset_of!(crate::Completion, tag), 0, "tag"),
        (offset_of!(crate::Completion, status), 8, "status"),
        (offset_of!(crate::Completion, result), 16, "result"),
    ];
    for &(got, want, name) in pins {
        if got != want {
            let msg = alloc::format!("Completion::{} offset {} (expected {})", name, got, want);
            let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
            return TestResult::Fail(s);
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_completion_field_offsets);

fn smoke_abi_opcode_full_wire_pins() -> TestResult {
    // Exhaustive enumeration of every OpCode variant's wire tag.
    // The existing layout smoke covers the first 7; this catches
    // drift in the file-op + power-management blocks the existing
    // pins skip.
    let pins: &[(crate::OpCode, u32, &str)] = &[
        (crate::OpCode::Noop, 0x0000, "Noop"),
        (crate::OpCode::Cancel, 0x0001, "Cancel"),
        (crate::OpCode::RingSend, 0x0002, "RingSend"),
        (crate::OpCode::RingRecv, 0x0003, "RingRecv"),
        (crate::OpCode::Yield, 0x0004, "Yield"),
        (crate::OpCode::DomainEnter, 0x0005, "DomainEnter"),
        (crate::OpCode::DomainExit, 0x0006, "DomainExit"),
        (crate::OpCode::CapTransfer, 0x0007, "CapTransfer"),
        (crate::OpCode::OpenFile, 0x0010, "OpenFile"),
        (crate::OpCode::Read, 0x0011, "Read"),
        (crate::OpCode::Write, 0x0012, "Write"),
        (crate::OpCode::Close, 0x0013, "Close"),
        (crate::OpCode::Mmap, 0x0014, "Mmap"),
        (crate::OpCode::Munmap, 0x0015, "Munmap"),
        (crate::OpCode::CpuTopology, 0x0020, "CpuTopology"),
        (crate::OpCode::CpuPerfState, 0x0021, "CpuPerfState"),
        (crate::OpCode::RaplEnergy, 0x0022, "RaplEnergy"),
        (
            crate::OpCode::CpuIdleLatencyHint,
            0x0030,
            "CpuIdleLatencyHint",
        ),
        (crate::OpCode::CpuIdleRelease, 0x0031, "CpuIdleRelease"),
        (crate::OpCode::CpuSetFreqRange, 0x0040, "CpuSetFreqRange"),
        (crate::OpCode::CpuSetEpp, 0x0041, "CpuSetEpp"),
        (crate::OpCode::CpuSetGovernor, 0x0042, "CpuSetGovernor"),
        (
            crate::OpCode::CpuSetEnergyBudget,
            0x0050,
            "CpuSetEnergyBudget",
        ),
        (
            crate::OpCode::CpuClearEnergyBudget,
            0x0051,
            "CpuClearEnergyBudget",
        ),
    ];
    for &(op, wire, name) in pins {
        if op.as_u32() != wire {
            let msg = alloc::format!(
                "OpCode::{} wire {:#x} (expected {:#x})",
                name,
                op.as_u32(),
                wire
            );
            let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
            return TestResult::Fail(s);
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_opcode_full_wire_pins);

fn smoke_abi_narfstatus_full_wire_pins() -> TestResult {
    // Existing smoke pins 0..7; this also covers Forbidden(0x8) and
    // Unsupported(0x9) so a future variant inserted before them
    // doesn't silently shift those.
    let pins: &[(crate::NarfStatus, u32, &str)] = &[
        (crate::NarfStatus::Ok, 0x0000, "Ok"),
        (crate::NarfStatus::Pending, 0x0001, "Pending"),
        (crate::NarfStatus::Cancelled, 0x0002, "Cancelled"),
        (
            crate::NarfStatus::CancelRequested,
            0x0003,
            "CancelRequested",
        ),
        (crate::NarfStatus::CapRevoked, 0x0004, "CapRevoked"),
        (crate::NarfStatus::InvalidOp, 0x0005, "InvalidOp"),
        (crate::NarfStatus::Busy, 0x0006, "Busy"),
        (crate::NarfStatus::Closed, 0x0007, "Closed"),
        (crate::NarfStatus::Forbidden, 0x0008, "Forbidden"),
        (crate::NarfStatus::Unsupported, 0x0009, "Unsupported"),
    ];
    for &(st, wire, name) in pins {
        if st.as_u32() != wire {
            let msg = alloc::format!(
                "NarfStatus::{} wire {:#x} (expected {:#x})",
                name,
                st.as_u32(),
                wire
            );
            let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
            return TestResult::Fail(s);
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_narfstatus_full_wire_pins);

fn smoke_abi_submission_flags_algebra() -> TestResult {
    // Bit-set algebra: NONE is empty, named flags are distinct
    // singletons, union/intersection/contains/BitOr/BitAnd round
    // through `bits()` correctly.
    use crate::SubmissionFlags;
    if SubmissionFlags::NONE.bits() != 0 {
        return TestResult::Fail("NONE.bits != 0");
    }
    if SubmissionFlags::CANCELLABLE.bits() != 1 {
        return TestResult::Fail("CANCELLABLE wire bit drifted");
    }
    if SubmissionFlags::LINKED.bits() != 2 {
        return TestResult::Fail("LINKED wire bit drifted");
    }
    if SubmissionFlags::DRAIN.bits() != 4 {
        return TestResult::Fail("DRAIN wire bit drifted");
    }
    let cl = SubmissionFlags::CANCELLABLE | SubmissionFlags::LINKED;
    if !cl.contains(SubmissionFlags::CANCELLABLE) || !cl.contains(SubmissionFlags::LINKED) {
        return TestResult::Fail("union didn't contain both bits");
    }
    if cl.contains(SubmissionFlags::DRAIN) {
        return TestResult::Fail("contains reported a bit that's NOT set");
    }
    if (cl & SubmissionFlags::CANCELLABLE).bits() != 1 {
        return TestResult::Fail("BitAnd didn't isolate CANCELLABLE");
    }
    let round_trip = SubmissionFlags::from_bits(cl.bits());
    if round_trip != cl {
        return TestResult::Fail("from_bits(bits) didn't round-trip");
    }
    // Unknown bits preserved verbatim by from_bits (per documented
    // contract; dispatcher validates, decoder doesn't).
    let unknown = SubmissionFlags::from_bits(0xFFFF_0000);
    if unknown.bits() != 0xFFFF_0000 {
        return TestResult::Fail("from_bits dropped unknown bits");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_submission_flags_algebra);

fn smoke_abi_submission_accessors() -> TestResult {
    // `Submission::noop(tag)` builds a Noop-tagged op; `.tag()`
    // round-trips the value. `Submission::cancel(tag, target)`
    // exposes the target via `cancel_target()`.
    use crate::{OpCode, Submission, SubmissionFlags, Tag};
    let s = Submission::noop(Tag::new(0xDEAD_BEEF));
    if s.tag() != Tag::new(0xDEAD_BEEF) {
        return TestResult::Fail("Submission::tag round-trip");
    }
    if s.op != OpCode::Noop {
        return TestResult::Fail("noop didn't set op to Noop");
    }
    if s.flags != SubmissionFlags::NONE {
        return TestResult::Fail("noop set unexpected flags");
    }
    let c = Submission::cancel(Tag::new(0x11), Tag::new(0x22));
    if c.tag() != Tag::new(0x11) {
        return TestResult::Fail("cancel tag accessor wrong");
    }
    if c.cancel_target() != Tag::new(0x22) {
        return TestResult::Fail("cancel_target accessor wrong");
    }
    if c.op != OpCode::Cancel {
        return TestResult::Fail("cancel didn't set op to Cancel");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_submission_accessors);

fn smoke_abi_completion_accessors() -> TestResult {
    // `Completion::ok(tag)` builds an Ok-status completion with empty
    // result. `Completion::with(tag, status, result)` carries them
    // verbatim. `.tag()` round-trips.
    use crate::{Completion, NarfStatus, Tag};
    let c = Completion::ok(Tag::new(0x4242));
    if c.tag() != Tag::new(0x4242) {
        return TestResult::Fail("Completion::tag round-trip");
    }
    if c.status != NarfStatus::Ok {
        return TestResult::Fail("ok didn't set status to Ok");
    }
    if c.result != [0; 6] {
        return TestResult::Fail("ok left non-zero result");
    }
    let res = [1u64, 2, 3, 4, 5, 6];
    let c2 = Completion::with(Tag::new(0x77), NarfStatus::Cancelled, res);
    if c2.result != res {
        return TestResult::Fail("with() didn't carry result verbatim");
    }
    if c2.status != NarfStatus::Cancelled {
        return TestResult::Fail("with() didn't carry status");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_completion_accessors);

fn smoke_abi_tag_round_trip_and_default() -> TestResult {
    // Tag is `pub struct Tag(pub u64)`; constructor + accessor must
    // round-trip; Default produces Tag(0).
    use crate::Tag;
    let t = Tag::new(0xFEED_FACE_DEAD_BEEF);
    if t.raw() != 0xFEED_FACE_DEAD_BEEF {
        return TestResult::Fail("Tag::raw didn't round-trip");
    }
    if Tag::default() != Tag::new(0) {
        return TestResult::Fail("Tag::default != Tag(0)");
    }
    if Tag::new(1) == Tag::new(2) {
        return TestResult::Fail("distinct tags compared equal");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_tag_round_trip_and_default);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_handles_multiple_back_to_back() -> TestResult {
    // The existing dispatcher smoke runs two submissions. This one
    // runs eight in a row and asserts strict in-order completion.
    // Catches a regression where the dispatcher accidentally pumps
    // submissions concurrently and surfaces completions out of order.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<8>();
    let (cq_tx, mut cq_rx) = completion_channel::<8>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        for i in 0u64..8 {
            sq_tx
                .send(Submission::noop(Tag::new(0x1000 + i)))
                .await
                .unwrap();
        }
        for i in 0u64..8 {
            let c = cq_rx.recv().await.unwrap();
            if c.tag() != Tag::new(0x1000 + i) {
                OUTCOME.store(2, Ordering::Relaxed);
                return;
            }
            if c.status != NarfStatus::Ok {
                OUTCOME.store(3, Ordering::Relaxed);
                return;
            }
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("completion ordering broken"),
        3 => TestResult::Fail("completion status not Ok"),
        _ => TestResult::Fail("dispatcher never finished 8 ops"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatcher_handles_multiple_back_to_back);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_invalid_opcode_surfaces_invalid_op() -> TestResult {
    // A submission with an OpCode the dispatcher doesn't recognise
    // (e.g. RingSend without a wired ring) must complete with
    // `InvalidOp`, not silently disappear. Pick `RingSend` since
    // the bare Dispatcher under test has no ring registered.
    use crate::{
        completion_channel, submission_channel, Dispatcher, NarfStatus, OpCode, Submission, Tag,
    };
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<2>();
    let (cq_tx, mut cq_rx) = completion_channel::<2>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let tag = Tag::new(0xBADF00D);
        let mut s = Submission::noop(tag);
        s.op = OpCode::RingSend;
        sq_tx.send(s).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.tag() != tag {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        // The bare Dispatcher returns InvalidOp for any op it doesn't
        // explicitly handle (Noop / Yield / Cancel). RingSend isn't
        // wired so it falls into the catch-all.
        if c.status != NarfStatus::InvalidOp {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("completion tag mismatch"),
        3 => TestResult::Fail("unhandled OpCode didn't surface InvalidOp"),
        _ => TestResult::Fail("dispatcher never drained"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!(
    "abi",
    smoke_abi_dispatcher_invalid_opcode_surfaces_invalid_op
);

fn smoke_abi_submission_inline_words_constant() -> TestResult {
    // The INLINE_WORDS and CAP_SLOTS constants are part of the public
    // ABI; bumping them is a wire-format break.
    if crate::Submission::INLINE_WORDS != 6 {
        return TestResult::Fail("INLINE_WORDS drifted from 6");
    }
    if crate::Submission::CAP_SLOTS != 4 {
        return TestResult::Fail("CAP_SLOTS drifted from 4");
    }
    if crate::Completion::RESULT_WORDS != 6 {
        return TestResult::Fail("RESULT_WORDS drifted from 6");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_submission_inline_words_constant);

// ── deep abi: FileOpKind / CpuOpKind wire pins ───────────────────

fn smoke_abi_file_op_kind_wire_pins() -> TestResult {
    use crate::FileOpKind;
    // Closed enum — these are abi-internal io_uring-bridge tags, not
    // syscall numbers (those are per-arch now; the kernel-side
    // bridge translates). Pin the wire values so a careless edit to
    // `FileOpKind` would break this test before silently breaking
    // the bridge.
    let pairs = [
        (FileOpKind::Open, 110u8),
        (FileOpKind::Read, 111),
        (FileOpKind::Write, 112),
        (FileOpKind::Close, 113),
        (FileOpKind::Mmap, 120),
        (FileOpKind::Munmap, 121),
    ];
    for (k, want) in pairs {
        if k as u8 != want {
            return TestResult::Fail("FileOpKind wire value drifted");
        }
    }
    // Pairwise distinct.
    let all = [
        FileOpKind::Open,
        FileOpKind::Read,
        FileOpKind::Write,
        FileOpKind::Close,
        FileOpKind::Mmap,
        FileOpKind::Munmap,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("FileOpKind collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_file_op_kind_wire_pins);

fn smoke_abi_cpu_op_kind_wire_pins() -> TestResult {
    use crate::CpuOpKind;
    let pairs = [
        (CpuOpKind::Topology, 0x20u8),
        (CpuOpKind::PerfState, 0x21),
        (CpuOpKind::RaplEnergy, 0x22),
        (CpuOpKind::LatencyHint, 0x30),
        (CpuOpKind::LatencyRelease, 0x31),
        (CpuOpKind::SetFreqRange, 0x40),
        (CpuOpKind::SetEpp, 0x41),
        (CpuOpKind::SetGovernor, 0x42),
        (CpuOpKind::SetEnergyBudget, 0x50),
        (CpuOpKind::ClearEnergyBudget, 0x51),
    ];
    for (k, want) in pairs {
        if k as u8 != want {
            return TestResult::Fail("CpuOpKind wire value drifted");
        }
    }
    let all = [
        CpuOpKind::Topology,
        CpuOpKind::PerfState,
        CpuOpKind::RaplEnergy,
        CpuOpKind::LatencyHint,
        CpuOpKind::LatencyRelease,
        CpuOpKind::SetFreqRange,
        CpuOpKind::SetEpp,
        CpuOpKind::SetGovernor,
        CpuOpKind::SetEnergyBudget,
        CpuOpKind::ClearEnergyBudget,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("CpuOpKind collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_cpu_op_kind_wire_pins);

fn smoke_abi_file_op_return_default_is_ok_zero() -> TestResult {
    use crate::FileOpReturn;
    let r = FileOpReturn::default();
    // status=0 mirrors NarfStatus::Ok; value=0.
    if r.status != 0 || r.value != 0 {
        return TestResult::Fail("FileOpReturn default not (0, 0)");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_file_op_return_default_is_ok_zero);

fn smoke_abi_cpu_op_args_default_is_all_zero() -> TestResult {
    use crate::{CpuOpArgs, CpuOpReturn};
    let a = CpuOpArgs::default();
    if a.a0 != 0 || a.a1 != 0 || a.a2 != 0 || a.a3 != 0 || a.a4 != 0 || a.a5 != 0 {
        return TestResult::Fail("CpuOpArgs default has non-zero slot");
    }
    let r = CpuOpReturn::default();
    if r.status != 0 || r.result.iter().any(|&v| v != 0) {
        return TestResult::Fail("CpuOpReturn default has non-zero field");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_cpu_op_args_default_is_all_zero);

// ── mid-op cooperative cancellation ────────────────────────────────
//
// Spec §3.1: a long-running op polls a per-inflight CancelToken
// between meaningful steps and unwinds with `Cancelled` (when
// CANCELLABLE) or `CancelRequested` (otherwise) if the flag is
// set. These smokes pin the `CancelToken` / `CancelCtx` surface
// and the dispatcher's mid-op cancel path through the bridges.

fn smoke_abi_cancel_token_basic_flag() -> TestResult {
    use crate::{CancelToken, Tag};
    let t = CancelToken::new(Tag::new(0x99));
    if t.tag() != Tag::new(0x99) {
        return TestResult::Fail("CancelToken::tag round-trip");
    }
    if t.is_requested() {
        return TestResult::Fail("freshly-created token already requested");
    }
    t.request();
    if !t.is_requested() {
        return TestResult::Fail("request() did not set flag");
    }
    // Idempotent.
    t.request();
    if !t.is_requested() {
        return TestResult::Fail("second request() cleared flag");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_cancel_token_basic_flag);

fn smoke_abi_cancel_ctx_detached_never_requests() -> TestResult {
    // Detached contexts (slow-path bridge callers) must never
    // surface a cancel request — they have no inflight registration.
    use crate::CancelCtx;
    let cx = CancelCtx::detached();
    if cx.is_cancel_requested() {
        return TestResult::Fail("detached ctx reported cancel request");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_cancel_ctx_detached_never_requests);

fn smoke_abi_cancel_ctx_from_token_observes_flag() -> TestResult {
    use crate::{CancelCtx, CancelToken, Tag};
    let t = CancelToken::new(Tag::new(0x1));
    let cx = CancelCtx::from_token(&t);
    if cx.is_cancel_requested() {
        return TestResult::Fail("ctx surfaced cancel before token requested");
    }
    t.request();
    if !cx.is_cancel_requested() {
        return TestResult::Fail("ctx did not observe token flip");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_cancel_ctx_from_token_observes_flag);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_inflight_cancel_during_bridge() -> TestResult {
    // Install a file-op bridge that flips a parallel cancel via the
    // dispatcher's `request_inflight_cancel` hook from inside itself
    // — simulating a mid-op cancel landing while the bridge runs.
    // The bridge then polls `cx.is_cancel_requested()` and returns
    // status=2 so the dispatcher converts the outcome per CANCELLABLE.
    use crate::{
        completion_channel, install_file_op_bridge, submission_channel, CancelCtx, Dispatcher,
        FileOpArgs, FileOpKind, FileOpReturn, NarfStatus, OpCode, Submission, SubmissionFlags, Tag,
    };
    use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

    // The bridge cooperates with the test by flipping the cancel
    // token via a side-channel: the test stashes a raw pointer to
    // the dispatcher under DISPATCHER_PTR; the bridge calls
    // `request_inflight_cancel` against it before polling.
    static DISPATCHER_PTR: AtomicU64 = AtomicU64::new(0);
    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static CALLED: AtomicU8 = AtomicU8::new(0);

    fn bridge(
        _subject: Option<crate::DispatchContext<'_>>,
        _k: FileOpKind,
        args: &FileOpArgs,
        cx: &CancelCtx<'_>,
    ) -> FileOpReturn {
        CALLED.fetch_add(1, Ordering::Relaxed);
        // Simulate "midway through a multi-step op": flip the cancel
        // via the dispatcher hook, then poll between meaningful steps.
        let raw = DISPATCHER_PTR.load(Ordering::Relaxed);
        if raw != 0 {
            // SAFETY: `raw` is the address of the leaked `Box<Dispatcher<4>>`
            // stored into DISPATCHER_PTR after construction; the box is
            // `Box::leak`ed so it lives for the rest of the test, hence the
            // pointer stays valid and properly aligned. The bridge runs on the
            // dispatcher's own task while it is blocked inside `dispatch_one`,
            // so this shared `&` does not alias any concurrent `&mut`, and
            // `request_inflight_cancel` only touches the spinlock-guarded
            // cancel state.
            // SAFETY: Valid memory or trusted environment
            let d = unsafe { &*(raw as *const Dispatcher<4>) };
            d.request_inflight_cancel(Tag::new(args.a0));
        }
        if cx.is_cancel_requested() {
            return FileOpReturn {
                status: 2,
                value: 0,
            };
        }
        FileOpReturn {
            status: 0,
            value: 0,
        }
    }

    DISPATCHER_PTR.store(0, Ordering::Relaxed);
    OUTCOME.store(0, Ordering::Relaxed);
    CALLED.store(0, Ordering::Relaxed);

    install_file_op_bridge(bridge);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    // Heap-allocate the dispatcher so the bridge can find it via a
    // raw pointer that outlives the borrow checker's view.
    let dispatcher: alloc::boxed::Box<Dispatcher<4>> =
        alloc::boxed::Box::new(Dispatcher::new(sq_rx, cq_tx));
    DISPATCHER_PTR.store(
        dispatcher.as_ref() as *const Dispatcher<4> as u64,
        Ordering::Relaxed,
    );
    // SAFETY: the dispatcher outlives the spawned task because it
    // lives in a `Box` we leak below.
    let dispatcher_addr = alloc::boxed::Box::leak(dispatcher) as *mut Dispatcher<4> as usize as u64;

    narf_scheduler::spawn(async move {
        // SAFETY: leaked above; only one mutable user.
        let d = unsafe { &mut *(dispatcher_addr as *mut Dispatcher<4>) };
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let target = Tag::new(0xABCD);
        let mut sub = Submission::noop(target);
        sub.op = OpCode::OpenFile;
        sub.flags = SubmissionFlags::CANCELLABLE;
        sub.inline[0] = target.raw(); // the bridge uses this to find its own tag
        sq_tx.send(sub).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.tag() != target {
            OUTCOME.store(2, Ordering::Relaxed);
        } else if c.status != NarfStatus::Cancelled {
            OUTCOME.store(3, Ordering::Relaxed);
        } else {
            OUTCOME.store(1, Ordering::Relaxed);
        }
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    if CALLED.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("bridge never invoked");
    }
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("completion tag mismatch"),
        3 => TestResult::Fail("mid-op cancel did not surface Cancelled"),
        _ => TestResult::Fail("producer did not drain a completion"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatcher_inflight_cancel_during_bridge);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatcher_inflight_cancel_non_cancellable_marks_request() -> TestResult {
    // Mid-op cancel against a non-CANCELLABLE submission must surface
    // `CancelRequested` per spec §3.1.
    use crate::{
        completion_channel, install_file_op_bridge, submission_channel, CancelCtx, Dispatcher,
        FileOpArgs, FileOpKind, FileOpReturn, NarfStatus, OpCode, Submission, Tag,
    };
    use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

    static DISPATCHER_PTR: AtomicU64 = AtomicU64::new(0);
    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    fn bridge(
        _subject: Option<crate::DispatchContext<'_>>,
        _k: FileOpKind,
        args: &FileOpArgs,
        cx: &CancelCtx<'_>,
    ) -> FileOpReturn {
        let raw = DISPATCHER_PTR.load(Ordering::Relaxed);
        if raw != 0 {
            // SAFETY: `raw` is the address of the leaked `Box<Dispatcher<4>>`
            // stored into DISPATCHER_PTR after construction; the box is
            // `Box::leak`ed so it lives for the rest of the test, hence the
            // pointer stays valid and properly aligned. The bridge runs on the
            // dispatcher's own task while it is blocked inside `dispatch_one`,
            // so this shared `&` does not alias any concurrent `&mut`, and
            // `request_inflight_cancel` only touches the spinlock-guarded
            // cancel state.
            // SAFETY: Valid memory or trusted environment
            let d = unsafe { &*(raw as *const Dispatcher<4>) };
            d.request_inflight_cancel(Tag::new(args.a0));
        }
        if cx.is_cancel_requested() {
            return FileOpReturn {
                status: 2,
                value: 0,
            };
        }
        FileOpReturn {
            status: 0,
            value: 0,
        }
    }

    DISPATCHER_PTR.store(0, Ordering::Relaxed);
    OUTCOME.store(0, Ordering::Relaxed);
    install_file_op_bridge(bridge);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();
    let dispatcher: alloc::boxed::Box<Dispatcher<4>> =
        alloc::boxed::Box::new(Dispatcher::new(sq_rx, cq_tx));
    DISPATCHER_PTR.store(
        dispatcher.as_ref() as *const Dispatcher<4> as u64,
        Ordering::Relaxed,
    );
    let dispatcher_addr = alloc::boxed::Box::leak(dispatcher) as *mut Dispatcher<4> as usize as u64;

    narf_scheduler::spawn(async move {
        // SAFETY: `dispatcher_addr` is the address of the `Box::leak`ed
        // dispatcher, so it is valid and aligned for the whole test. This
        // spawned task is the sole owner that calls `run`, so the `&mut`
        // is unique; the bridge only ever takes shared `&` references via
        // DISPATCHER_PTR while this task is parked inside `dispatch_one`.
        // SAFETY: Valid memory or trusted environment
        let d = unsafe { &mut *(dispatcher_addr as *mut Dispatcher<4>) };
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let target = Tag::new(0xCAFE);
        let mut sub = Submission::noop(target);
        sub.op = OpCode::OpenFile;
        // No CANCELLABLE — bridge still observes cancel but the
        // dispatcher must yield `CancelRequested`.
        sub.inline[0] = target.raw();
        sq_tx.send(sub).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.tag() != target {
            OUTCOME.store(2, Ordering::Relaxed);
        } else if c.status != NarfStatus::CancelRequested {
            OUTCOME.store(3, Ordering::Relaxed);
        } else {
            OUTCOME.store(1, Ordering::Relaxed);
        }
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("completion tag mismatch"),
        3 => TestResult::Fail("non-CANCELLABLE mid-op cancel didn't yield CancelRequested"),
        _ => TestResult::Fail("producer never saw a completion"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!(
    "abi",
    smoke_abi_dispatcher_inflight_cancel_non_cancellable_marks_request
);

#[cfg(feature = "native-ring")]
fn smoke_abi_cancel_after_target_completes_is_noop() -> TestResult {
    // Cancel arriving *after* its target already completed must be a
    // benign no-op: the cancel op completes Ok; no later submission
    // inherits the cancel.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let target = Tag::new(0x55);
        // First submit + drain the target — it completes Ok.
        sq_tx.send(Submission::noop(target)).await.unwrap();
        let c1 = cq_rx.recv().await.unwrap();
        if c1.tag() != target || c1.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        // Now cancel a tag that already drained. Spec §3.1: cancel is
        // non-blocking and "always succeeds (Ok)".
        sq_tx
            .send(Submission::cancel(Tag::new(0xC0), target))
            .await
            .unwrap();
        let c2 = cq_rx.recv().await.unwrap();
        if c2.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        // A subsequent unrelated submission must complete Ok.
        let other = Tag::new(0x66);
        sq_tx.send(Submission::noop(other)).await.unwrap();
        let c3 = cq_rx.recv().await.unwrap();
        if c3.tag() != other || c3.status != NarfStatus::Ok {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("initial target did not complete Ok"),
        3 => TestResult::Fail("cancel after completion did not return Ok"),
        4 => TestResult::Fail("post-cancel unrelated submission was tainted"),
        _ => TestResult::Fail("dispatcher round-trip aborted"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_cancel_after_target_completes_is_noop);

#[cfg(feature = "native-ring")]
fn smoke_abi_request_inflight_cancel_miss_returns_false() -> TestResult {
    // The diagnostic hook returns false when no inflight token
    // matches — i.e. a cancel for a never-submitted tag against a
    // fresh dispatcher.
    use crate::{completion_channel, submission_channel, Dispatcher, Tag};
    let (_sq_tx, sq_rx) = submission_channel::<2>();
    let (cq_tx, _cq_rx) = completion_channel::<2>();
    let d = Dispatcher::new(sq_rx, cq_tx);
    if d.request_inflight_cancel(Tag::new(0xDEAD)) {
        return TestResult::Fail("hook reported a hit on a tag never submitted");
    }
    TestResult::Pass
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_request_inflight_cancel_miss_returns_false);

// ── per-task cap-table dispatch (#1363 wiring) ──────────────────────
//
// Fixtures are built from the specification, not the implementation:
// presented slots carry the task-local position in `index` with the
// cap's own generation/rights/type_tag (capabilities/ §8 step 2);
// spawn populates the six-cap bootstrap set at slots 0..6, so
// the test body's installs land at deterministic positions 6, 7
// because it installs them in that order before any task runs.
// No fixture reads a value back out of the table it is testing
// and feeds it in as the expectation.

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_validates_caps_against_owner_table() -> TestResult {
    // The §8 gate: a bound dispatcher resolves every presented cap
    // against the submitting task's OWN table before the op runs.
    // Own valid cap -> Ok; forged type tag -> Forbidden; empty
    // position -> CapRevoked; no caps presented -> Ok.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_capabilities::{Cap, CapKind, CapSlot, CapType, Grant, Read};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    // Bootstrap the caps in the test body: spawn already populated
    // slots 0..6, so positions are deterministic (grant -> 6,
    // read -> 7) because installs happen in this order before any
    // task runs.
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    let g = grant.slot();
    let r = read.slot();
    let grant_presented = CapSlot::new(g.generation, 6, g.rights, g.type_tag);
    let read_presented = CapSlot::new(r.generation, 7, r.rights, r.type_tag);
    let forged = CapSlot::new(g.generation, 6, g.rights, CapKind::Domain as u32);
    let empty_pos = CapSlot::new(g.generation, 9, g.rights, g.type_tag);

    let owner = spawn_owner(async move {
        // 1. Own valid cap.
        let mut s1 = Submission::noop(Tag::new(0xC001));
        s1.caps[0] = grant_presented;
        sq_tx.send(s1).await.unwrap();
        let c1 = cq_rx.recv().await.unwrap();
        if c1.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        // 2. Forged type tag at a live position.
        let mut s2 = Submission::noop(Tag::new(0xC002));
        s2.caps[0] = forged;
        sq_tx.send(s2).await.unwrap();
        let c2 = cq_rx.recv().await.unwrap();
        if c2.status != NarfStatus::Forbidden {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        // 3. Empty position in the table.
        let mut s3 = Submission::noop(Tag::new(0xC003));
        s3.caps[0] = empty_pos;
        sq_tx.send(s3).await.unwrap();
        let c3 = cq_rx.recv().await.unwrap();
        if c3.status != NarfStatus::CapRevoked {
            OUTCOME.store(4, Ordering::Relaxed);
            return;
        }
        // 4. No caps presented at all.
        let s4 = Submission::noop(Tag::new(0xC004));
        sq_tx.send(s4).await.unwrap();
        let c4 = cq_rx.recv().await.unwrap();
        if c4.status != NarfStatus::Ok {
            OUTCOME.store(5, Ordering::Relaxed);
            return;
        }
        // 5. A second, different cap from the same table (read at 7).
        let mut s5 = Submission::noop(Tag::new(0xC005));
        s5.caps[0] = read_presented;
        sq_tx.send(s5).await.unwrap();
        let c5 = cq_rx.recv().await.unwrap();
        if c5.status != NarfStatus::Ok {
            OUTCOME.store(6, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });
    // Install into the owner's table before anything runs.
    narf_scheduler::install_task_bootstrap_cap(owner, &grant).unwrap();
    narf_scheduler::install_task_bootstrap_cap(owner, &read).unwrap();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx, cq_tx, owner);
        d.run().await;
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("own valid cap did not complete Ok"),
        3 => TestResult::Fail("forged type tag did not complete Forbidden"),
        4 => TestResult::Fail("empty-position cap did not complete CapRevoked"),
        5 => TestResult::Fail("cap-less submission did not complete Ok"),
        6 => TestResult::Fail("second own cap did not complete Ok"),
        _ => TestResult::Fail("cap-gate round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_validates_caps_against_owner_table);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_cross_task_caps_fail() -> TestResult {
    // A wire slot copied across tasks resolves only against the
    // submitter's own table: B presenting A's bytes hits B's OWN
    // entry at that position (wrong type -> Forbidden), never A's
    // object. A's own presentation still works (control).
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_capabilities::{Cap, CapKind, CapSlot, CapType, Grant, Read};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    struct OtherObj;
    impl CapType for OtherObj {
        const KIND: CapKind = CapKind::Domain;
    }

    // One outcome per producer: a shared atomic would let one side's
    // success overwrite the other's failure code.
    static OUTCOME_A: AtomicU8 = AtomicU8::new(0);
    static OUTCOME_B: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();

    // A's caps (Endpoint kind) and B's own cap (Domain kind).
    let grant_a: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read_a: Cap<TestObj, Read> = grant_a.derive().unwrap();
    let ga = grant_a.slot();
    let a_presented = CapSlot::new(ga.generation, 6, ga.rights, ga.type_tag);
    let cap_b: Cap<OtherObj, Read> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");

    // A's ring: control — A presents its own cap, expects Ok.
    let (mut sq_a, sq_rx_a) = submission_channel::<4>();
    let (cq_a, mut cq_rx_a) = completion_channel::<4>();
    let id_a = spawn_owner(async move {
        let mut s = Submission::noop(Tag::new(0xA001));
        s.caps[0] = a_presented;
        sq_a.send(s).await.unwrap();
        let c = cq_rx_a.recv().await.unwrap();
        if c.status != NarfStatus::Ok {
            OUTCOME_A.store(2, Ordering::Relaxed);
            return;
        }
        OUTCOME_A.store(1, Ordering::Relaxed);
        core::mem::drop(sq_a);
        core::mem::drop(cq_rx_a);
    });
    narf_scheduler::install_task_bootstrap_cap(id_a, &grant_a).unwrap();
    narf_scheduler::install_task_bootstrap_cap(id_a, &read_a).unwrap();
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx_a, cq_a, id_a);
        d.run().await;
    });

    // B's ring: B presents A's bytes (position 6 in B's table holds
    // B's Domain cap, after B's bootstrap slots 0..6) -> Forbidden;
    // then an empty position -> Revoked.
    let (mut sq_b, sq_rx_b) = submission_channel::<4>();
    let (cq_b, mut cq_rx_b) = completion_channel::<4>();
    let id_b = spawn_owner(async move {
        let mut s1 = Submission::noop(Tag::new(0xB001));
        s1.caps[0] = a_presented;
        sq_b.send(s1).await.unwrap();
        let c1 = cq_rx_b.recv().await.unwrap();
        if c1.status != NarfStatus::Forbidden {
            OUTCOME_B.store(3, Ordering::Relaxed);
            return;
        }
        let mut s2 = Submission::noop(Tag::new(0xB002));
        s2.caps[0] = CapSlot::new(ga.generation, 9, ga.rights, ga.type_tag);
        sq_b.send(s2).await.unwrap();
        let c2 = cq_rx_b.recv().await.unwrap();
        if c2.status != NarfStatus::CapRevoked {
            OUTCOME_B.store(4, Ordering::Relaxed);
            return;
        }
        OUTCOME_B.store(1, Ordering::Relaxed);
        core::mem::drop(sq_b);
        core::mem::drop(cq_rx_b);
    });
    narf_scheduler::install_task_bootstrap_cap(id_b, &cap_b).unwrap();
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx_b, cq_b, id_b);
        d.run().await;
    });

    narf_scheduler::run_until_empty();
    if OUTCOME_A.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("owner's own cap did not complete Ok");
    }
    match OUTCOME_B.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        3 => TestResult::Fail("copied cross-task slot did not complete Forbidden"),
        4 => TestResult::Fail("empty-position slot did not complete CapRevoked"),
        _ => TestResult::Fail("cross-task round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_cross_task_caps_fail);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_unbound_rejects_presented_caps() -> TestResult {
    // The un-wired fallback fails closed: a legacy unbound
    // dispatcher has no table, so any presented cap is Forbidden,
    // while cap-less submissions still dispatch.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_capabilities::CapSlot;

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::new(sq_rx, cq_tx);
        d.run().await;
    });

    narf_scheduler::spawn(async move {
        let mut s1 = Submission::noop(Tag::new(0xD001));
        s1.caps[0] = CapSlot::new(1, 0, 1, 0x0042);
        sq_tx.send(s1).await.unwrap();
        let c1 = cq_rx.recv().await.unwrap();
        if c1.status != NarfStatus::Forbidden {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        let s2 = Submission::noop(Tag::new(0xD002));
        sq_tx.send(s2).await.unwrap();
        let c2 = cq_rx.recv().await.unwrap();
        if c2.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("unbound dispatcher accepted a presented cap"),
        3 => TestResult::Fail("unbound dispatcher rejected a cap-less submission"),
        _ => TestResult::Fail("unbound round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_unbound_rejects_presented_caps);

#[cfg(feature = "native-ring")]
fn smoke_abi_cap_transfer_end_to_end() -> TestResult {
    // §9.1 through the ABI: A transfers a Read cap to B with
    // `OpCode::CapTransfer`; B then spends the received slot through
    // its own bound dispatcher. A non-Grant transfer refuses first.
    use crate::{
        completion_channel, submission_channel, Dispatcher, NarfStatus, OpCode, Submission, Tag,
    };
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
    use narf_capabilities::{Cap, CapKind, CapSlot, CapType, Grant, Read};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    static OUTCOME: AtomicU8 = AtomicU8::new(0);
    static TRANSFERRED_SLOT: AtomicU64 = AtomicU64::new(0);
    static TRANSFERRED_READY: AtomicBool = AtomicBool::new(false);

    narf_scheduler::__reset_queues_for_test();

    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    let g = grant.slot();
    let r = read.slot();
    let grant_presented = CapSlot::new(g.generation, 6, g.rights, g.type_tag);
    let read_presented = CapSlot::new(r.generation, 7, r.rights, r.type_tag);

    // Receiver first: A needs B's id for the transfer.
    let (mut sq_b, sq_rx_b) = submission_channel::<4>();
    let (cq_b, mut cq_rx_b) = completion_channel::<4>();
    let read_slot = r;
    let id_b = spawn_owner(async move {
        // Bounded wait: if A never lands the transfer (e.g. its
        // negative case failed first), give up instead of spinning
        // `run_until_empty` forever — a spinning task never parks,
        // so the executor would never halt.
        let mut landed = false;
        for _ in 0..10_000 {
            if TRANSFERRED_READY.load(Ordering::Acquire) {
                landed = true;
                break;
            }
            narf_scheduler::yield_now().await;
        }
        if !landed {
            OUTCOME.store(6, Ordering::Relaxed);
            core::mem::drop(sq_b);
            core::mem::drop(cq_rx_b);
            return;
        }
        let at = TRANSFERRED_SLOT.load(Ordering::Acquire);
        let mut s = Submission::noop(Tag::new(0xE002));
        s.caps[0] = CapSlot::new(
            read_slot.generation,
            at as u32,
            read_slot.rights,
            read_slot.type_tag,
        );
        sq_b.send(s).await.unwrap();
        let c = cq_rx_b.recv().await.unwrap();
        if c.status != NarfStatus::Ok {
            OUTCOME.store(4, Ordering::Relaxed);
            core::mem::drop(sq_b);
            core::mem::drop(cq_rx_b);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_b);
        core::mem::drop(cq_rx_b);
    });
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx_b, cq_b, id_b);
        d.run().await;
    });

    // Sender: non-Grant transfer refuses, then the real one lands.
    let (mut sq_a, sq_rx_a) = submission_channel::<4>();
    let (cq_a, mut cq_rx_a) = completion_channel::<4>();
    let target_b = id_b.0;
    let id_a = spawn_owner(async move {
        // 1. Non-Grant cap as the grant: Forbidden.
        let mut bad = Submission::noop(Tag::new(0xE000));
        bad.op = OpCode::CapTransfer;
        bad.caps[0] = read_presented;
        bad.caps[1] = read_presented;
        bad.inline[0] = target_b;
        sq_a.send(bad).await.unwrap();
        let cbad = cq_rx_a.recv().await.unwrap();
        if cbad.status != NarfStatus::Forbidden {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        // 2. Real transfer.
        let mut good = Submission::noop(Tag::new(0xE001));
        good.op = OpCode::CapTransfer;
        good.caps[0] = grant_presented;
        good.caps[1] = read_presented;
        good.inline[0] = target_b;
        sq_a.send(good).await.unwrap();
        let cgood = cq_rx_a.recv().await.unwrap();
        if cgood.status != NarfStatus::Ok {
            OUTCOME.store(3, Ordering::Relaxed);
            return;
        }
        if cgood.result[0] < 16 {
            OUTCOME.store(5, Ordering::Relaxed);
            return;
        }
        TRANSFERRED_SLOT.store(cgood.result[0], Ordering::Release);
        TRANSFERRED_READY.store(true, Ordering::Release);
        core::mem::drop(sq_a);
        core::mem::drop(cq_rx_a);
    });
    narf_scheduler::install_task_bootstrap_cap(id_a, &grant).unwrap();
    narf_scheduler::install_task_bootstrap_cap(id_a, &read).unwrap();
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx_a, cq_a, id_a);
        d.run().await;
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("non-Grant transfer did not complete Forbidden"),
        3 => TestResult::Fail("Grant transfer did not complete Ok"),
        4 => TestResult::Fail("receiver could not spend the transferred slot"),
        5 => TestResult::Fail("transfer landed in the receiver's bootstrap region"),
        6 => TestResult::Fail("transfer never landed (sender failed first)"),
        _ => TestResult::Fail("transfer round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_cap_transfer_end_to_end);

// ── §8 step 5 domain-tag check (#1547) ───────────────────────────

fn smoke_abi_domain_table_pins() -> TestResult {
    // The per-op required-domain table (`OpCode::required_domain`):
    // every user-submittable op requires USERSPACE_K (security-model/
    // §4.1: dispatch is kernel-side handling of a user task's own
    // ring submissions); the domain-transition ops carry no static
    // requirement — their target domain is dynamic (caps[0]).
    use crate::OpCode;
    use narf_lib::id::DomainId;

    let user_ops: &[OpCode] = &[
        OpCode::Noop,
        OpCode::Cancel,
        OpCode::RingSend,
        OpCode::RingRecv,
        OpCode::Yield,
        OpCode::CapTransfer,
        OpCode::OpenFile,
        OpCode::Read,
        OpCode::Write,
        OpCode::Close,
        OpCode::Mmap,
        OpCode::Munmap,
        OpCode::CpuTopology,
        OpCode::CpuPerfState,
        OpCode::RaplEnergy,
        OpCode::CpuIdleLatencyHint,
        OpCode::CpuIdleRelease,
        OpCode::CpuSetFreqRange,
        OpCode::CpuSetEpp,
        OpCode::CpuSetGovernor,
        OpCode::CpuSetEnergyBudget,
        OpCode::CpuClearEnergyBudget,
    ];
    for op in user_ops {
        if op.required_domain() != Some(DomainId::USERSPACE_K) {
            return TestResult::Fail("user op does not require USERSPACE_K");
        }
    }
    if OpCode::DomainEnter.required_domain().is_some()
        || OpCode::DomainExit.required_domain().is_some()
    {
        return TestResult::Fail("domain-transition op carries a static requirement");
    }
    // The pure comparison: match passes, mismatch is DomainMismatch,
    // a domain-agnostic op passes from any domain.
    use narf_capabilities::CapError;
    if crate::check_submission_domain(OpCode::Noop, DomainId::USERSPACE_K).is_err() {
        return TestResult::Fail("right-domain submission did not pass");
    }
    if crate::check_submission_domain(OpCode::Noop, DomainId::FRAME)
        != Err(CapError::DomainMismatch)
    {
        return TestResult::Fail("wrong-domain submission did not report DomainMismatch");
    }
    if crate::check_submission_domain(OpCode::DomainEnter, DomainId::DRIVER_0).is_err() {
        return TestResult::Fail("domain-agnostic op did not pass from any domain");
    }
    TestResult::Pass
}
kernel_test_in!("abi", smoke_abi_domain_table_pins);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_wrong_domain_forbidden() -> TestResult {
    // §8 step 5 end-to-end (negative): an owner task active in FRAME
    // submits a cap-less Noop through its bound dispatcher; the op
    // never runs and the completion is Forbidden (DomainMismatch at
    // the ABI surface). The owner is a plain `spawn`ed kernel task,
    // so its recorded active domain is FRAME.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    let owner = narf_scheduler::spawn(async move {
        let s = Submission::noop(Tag::new(0xD001));
        sq_tx.send(s).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.status != NarfStatus::Forbidden {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx, cq_tx, owner);
        d.run().await;
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("wrong-domain submission did not complete Forbidden"),
        _ => TestResult::Fail("wrong-domain round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_wrong_domain_forbidden);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_right_domain_ok() -> TestResult {
    // §8 step 5 end-to-end (positive): the same submission from an
    // owner active in USERSPACE_K completes Ok — the domain leg
    // passes and the op runs. Control case for the negative test
    // above; the two together pin the step-5 behaviour.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    let owner = spawn_owner(async move {
        let s = Submission::noop(Tag::new(0xD002));
        sq_tx.send(s).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.status != NarfStatus::Ok {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx, cq_tx, owner);
        d.run().await;
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("right-domain submission did not complete Ok"),
        _ => TestResult::Fail("right-domain round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_right_domain_ok);

#[cfg(feature = "native-ring")]
fn smoke_abi_dispatch_unknown_owner_revoked() -> TestResult {
    // §8 step 5 fail-closed: a dispatcher bound to a task id the
    // scheduler has never registered completes the submission with
    // CapRevoked — the same "no such task" treatment as the cap
    // gate's unknown-task path — and the op never runs.
    use crate::{completion_channel, submission_channel, Dispatcher, NarfStatus, Submission, Tag};
    use core::sync::atomic::{AtomicU8, Ordering};

    static OUTCOME: AtomicU8 = AtomicU8::new(0);

    narf_scheduler::__reset_queues_for_test();
    let (mut sq_tx, sq_rx) = submission_channel::<4>();
    let (cq_tx, mut cq_rx) = completion_channel::<4>();

    // A live submitting task, but the dispatcher is bound to an id
    // that was never spawned — so no cap table and no domain tag.
    let unknown = narf_scheduler::TaskId(0xFFFF_FFFE);
    narf_scheduler::spawn(async move {
        let s = Submission::noop(Tag::new(0xD003));
        sq_tx.send(s).await.unwrap();
        let c = cq_rx.recv().await.unwrap();
        if c.status != NarfStatus::CapRevoked {
            OUTCOME.store(2, Ordering::Relaxed);
            return;
        }
        OUTCOME.store(1, Ordering::Relaxed);
        core::mem::drop(sq_tx);
        core::mem::drop(cq_rx);
    });
    narf_scheduler::spawn(async move {
        let mut d = Dispatcher::for_task(sq_rx, cq_tx, unknown);
        d.run().await;
    });

    narf_scheduler::run_until_empty();
    match OUTCOME.load(Ordering::Relaxed) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("unknown-owner submission did not complete CapRevoked"),
        _ => TestResult::Fail("unknown-owner round-trip did not run"),
    }
}
#[cfg(feature = "native-ring")]
kernel_test_in!("abi", smoke_abi_dispatch_unknown_owner_revoked);
