// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

struct TargetDriver {
    order: TcbArc<AtomicU64>,
    target: TcbArc<AtomicU8>,
    id: u8,
    fail: bool,
}

fn record(order: &AtomicU64, value: u8) {
    let _ = order.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
        Some((old << 4) | u64::from(value))
    });
}

impl AsyncSystemPm for TargetDriver {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async { Err(DevicePmError::DriverError) })
    }

    fn prepare_suspend_target<'a>(&'a self, target: SystemSleepState) -> SystemPmFuture<'a> {
        Box::pin(async move {
            self.target.store(
                match target {
                    SystemSleepState::S0Idle => 1,
                    SystemSleepState::S3 => 3,
                    SystemSleepState::S4 => 4,
                    SystemSleepState::S5 => 5,
                },
                Ordering::Release,
            );
            record(&self.order, self.id);
            if self.fail {
                Err(DevicePmError::Busy)
            } else {
                Ok(())
            }
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            record(&self.order, self.id + 8);
            Ok(())
        })
    }
}

struct LegacyDriver(TcbArc<AtomicU64>);

impl AsyncSystemPm for LegacyDriver {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            record(&self.0, 3);
            Ok(())
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            record(&self.0, 11);
            Ok(())
        })
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("self-contained PM callback fixture unexpectedly waited"),
    }
}

fn actual_sleep_target_preserves_prepare_resume_order_and_legacy_callbacks() -> TestResult {
    for target in [
        SystemSleepState::S0Idle,
        SystemSleepState::S3,
        SystemSleepState::S4,
    ] {
        let order = TcbArc::new(AtomicU64::new(0));
        let observed = TcbArc::new(AtomicU8::new(0));
        let entries = alloc::vec![
            Entry {
                name: narf_lib::tcb_arena::TcbString::copy_from_str("parent"),
                domain: DomainId::FRAME,
                ops: TcbArc::new(TargetDriver {
                    order: order.clone(),
                    target: observed.clone(),
                    id: 1,
                    fail: false
                }),
            },
            Entry {
                name: narf_lib::tcb_arena::TcbString::copy_from_str("legacy"),
                domain: DomainId::FRAME,
                ops: TcbArc::new(LegacyDriver(order.clone()))
            },
            Entry {
                name: narf_lib::tcb_arena::TcbString::copy_from_str("child"),
                domain: DomainId::FRAME,
                ops: TcbArc::new(TargetDriver {
                    order: order.clone(),
                    target: observed.clone(),
                    id: 2,
                    fail: false
                }),
            },
        ];
        let transition = ready(prepare_entries(entries, target));
        let expected_target = match target {
            SystemSleepState::S0Idle => 1,
            SystemSleepState::S3 => 3,
            SystemSleepState::S4 => 4,
            SystemSleepState::S5 => 5,
        };
        if !transition.succeeded()
            || observed.load(Ordering::Acquire) != expected_target
            || order.load(Ordering::Acquire) != 0x231
        {
            return TestResult::Fail("actual target or child-to-parent preparation was lost");
        }
        if !ready(transition.resume()).is_empty() || order.load(Ordering::Acquire) != 0x2319ba {
            return TestResult::Fail("target-aware prepare changed paired parent-to-child resume");
        }
    }
    let order = TcbArc::new(AtomicU64::new(0));
    let target = TcbArc::new(AtomicU8::new(0));
    let entries = alloc::vec![
        Entry {
            name: narf_lib::tcb_arena::TcbString::copy_from_str("failing-parent"),
            domain: DomainId::FRAME,
            ops: TcbArc::new(TargetDriver {
                order: order.clone(),
                target: target.clone(),
                id: 1,
                fail: true
            }),
        },
        Entry {
            name: narf_lib::tcb_arena::TcbString::copy_from_str("prepared-child"),
            domain: DomainId::FRAME,
            ops: TcbArc::new(TargetDriver {
                order: order.clone(),
                target,
                id: 2,
                fail: false
            }),
        },
    ];
    let transition = ready(prepare_entries(entries, SystemSleepState::S0Idle));
    if transition.succeeded()
        || transition.failure().map(|failure| failure.name.as_str()) != Some("failing-parent")
        || !ready(transition.resume()).is_empty()
        || order.load(Ordering::Acquire) != 0x21a
    {
        return TestResult::Fail(
            "target-aware failure resumed an unprepared driver or lost rollback order",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/system_pm",
    actual_sleep_target_preserves_prepare_resume_order_and_legacy_callbacks
);

fn wowlan_arms_only_for_suspend_targets_never_freeze() -> TestResult {
    // Target selection every wireless prepare_suspend_target shares:
    // s2idle/S3 may arm WoWLAN, S4 freeze and S5 must refuse it.
    if !SystemSleepState::S0Idle.wowlan_allowed()
        || !SystemSleepState::S3.wowlan_allowed()
        || SystemSleepState::S4.wowlan_allowed()
        || SystemSleepState::S5.wowlan_allowed()
    {
        return TestResult::Fail("WoWLAN target selection arms for freeze/power-off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/system_pm",
    wowlan_arms_only_for_suspend_targets_never_freeze
);
