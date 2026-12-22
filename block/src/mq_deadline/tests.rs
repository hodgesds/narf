// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What mq-deadline dispatches when, with numbers for requests: each is its
//! first sector.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{Deadline, Dir, Prio, Tunable};

macro_rules! check {
    ($cond:expr, $msg:literal) => {
        if !$cond {
            return TestResult::Fail($msg);
        }
    };
}

/// Queue best-effort requests that come at `now`.
fn add(dd: &mut Deadline<u64>, dir: Dir, sectors: &[u64], now: u64) {
    for sector in sectors {
        dd.insert(*sector, Prio::BestEffort, dir, *sector, now);
    }
}

/// Dispatch until nothing goes, each request done at once.
fn run(dd: &mut Deadline<u64>, now: u64) -> Vec<u64> {
    core::iter::from_fn(|| {
        let sector = dd.dispatch(now)?;
        dd.completed(Prio::BestEffort);
        Some(sector)
    })
    .collect()
}

fn smoke_mq_deadline_order() -> TestResult {
    let mut dd = Deadline::new();
    add(&mut dd, Dir::Read, &[50, 10, 30], 0);
    check!(dd.dispatch(0) == Some(10), "a batch starts at the lowest");
    dd.completed(Prio::BestEffort);
    // 5 is behind the batch: it waits for the next one.
    add(&mut dd, Dir::Read, &[5, 60], 0);
    check!(
        run(&mut dd, 0) == [30, 50, 60, 5],
        "ascending order, then from the oldest again"
    );
    // The batch ends after `fifo_batch` requests, and the oldest goes first if
    // its time is up.
    let mut dd = Deadline::new();
    dd.set_tunable(Tunable::FifoBatch, 2);
    add(&mut dd, Dir::Read, &[100], 0);
    check!(dd.dispatch(0) == Some(100), "the only request");
    dd.completed(Prio::BestEffort);
    add(&mut dd, Dir::Read, &[10], 0);
    add(&mut dd, Dir::Read, &[200, 300, 400], 1);
    check!(dd.dispatch(499) == Some(200), "the rest of the batch");
    dd.completed(Prio::BestEffort);
    check!(
        dd.dispatch(499) == Some(300),
        "a new batch goes on while no time is up"
    );
    dd.completed(Prio::BestEffort);
    check!(dd.dispatch(499) == Some(400), "its second request");
    dd.completed(Prio::BestEffort);
    add(&mut dd, Dir::Read, &[500], 499);
    check!(
        run(&mut dd, 500) == [10, 500],
        "the oldest request after its time"
    );
    TestResult::Pass
}
kernel_test_in!("block/mq-deadline", smoke_mq_deadline_order);

fn smoke_mq_deadline_directions() -> TestResult {
    let mut dd = Deadline::new();
    dd.set_tunable(Tunable::FifoBatch, 1);
    add(&mut dd, Dir::Read, &[1, 2, 3, 4, 5], 0);
    check!(dd.dispatch(0) == Some(1), "reads alone");
    dd.completed(Prio::BestEffort);
    add(&mut dd, Dir::Write, &[100, 101], 0);
    check!(
        run(&mut dd, 0) == [2, 3, 100, 4, 5, 101],
        "writes after two batches of reads"
    );
    // Never, for a negative number.
    dd.set_tunable(Tunable::WritesStarved, -1);
    add(&mut dd, Dir::Write, &[200], 0);
    add(&mut dd, Dir::Read, &[11, 12, 13, 14], 0);
    check!(
        run(&mut dd, 0) == [11, 12, 13, 14, 200],
        "writes after all reads"
    );
    TestResult::Pass
}
kernel_test_in!("block/mq-deadline", smoke_mq_deadline_directions);

fn smoke_mq_deadline_classes() -> TestResult {
    let mut dd = Deadline::new();
    dd.insert(1, Prio::Idle, Dir::Read, 1, 0);
    dd.insert(2, Prio::BestEffort, Dir::Read, 2, 0);
    dd.insert(3, Prio::RealTime, Dir::Write, 3, 0);
    check!(dd.dispatch(1) == Some(3), "real time first");
    check!(
        dd.dispatch(1).is_none() && dd.state().owned_by_driver == [1, 0, 0],
        "a lower class while a higher one is at the device"
    );
    dd.completed(Prio::RealTime);
    check!(dd.dispatch(1) == Some(2), "then best effort");
    // Idle waited for ten seconds.
    check!(
        dd.dispatch(9_999).is_none() && dd.dispatch(10_000) == Some(1),
        "a request that waited too long"
    );
    dd.completed(Prio::BestEffort);
    dd.completed(Prio::Idle);
    check!(
        dd.state().queued == [0; 3] && dd.dispatch(20_000).is_none(),
        "nothing left"
    );
    check!(
        [0, 1 << 13, (2 << 13) | 7, 3 << 13].map(Prio::of)
            == [
                Prio::BestEffort,
                Prio::RealTime,
                Prio::BestEffort,
                Prio::Idle
            ],
        "class of an I/O priority"
    );
    TestResult::Pass
}
kernel_test_in!("block/mq-deadline", smoke_mq_deadline_classes);

fn smoke_mq_deadline_merges() -> TestResult {
    /// A submission of eight sectors at `sector`, which only the request
    /// `with` takes.
    fn merge(
        dd: &mut Deadline<u64>,
        class: Prio,
        sector: u64,
        with: u64,
        front: bool,
        simple: bool,
    ) -> bool {
        dd.merge(class, Dir::Write, sector, 8, simple, |request| {
            (*request == with).then_some(((), front))
        })
        .is_some()
    }

    let mut dd = Deadline::new();
    add(&mut dd, Dir::Write, &[100, 200, 300], 0);
    check!(
        merge(&mut dd, Prio::BestEffort, 208, 200, false, false),
        "at the end of a request"
    );
    check!(
        merge(&mut dd, Prio::BestEffort, 292, 300, true, false)
            && merge(&mut dd, Prio::BestEffort, 284, 300, true, false),
        "in front of a request, which starts there from then on"
    );
    check!(
        !merge(&mut dd, Prio::Idle, 216, 200, false, false)
            && !merge(&mut dd, Prio::BestEffort, 216, 200, false, true)
            && merge(&mut dd, Prio::BestEffort, 276, 300, true, true),
        "another class, or only the last one merged with"
    );
    dd.set_tunable(Tunable::FrontMerges, 0);
    check!(
        merge(&mut dd, Prio::BestEffort, 216, 200, false, false)
            && !merge(&mut dd, Prio::BestEffort, 92, 100, true, false),
        "no front merges"
    );
    check!(run(&mut dd, 0) == [100, 200, 300], "the merged requests");
    check!(
        !merge(&mut dd, Prio::BestEffort, 224, 200, false, false),
        "a request that is gone"
    );
    TestResult::Pass
}
kernel_test_in!("block/mq-deadline", smoke_mq_deadline_merges);

/// Writes a flush waits for go before all else, whatever their class.
fn smoke_mq_deadline_expedited_writes() -> TestResult {
    let mut dd = Deadline::new();
    add(&mut dd, Dir::Write, &[30, 10], 0);
    add(&mut dd, Dir::Read, &[5], 0);
    dd.insert(1, Prio::Idle, Dir::Write, 1, 0);
    dd.expedite_writes();
    dd.insert_head(99, Prio::Idle);
    check!(
        dd.state().queued == [0, 3, 2] && dd.iter().count() == 5,
        "still queued"
    );
    check!(
        dd.withdraw(|r| *r == 30) == Some(30) && !dd.is_empty(),
        "withdraw one at the head"
    );
    dd.completed(Prio::BestEffort);
    let order: Vec<u64> = core::iter::from_fn(|| dd.dispatch(0)).collect();
    check!(
        order == [10, 1, 99, 5],
        "the writes first, by class and sector"
    );
    check!(
        dd.is_empty() && dd.state().owned_by_driver == [0, 2, 2],
        "all at the device"
    );
    TestResult::Pass
}
kernel_test_in!("block/mq-deadline", smoke_mq_deadline_expedited_writes);

fn smoke_mq_deadline_withdraw_and_tunables() -> TestResult {
    let mut dd = Deadline::new();
    add(&mut dd, Dir::Write, &[50, 10], 0);
    add(&mut dd, Dir::Read, &[70], 0);
    dd.insert(20, Prio::RealTime, Dir::Read, 20, 0);
    check!(
        dd.withdraw(|r| *r == 10) == Some(10) && dd.withdraw(|r| *r == 10).is_none(),
        "withdraw"
    );
    dd.completed(Prio::BestEffort);
    check!(
        dd.state().queued == [1, 2, 0] && dd.state().owned_by_driver == [0; 3],
        "counts after a withdrawal"
    );
    let stored = |dd: &mut Deadline<u64>, which, value| {
        dd.set_tunable(which, value);
        dd.tunable(which, 32)
    };
    check!(
        dd.tunable(Tunable::AsyncDepth, 32) == 32
            && stored(&mut dd, Tunable::AsyncDepth, 0) == 1
            && stored(&mut dd, Tunable::FrontMerges, 5) == 1
            && stored(&mut dd, Tunable::ReadExpire, -5) == 0
            && stored(&mut dd, Tunable::WritesStarved, -1) == -1,
        "ranges of the settings"
    );
    dd.depth_updated();
    check!(
        dd.tunable(Tunable::AsyncDepth, 64) == 64,
        "async_depth follows nr_requests"
    );
    check!(
        dd.iter().count() == 3 && dd.into_requests() == [50, 70, 20],
        "the requests in order of arrival"
    );
    TestResult::Pass
}
kernel_test_in!("block/mq-deadline", smoke_mq_deadline_withdraw_and_tunables);
