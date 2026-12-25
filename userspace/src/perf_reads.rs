// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `PERF_SAMPLE_READ` as of the overflow: Linux `perf_output_read`, which the
//! overflow handler runs for the event and its group, on the CPU that has them
//! on its counters.
//!
//! The interrupt or NMI finds the event and reads the counts with locks that it
//! only tries, and stages the words with the sample. Where a lock is taken, or
//! a count is kept where an interrupt cannot look, nothing is staged, and the
//! drain reads the counts when it writes the sample.

use super::{context, PerfEventFile, PERF_SAMPLE_READ};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Words for the reads of all the events of one sample. A group of 20 with ids,
/// losses and both times takes 63.
pub(super) const WORDS: usize = 72;

/// The words of `PERF_SAMPLE_READ` of a staged sample, by the slot of the
/// counter that overflowed. All-zero bytes are an empty one.
pub(super) struct StagedReads {
    used: AtomicU32,
    /// For each event a word with its slot and, in the upper half, how many
    /// words follow.
    words: [AtomicU64; WORDS],
}

impl StagedReads {
    pub(super) const fn new() -> Self {
        Self {
            used: AtomicU32::new(0),
            words: [const { AtomicU64::new(0) }; WORDS],
        }
    }

    /// Forget what is there of another sample. The caller owns the sample.
    pub(super) fn clear(&self) {
        self.used.store(0, Ordering::Relaxed);
    }

    /// Stage what `event`, which overflowed as counter `slot`, reads now for a
    /// sample of `task`, if it samples that and it can be told here. For any
    /// context.
    pub(super) fn stage(&self, slot: usize, event: &PerfEventFile, task: u64) {
        if event.attr.sample_type & PERF_SAMPLE_READ == 0 {
            return;
        }
        let _ = self.put(slot, |push| event.try_sample_read(task, push));
    }

    /// Stage the words that `read` passes on, if it has all of them and there
    /// is room.
    fn put(&self, slot: usize, read: impl FnOnce(&mut dyn FnMut(u64)) -> Option<()>) -> Option<()> {
        let start = self.used.load(Ordering::Relaxed) as usize;
        let mut end = start + 1;
        read(&mut |word| {
            if let Some(to) = self.words.get(end) {
                to.store(word, Ordering::Relaxed);
            }
            end += 1;
        })?;
        if end > WORDS {
            return None;
        }
        let count = (end - start - 1) as u64;
        self.words[start].store(slot as u64 | (count << 32), Ordering::Relaxed);
        self.used.store(end as u32, Ordering::Relaxed);
        Some(())
    }

    /// What was staged for `slot`, or nothing, in `out`.
    pub(super) fn copy<'a>(&self, slot: usize, out: &'a mut [u64; WORDS]) -> &'a [u64] {
        let words = self.of(slot);
        for (to, word) in out.iter_mut().zip(words) {
            *to = word.load(Ordering::Relaxed);
        }
        &out[..words.len()]
    }

    fn of(&self, slot: usize) -> &[AtomicU64] {
        let used = self.used.load(Ordering::Relaxed) as usize;
        let mut rest = &self.words[..used.min(WORDS)];
        while let Some((head, tail)) = rest.split_first() {
            let head = head.load(Ordering::Relaxed);
            let (words, after) = tail.split_at(((head >> 32) as usize).min(tail.len()));
            if head & u64::from(u32::MAX) == slot as u64 {
                return words;
            }
            rest = after;
        }
        &[]
    }

    /// Stage the reads of the `overflows` of one sample of `task` on `cpu`, the
    /// running CPU: the slot and the id of each event. `known` is the only one
    /// if the caller has it, who then may have its context locked. For any
    /// context.
    pub(super) fn stage_all(
        &self,
        cpu: usize,
        task: u64,
        known: Option<&PerfEventFile>,
        overflows: impl Iterator<Item = (usize, u64)>,
    ) {
        if let Some(event) = known {
            for (slot, _) in overflows.filter(|&(_, id)| id == event.id) {
                self.stage(slot, event, task);
            }
            return;
        }
        let Some(contexts) = context::try_lock(cpu, task) else {
            return;
        };
        for (slot, id) in overflows {
            if let Some(event) = contexts.all().find(|event| event.id == id) {
                self.stage(slot, event, task);
            }
        }
    }
}

/// The words of a read of `event` now for a sample of `task`, in `out`, or
/// nothing if the event does not sample that or it cannot be told here. For any
/// context.
pub(super) fn read_now<'a>(
    event: &PerfEventFile,
    task: u64,
    out: &'a mut [u64; WORDS],
) -> &'a [u64] {
    if event.attr.sample_type & PERF_SAMPLE_READ == 0 {
        return &[];
    }
    let mut count = 0;
    let told = event.try_sample_read(task, &mut |word| {
        if let Some(to) = out.get_mut(count) {
            *to = word;
        }
        count += 1;
    });
    if told.is_some() && count <= WORDS {
        &out[..count]
    } else {
        &[]
    }
}

// ── Tests ───────────────────────────────────────────────────────────

/// Each event of a sample gets its own words, and one with more than there is
/// room for, or that could not be read, gets none.
fn smoke_perf_staged_reads() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let reads = StagedReads::new();
    let found = |slot: usize| reads.copy(slot, &mut [0; WORDS]).to_vec();
    let many = |count: u64| {
        move |push: &mut dyn FnMut(u64)| {
            (0..count).for_each(push);
            Some(())
        }
    };
    let refused = |push: &mut dyn FnMut(u64)| {
        push(1);
        None
    };
    if reads.put(3, many(3)).is_none()
        || reads.put(7, refused).is_some()
        || reads.put(5, many(WORDS as u64)).is_some()
        || reads.put(0, many(2)).is_none()
    {
        return TestResult::Fail("a read was staged where it does not fit, or not where it does");
    }
    if found(3) != [0, 1, 2] || found(0) != [0, 1] || !found(5).is_empty() || !found(7).is_empty() {
        return TestResult::Fail("an event did not get its own read");
    }
    reads.clear();
    if !found(3).is_empty() || reads.put(1, many(WORDS as u64 - 1)).is_none() {
        return TestResult::Fail("a sample kept the reads of the one before");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_staged_reads);
