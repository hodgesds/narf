// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/memcontrol.c (`__memcg_memory_event`).

//! Whoever watches `memory.events`, `memory.events.local` or `memory.swap.events` is told
//! of an event.
//!
//! An event happens where a page is charged, with any lock held, so nothing can be told
//! there. It leaves a bit in the state and one for the cgroup, without a lock and without
//! memory, and a worker tells the watchers ([`super::notify`]).

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_lib::deferred_wake::{raise_work, set_work, Work};
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

/// `events_file`, `events_local_file` and `swap_events_file`, as bits of [`Changed`].
pub(super) const EVENTS: u8 = 1;
pub(super) const LOCAL: u8 = 2;
pub(super) const SWAP: u8 = 4;

const FILES: [(u8, &str); 3] = [
    (EVENTS, "memory.events"),
    (LOCAL, "memory.events.local"),
    (SWAP, "memory.swap.events"),
];

/// The files of one cgroup whose watchers are to be told.
#[derive(Debug, Default)]
pub(super) struct Changed(AtomicU8);

/// Ids stop at 65535.
const WORDS: usize = 1 << (16 - 6);
/// A bit for each memory cgroup that has a file in [`Changed`], by its id.
static CGROUPS: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];
/// A bit for each word of these that has one.
static USED: [AtomicU64; WORDS / 64] = [const { AtomicU64::new(0) }; WORDS / 64];

static WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(work));

fn work(_: WorkRef) {
    tell();
}

pub(super) fn init() {
    set_work(Work::MemcgEvents, || {
        // SAFETY: the work is a static.
        unsafe { workqueue::queue_work(workqueue::system_wq(), &WORK) };
    });
}

impl Changed {
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(0))
    }

    /// The `files` of the memory cgroup `id`, which these are of, say something new. For
    /// any context.
    pub(super) fn note(&self, id: u32, files: u8) {
        let word = id as usize / 64;
        if id == 0 || word >= WORDS || self.0.fetch_or(files, Ordering::AcqRel) & files == files {
            // In the last case whoever set the bits has the watchers told, and that is yet
            // to come.
            return;
        }
        // In the opposite order to `tell`.
        CGROUPS[word].fetch_or(1 << (id % 64), Ordering::AcqRel);
        USED[word / 64].fetch_or(1 << (word % 64), Ordering::AcqRel);
        raise_work(Work::MemcgEvents);
    }

    /// The names of the files that have changed, which are told of with that.
    pub(super) fn take(&self) -> impl Iterator<Item = &'static str> {
        let files = self.0.swap(0, Ordering::AcqRel);
        FILES
            .into_iter()
            .filter_map(move |(bit, name)| (files & bit != 0).then_some(name))
    }
}

/// The places of the bits that are set in `word`, which has none after that.
fn take_bits(word: &AtomicU64) -> impl Iterator<Item = usize> {
    let mut left = if word.load(Ordering::Relaxed) == 0 {
        0
    } else {
        word.swap(0, Ordering::AcqRel)
    };
    core::iter::from_fn(move || {
        let bit = left.trailing_zeros() as usize;
        left &= left.wrapping_sub(1);
        (bit < 64).then_some(bit)
    })
}

/// Tell the watchers of all events that there were.
pub(super) fn tell() {
    for (index, used) in USED.iter().enumerate() {
        for word in take_bits(used).map(|bit| index * 64 + bit) {
            for id in take_bits(&CGROUPS[word]).map(|bit| word * 64 + bit) {
                super::memory::tell_of_events(id as u32);
            }
        }
    }
}
