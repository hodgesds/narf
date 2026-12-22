// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The numbers of `/dev/input/js*` and `/dev/input/mouse*` nodes.
//!
//! Unlike those of `event*`, they are used again once their device is gone
//! (`input_get_new_minor` in Linux `drivers/input/input.c`).
//!
//! LINUX-GAP: a device past the last number gets no such node, where Linux
//! goes on with minors from 256.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Numbers 0 to `count - 1`, at most 31 of them.
pub(crate) struct MinorPool {
    used: AtomicU32,
    count: u32,
}

impl MinorPool {
    pub(crate) const fn new(count: u32) -> Self {
        assert!(count < 32);
        Self {
            used: AtomicU32::new(0),
            count,
        }
    }

    /// The lowest free number.
    pub(crate) fn take(&'static self) -> Option<Minor> {
        let before = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                let free = used.trailing_ones();
                (free < self.count).then_some(used | (1 << free))
            })
            .ok()?;
        Some(Minor {
            pool: self,
            number: before.trailing_ones(),
            held: AtomicBool::new(true),
        })
    }
}

/// A number taken from a [`MinorPool`].
pub(crate) struct Minor {
    pool: &'static MinorPool,
    number: u32,
    held: AtomicBool,
}

impl Minor {
    pub(crate) fn number(&self) -> u32 {
        self.number
    }

    /// `input_free_minor`: the next device may have it. Files still open on
    /// this one go on without it.
    pub(crate) fn release(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            self.pool
                .used
                .fetch_and(!(1 << self.number), Ordering::AcqRel);
        }
    }
}

impl Drop for Minor {
    fn drop(&mut self) {
        self.release();
    }
}
