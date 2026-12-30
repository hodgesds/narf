// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference: mm/vmscan.c (`user_proactive_reclaim`, `reclaim_store`).

//! Reclaim that a program asks for although nobody is short of memory: what it writes
//! to `memory.reclaim` of a cgroup or to `/sys/devices/system/node/nodeN/reclaim`.

use alloc::string::String;
use alloc::sync::Arc;

use narf_memory::direct_reclaim::reclaim_proactively;
use narf_memory::reclaim::SWAPPINESS_ANON_ONLY;

use crate::killable::SignalWatch;
use crate::memfs::memparse_exact;
use crate::sysfs::attr_mode::kobject_set_attr_mode;
use crate::sysfs::{kobject_add_writable_attr, Kobject};
use crate::FsError;

/// Rounds that may free nothing (`MAX_RECLAIM_RETRIES`).
const RETRIES: u32 = 16;

/// "<size>[ swappiness=<0..=200>|max]": the pages, and the swappiness if there is one.
pub(crate) fn parse(buf: &[u8]) -> Result<(usize, Option<u64>), FsError> {
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let mut words = text.split_whitespace();
    let bytes = memparse_exact(words.next().unwrap_or(""))?;
    let mut swappiness = None;
    for word in words {
        let value = match word.strip_prefix("swappiness=") {
            Some("max") => SWAPPINESS_ANON_ONLY,
            Some(value) => (value.parse::<u64>().ok())
                .filter(|value| *value < SWAPPINESS_ANON_ONLY)
                .ok_or(FsError::InvalidData)?,
            None => return Err(FsError::InvalidData),
        };
        swappiness = Some(value);
    }
    let pages = usize::try_from(bytes / narf_memory::PAGE_SIZE).unwrap_or(usize::MAX);
    Ok((pages, swappiness))
}

/// The loop of `user_proactive_reclaim`: have `round` free a quarter of the pages that are left
/// of `pages`, which it takes for a batch if that is more, until all are free. It returns how
/// many went. `EAGAIN` once [`RETRIES`] rounds and one more freed nothing, whatever the ones in
/// between did. For a signal or the freezer it stops, and the write is made again after it.
pub(crate) fn reclaim_in_portions(
    pages: usize,
    mut round: impl FnMut(usize) -> Result<usize, FsError>,
) -> Result<(), FsError> {
    let mut left = pages;
    let signals = SignalWatch::new();
    let mut retries = RETRIES;
    while left != 0 {
        if signals.interrupted() || signals.freezing() {
            return Err(FsError::Restart);
        }
        if retries == 0 {
            // What is in the batches of the CPUs can go too.
            narf_memory::lru::drain_all();
        }
        let freed = round(left / 4)?;
        if freed != 0 {
            crate::wait_sync(narf_scheduler::yield_now());
        } else if retries == 0 {
            return Err(FsError::TryAgain);
        } else {
            retries -= 1;
            crate::wait_sync(narf_time::sleep_ms(1));
        }
        left = left.saturating_sub(freed);
    }
    Ok(())
}

/// `reclaim_store`: a write of `buf` to the `reclaim` file of `node`. `EBUSY` while another task
/// reclaims there.
fn reclaim_node(node: usize, buf: &[u8]) -> Result<(), FsError> {
    let (pages, swappiness) = parse(buf)?;
    reclaim_in_portions(pages, |pages| {
        reclaim_proactively(node, pages, swappiness).ok_or(FsError::Busy)
    })
}

/// `reclaim_register_node`.
pub(crate) fn register_node(kobj: &Arc<Kobject>, node: usize) {
    kobject_add_writable_attr(kobj, "reclaim", String::new, move |buf| {
        reclaim_node(node, buf)
    });
    kobject_set_attr_mode(kobj, "reclaim", 0o200);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::reclaim::{self, Holds, ReclaimCtx, ReclaimFlags, Shrinker};

    /// What the cache of the test gave.
    static GIVEN: AtomicUsize = AtomicUsize::new(0);
    /// Every pass over it was for node 0, asked for by a program, and could not swap.
    static AS_ASKED: AtomicBool = AtomicBool::new(true);

    /// The first round of a pass asks for 32 pages of that.
    fn count(_ctx: &ReclaimCtx) -> usize {
        1 << 16
    }

    fn scan(ctx: &ReclaimCtx, pages: usize) -> usize {
        let flags = ReclaimFlags::PROACTIVE.union(ReclaimFlags::NO_SWAP);
        if ctx.node != Some(0) || ctx.flags != flags {
            AS_ASKED.store(false, Ordering::Relaxed);
        }
        GIVEN.fetch_add(pages, Ordering::Relaxed);
        pages
    }

    /// `nodeN/reclaim` takes a size and a swappiness, and reclaims that much there.
    fn smoke_node_reclaim_file() -> TestResult {
        const NAME: &str = "node-reclaim-test";

        if parse(b"1M swappiness=200\n") != Ok((256, Some(200)))
            || parse(b"8192 swappiness=max") != Ok((2, Some(SWAPPINESS_ANON_ONLY)))
        {
            return TestResult::Fail("a size with a swappiness is misread");
        }
        let kobj = Kobject::new_root(NAME);
        register_node(&kobj, 0);
        if kobj.attr_mode("reclaim") != Some(0o200) {
            return TestResult::Fail("nodeN/reclaim is not for writing alone");
        }
        for wrong in [&b""[..], b"max", b"64K swappiness=201", b"64K swap=1"] {
            if kobj.attr_store("reclaim", wrong) != Some(Err(FsError::InvalidData)) {
                return TestResult::Fail("nodeN/reclaim took nonsense");
            }
        }
        // The ratio is for vm.zone_reclaim_mode alone, and all of the heap is within it.
        let ratio = reclaim::min_slab_ratio();
        reclaim::set_min_slab_ratio(100);
        let registered = reclaim::__register_shrinker_first_for_test(Shrinker {
            name: NAME,
            holds: Holds::Heap,
            count,
            scan,
        });
        GIVEN.store(0, Ordering::Relaxed);
        AS_ASKED.store(true, Ordering::Relaxed);
        let done = registered.then(|| kobj.attr_store("reclaim", b"1M swappiness=0\n"));
        reclaim::__unregister_shrinker_for_test(NAME);
        reclaim::set_min_slab_ratio(ratio);
        if done != Some(Some(Ok(()))) {
            return TestResult::Fail("a write to nodeN/reclaim failed");
        }
        // The other caches and the lists had a part in it.
        // A round may ask for more than is still wanted.
        if !(192..=512).contains(&GIVEN.load(Ordering::Relaxed)) {
            return TestResult::Fail("nodeN/reclaim did not reclaim what it was told");
        }
        if !AS_ASKED.load(Ordering::Relaxed) {
            return TestResult::Fail("nodeN/reclaim did not reclaim on its node as it was told");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/proactive_reclaim", smoke_node_reclaim_file);

    /// Each round asks for a quarter of what is left, and what went beyond that counts. The
    /// rounds that free nothing are counted together.
    fn smoke_proactive_reclaim_asks_in_portions() -> TestResult {
        let mut asked = alloc::vec::Vec::new();
        let done = reclaim_in_portions(400, |pages| {
            asked.push(pages);
            Ok(pages.max(32))
        });
        if done != Ok(()) || asked != [100, 75, 56, 42, 31, 23, 15, 7] {
            return TestResult::Fail("reclaim does not ask for a quarter of the rest");
        }
        // Every second round frees a page.
        let (mut rounds, mut empty) = (0, 0);
        let done = reclaim_in_portions(1 << 20, |_| {
            rounds += 1;
            empty += rounds % 2;
            Ok((rounds + 1) % 2)
        });
        if done != Err(FsError::TryAgain) || empty != RETRIES as usize + 1 {
            return TestResult::Fail("rounds that free nothing are not counted together");
        }
        if reclaim_in_portions(1, |_| Err(FsError::Busy)) != Err(FsError::Busy) {
            return TestResult::Fail("reclaim goes on after an error");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/proactive_reclaim",
        smoke_proactive_reclaim_asks_in_portions
    );
}
