// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a page costs when a program first uses it, on one CPU and on all at once.
//!
//! A diagnostic, not a test of speed: it fails only if a page cannot be had, and says then
//! which kind and why. It prints one line,
//!
//! ```text
//! bench: page ns cpus=1 anon=<n> cache=<n> map=<n> touch=<n>; cpus=<c> anon=<n> ...
//! ```
//!
//! with the nanoseconds for one page, the mean of all CPUs that took part:
//!
//! * `anon`: a fault on a page of anonymous memory that is not there yet, each CPU in an
//!   address space of its own;
//! * `cache`: a page of a file that comes into the page cache, without what the device
//!   takes to read it;
//! * `map`: a fault on a page of a mapped file that is in the cache;
//! * `touch`: a read of one byte of an anonymous page that is there.
//!
//! The numbers of a virtual machine say something only beside others of the same machine,
//! as those of the commit before and after a change.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_filesystem::page_cache::{PageCache, PageKey};
use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, RemoteAccess, RemoteBuf, VirtAddr};

use crate::abi_filemap_tests::{map_shared, with_fixture, Fixture};
use crate::abi_test_support::*;

const PAGE: u64 = 4096;
/// In the first GiB of its 512 GiB on x86_64: the kernel keeps device memory in the others,
/// where no small page fits.
const BASE: u64 = 0x0000_0080_1100_0000;
/// Pages of anonymous memory, and pages read into the cache, for each CPU.
const PAGES: u64 = 512;
/// Pages of the mapped file, and how often each CPU maps it.
const FILE_PAGES: u64 = 3;
const MAPPINGS: u64 = 64;
/// CPUs that take part at most, so that a machine with many has memory for all.
const MOST_CPUS: usize = 16;
/// How long to wait for the others.
const PATIENCE_NS: u64 = 20_000_000_000;

fn now_ns() -> u64 {
    narf_time::monotonic_ns()
}

/// What one CPU works on.
struct Share {
    own: Arc<AddressSpace>,
    shared: Arc<AddressSpace>,
    /// Where in `shared` the file is mapped for it.
    maps: Vec<u64>,
    cache: Arc<PageCache>,
    inode: u64,
}

/// The nanoseconds that each kind of page took, for all pages of one CPU.
#[derive(Clone, Copy, Default)]
struct Took([u64; 4]);

const NAMES: [&str; 4] = ["anon", "cache", "map", "touch"];
const COUNTS: [u64; 4] = [PAGES, PAGES, FILE_PAGES * MAPPINGS, PAGES];
/// What it means that a page of each kind could not be had.
const MISSED: [&str; 4] = [
    "a page of anonymous memory could not be had",
    "a page could not come into the page cache",
    "a page of the mapped file could not be had",
    "a page that is there could not be read",
];

/// Where the CPUs wait for each other before each kind, and what they found.
struct Meeting {
    cpus: usize,
    arrived: [AtomicUsize; 4],
    took: [AtomicU64; 4],
    /// A bit for each kind of which somebody could not have a page.
    failed: AtomicUsize,
    /// The others that are still at it.
    left: AtomicUsize,
}

impl Meeting {
    fn new(cpus: usize) -> Arc<Self> {
        Arc::new(Self {
            cpus,
            arrived: [const { AtomicUsize::new(0) }; 4],
            took: [const { AtomicU64::new(0) }; 4],
            failed: AtomicUsize::new(0),
            left: AtomicUsize::new(cpus - 1),
        })
    }

    /// Begin the kind `at` together. The harness may have interrupts masked, so whoever
    /// waits serves the others.
    fn meet(&self, at: usize) {
        self.arrived[at].fetch_add(1, Ordering::SeqCst);
        let since = now_ns();
        while self.arrived[at].load(Ordering::SeqCst) < self.cpus
            && now_ns().saturating_sub(since) < PATIENCE_NS
        {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
    }

    /// Do the work of one CPU.
    fn take_part(&self, share: &Share) {
        let steps: [Step; 4] = [anon, cache, map, touch];
        for (at, step) in steps.into_iter().enumerate() {
            self.meet(at);
            let since = now_ns();
            let done = step(share);
            self.took[at].fetch_add(now_ns().saturating_sub(since), Ordering::SeqCst);
            if let Err((va, why)) = done {
                let _ = writeln!(
                    narf_console::Writer,
                    "bench: {} at {va:#x} with {} CPUs: {why}",
                    NAMES[at],
                    self.cpus
                );
                self.failed.fetch_or(1 << at, Ordering::SeqCst);
            }
        }
    }
}

/// The page that could not be had, and why.
type Missed = (u64, String);
/// The work of one CPU on one kind of page.
type Step = fn(&Share) -> Result<(), Missed>;

fn each_page<E: core::fmt::Debug>(
    base: u64,
    pages: u64,
    mut f: impl FnMut(u64) -> Result<(), E>,
) -> Result<(), Missed> {
    (0..pages).try_for_each(|page| {
        let va = base + page * PAGE;
        f(va).map_err(|why| (va, format!("{why:?}")))
    })
}

fn anon(share: &Share) -> Result<(), Missed> {
    each_page(BASE, PAGES, |va| {
        // SAFETY: a live user root of the bench, which no CPU has loaded.
        unsafe { share.own.demand_alloc_page(VirtAddr::new(va)) }
    })
}

fn cache(share: &Share) -> Result<(), Missed> {
    each_page(0, PAGES, |at| {
        let page_off = at / PAGE;
        let key = PageKey {
            fs_id: 1,
            inode: share.inode,
            page_off,
        };
        let read = share
            .cache
            .get_or_fill(key, 0, |folio| async move { Ok(folio) });
        match crate::handlers::poll_io_to_completion(read) {
            Some(Ok(filled)) if filled.published() => Ok(()),
            Some(Ok(_)) => Err("it is not in the cache"),
            Some(Err(error)) => {
                let _ = writeln!(narf_console::Writer, "bench: filling a page: {error:?}");
                Err("it could not be filled")
            }
            None => Err("the wait for it was given up"),
        }
    })
}

fn map(share: &Share) -> Result<(), Missed> {
    share.maps.iter().try_for_each(|base| {
        each_page(*base, FILE_PAGES, |va| {
            // SAFETY: as in `anon`; the file stays mapped until the bench ends.
            unsafe { share.shared.demand_alloc_page(VirtAddr::new(va)) }
        })
    })
}

fn touch(share: &Share) -> Result<(), Missed> {
    let access = RemoteAccess {
        write: false,
        force: false,
        expand_stack: None,
    };
    each_page(BASE, PAGES, |va| {
        let mut byte = [0u8];
        // SAFETY: as in `anon`.
        let read = unsafe {
            share
                .own
                .access_remote(va, RemoteBuf::Read(&mut byte), access)
        };
        (read == 1).then_some(()).ok_or("it is not accessible")
    })
}

/// An address space with [`PAGES`] pages to be had by faults.
fn anon_space() -> Result<Arc<AddressSpace>, &'static str> {
    // SAFETY: kernel tests run with paging enabled; the new root has the kernel half alone.
    let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
    space
        .map_region(Region {
            base: VirtAddr::new(BASE),
            len: PAGES * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![PhysAddr::new(0); PAGES as usize].into(),
        })
        .map_err(|_| "map_region")?;
    Ok(Arc::new(space))
}

/// The CPUs beside this one that came up, not more than take part.
fn peers() -> Vec<usize> {
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    live.without(me).iter().take(MOST_CPUS - 1).collect()
}

/// The nanoseconds for one page of each kind, with this CPU and `others` at work.
fn round(fx: &Fixture, others: &[usize], first_inode: u64) -> Result<Took, &'static str> {
    let cpus = others.len() + 1;
    let cache = Arc::new(PageCache::new());
    let mut shares = Vec::with_capacity(cpus);
    for cpu in 0..cpus {
        let mut maps = Vec::with_capacity(MAPPINGS as usize);
        for _ in 0..MAPPINGS {
            maps.push(map_shared(fx.fd_data, FILE_PAGES * PAGE)?);
        }
        shares.push(Share {
            own: anon_space()?,
            shared: fx.aspace.clone(),
            maps,
            cache: cache.clone(),
            inode: first_inode + cpu as u64,
        });
    }
    let meeting = Meeting::new(cpus);
    let mine = shares.pop().ok_or("no CPU")?;
    for (&cpu, share) in others.iter().zip(shares) {
        let meeting = meeting.clone();
        narf_scheduler::spawn_stackful_pinned(
            async move {
                meeting.take_part(&share);
                // The bench waits for the end of what it handed out, too.
                drop(share);
                meeting.left.fetch_sub(1, Ordering::SeqCst);
            },
            cpu as u32,
        );
    }
    meeting.take_part(&mine);
    let since = now_ns();
    while meeting.left.load(Ordering::SeqCst) != 0 {
        if now_ns().saturating_sub(since) > PATIENCE_NS {
            return Err("a CPU did not finish");
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    let failed = meeting.failed.load(Ordering::SeqCst);
    if failed != 0 {
        return Err(MISSED[failed.trailing_zeros() as usize]);
    }
    let mut took = Took::default();
    for (at, took) in took.0.iter_mut().enumerate() {
        *took = meeting.took[at].load(Ordering::SeqCst) / (COUNTS[at] * cpus as u64);
    }
    Ok(took)
}

/// Print what a page costs. See the top of the file.
fn smoke_bench_page_costs() -> TestResult {
    let content = alloc::vec![0x5au8; (FILE_PAGES * PAGE) as usize];
    with_fixture(&content, |fx| {
        // The pages of the file are in the cache from here on.
        round(fx, &[], 0x100)?;
        let mut line = String::from("bench: page ns");
        let mut add = |cpus: usize, took: Took, end: &str| {
            let _ = write!(line, " cpus={cpus}");
            for (name, ns) in NAMES.iter().zip(took.0) {
                let _ = write!(line, " {name}={ns}");
            }
            line.push_str(end);
        };
        add(1, round(fx, &[], 0x200)?, ";");
        let others = peers();
        add(others.len() + 1, round(fx, &others, 0x300)?, "");
        let _ = writeln!(narf_console::ConsoleOnlyWriter, "{line}");
        Ok(())
    })
}
kernel_test_in!("userspace/page_age_bench", smoke_bench_page_costs);
