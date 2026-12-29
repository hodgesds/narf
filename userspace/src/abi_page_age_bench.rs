// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a page costs when a program first uses it, on one CPU and on all at once.
//!
//! A diagnostic, not a test of speed: it fails only if a page cannot be had. It prints one
//! line,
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

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_filesystem::page_cache::{PageCache, PageKey};
use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, RemoteAccess, RemoteBuf, VirtAddr};

use crate::abi_filemap_tests::{map_shared, with_fixture, Fixture};
use crate::abi_test_support::*;

const PAGE: u64 = 4096;
const BASE: u64 = 0x0000_0080_7100_0000;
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

/// Where the CPUs wait for each other before each kind, and what they found.
struct Meeting {
    cpus: usize,
    arrived: [AtomicUsize; 4],
    took: [AtomicU64; 4],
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
        let steps: [fn(&Share) -> bool; 4] = [anon, cache, map, touch];
        for (at, step) in steps.into_iter().enumerate() {
            self.meet(at);
            let since = now_ns();
            let done = step(share);
            self.took[at].fetch_add(now_ns().saturating_sub(since), Ordering::SeqCst);
            if !done {
                self.failed.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

fn each_page(base: u64, pages: u64, mut f: impl FnMut(u64) -> bool) -> bool {
    (0..pages).all(|page| f(base + page * PAGE))
}

fn anon(share: &Share) -> bool {
    each_page(BASE, PAGES, |va| {
        // SAFETY: a live user root of the bench, which no CPU has loaded.
        unsafe { share.own.demand_alloc_page(VirtAddr::new(va)) }.is_ok()
    })
}

fn cache(share: &Share) -> bool {
    (0..PAGES).all(|page_off| {
        let key = PageKey {
            fs_id: 1,
            inode: share.inode,
            page_off,
        };
        let read = share
            .cache
            .get_or_fill(key, 0, |folio| async move { Ok(folio) });
        matches!(
            crate::handlers::poll_io_to_completion(read),
            Some(Ok(filled)) if filled.published()
        )
    })
}

fn map(share: &Share) -> bool {
    share.maps.iter().all(|base| {
        each_page(*base, FILE_PAGES, |va| {
            // SAFETY: as in `anon`; the file stays mapped until the bench ends.
            unsafe { share.shared.demand_alloc_page(VirtAddr::new(va)) }.is_ok()
        })
    })
}

fn touch(share: &Share) -> bool {
    let access = RemoteAccess {
        write: false,
        force: false,
        expand_stack: None,
    };
    each_page(BASE, PAGES, |va| {
        let mut byte = [0u8];
        // SAFETY: as in `anon`.
        unsafe {
            share
                .own
                .access_remote(va, RemoteBuf::Read(&mut byte), access)
                == 1
        }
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
    let cache = Arc::new(PageCache::with_capacity(0));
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
    if meeting.failed.load(Ordering::SeqCst) != 0 {
        return Err("a page could not be had");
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
        let mut line = alloc::string::String::from("bench: page ns");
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
