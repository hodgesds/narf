// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Exercise the real publication/invalidation paths, including weak-reference
//! retirement. These tests manipulate owner metadata, not page tables.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

#[derive(Default)]
struct Observed {
    identity_calls: AtomicUsize,
    drops: AtomicUsize,
    dropped_pinned: AtomicBool,
}

struct File {
    inode: u64,
    observed: Arc<Observed>,
}

impl FileOps for File {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(buf.len()) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn ino(&self) -> u64 {
        self.observed.identity_calls.fetch_add(1, Ordering::Relaxed);
        self.inode
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.observed.identity_calls.fetch_add(1, Ordering::Relaxed);
        narf_filesystem::InodeAttrs {
            dev: 17,
            ..Default::default()
        }
    }

    fn mmap_backing_identity(&self) -> usize {
        self.observed.identity_calls.fetch_add(1, Ordering::Relaxed);
        0xfeed
    }
}

impl Drop for File {
    fn drop(&mut self) {
        self.observed.drops.fetch_add(1, Ordering::Relaxed);
        self.observed
            .dropped_pinned
            .store(narf_rcu::reader_nesting() != 0, Ordering::Relaxed);
    }
}

struct Spaces(&'static [u64]);

impl Drop for Spaces {
    fn drop(&mut self) {
        for &space in self.0 {
            drop_address_space(space);
        }
    }
}

fn file(inode: u64, observed: &Arc<Observed>) -> TcbArc<dyn FileOps> {
    TcbArc::new(File {
        inode,
        observed: Arc::clone(observed),
    })
}

fn key(inode: u64, offset: u64) -> Option<SharedFutexKey> {
    Some(SharedFutexKey {
        identity: SharedFutexIdentity::Inode { device: 17, inode },
        offset,
    })
}

fn smoke_futex_key_warm_lookup_avoids_owner_locks_and_callbacks() -> TestResult {
    const SPACE: u64 = u64::MAX - 2100;
    let _spaces = Spaces(&[SPACE]);
    let observed = Arc::new(Observed::default());
    let ops = file(91, &observed);
    register(
        SPACE,
        0x1000,
        0x3000,
        0x8000,
        TcbArc::clone(&ops),
        None,
        false,
    );
    let calls = observed.identity_calls.load(Ordering::Relaxed);
    if shared_futex_key_at(SPACE, 0x2010) != key(91, 0x9010) {
        return TestResult::Fail("cold shared-futex lookup returned wrong file offset");
    }
    let owner = existing_mapping_owners(SPACE).unwrap();
    let shard = mapping_owner_shard(SPACE);
    {
        // In this order: the lock of the index is taken by callbacks that memory calls with
        // the rows and its own tables locked, and nothing is locked with it held.
        let _owner_lock = owner.lock();
        let _directory_lock = shard.buckets.lock();
        // Directly require the fast-path answer: falling back would deadlock
        // under these locks, so test failure remains bounded instead.
        for _ in 0..32 {
            if shard.futex_owners.lookup(SPACE, 0x2010) != Some(key(91, 0x9010))
                || shard.futex_owners.lookup(SPACE, 0x4000) != Some(None)
            {
                return TestResult::Fail("warm key/hole needed an owner lock");
            }
        }
    }
    if observed.identity_calls.load(Ordering::Relaxed) != calls
        || TcbArc::strong_count(&ops) != 2
        || narf_rcu::reader_nesting() != 0
    {
        return TestResult::Fail("lookup invoked FileOps or leaked an owner/pin");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/filemap/futex_key",
    smoke_futex_key_warm_lookup_avoids_owner_locks_and_callbacks
);

fn smoke_futex_key_split_reuse_fork_and_alias() -> TestResult {
    const PARENT: u64 = u64::MAX - 2101;
    const CHILD: u64 = u64::MAX - 2102;
    let _spaces = Spaces(&[PARENT, CHILD]);
    let observed = Arc::new(Observed::default());
    register(
        PARENT,
        0x1000,
        0x3000,
        0x8000,
        file(91, &observed),
        None,
        false,
    );
    let _ = shared_futex_key_at(PARENT, 0x2004);
    fork_address_space(PARENT, CHILD);
    let _ = shared_futex_key_at(CHILD, 0x2004);
    punch(PARENT, 0x2000, 0x1000);
    if shared_futex_key_at(PARENT, 0x2004).is_some()
        || shared_futex_key_at(PARENT, 0x3004) != key(91, 0xa004)
        || shared_futex_key_at(CHILD, 0x2004) != key(91, 0x9004)
    {
        return TestResult::Fail("split failed to invalidate key or damaged fork identity");
    }
    register(
        PARENT,
        0x2000,
        0x1000,
        0x5000,
        file(92, &observed),
        None,
        false,
    );
    if shared_futex_key_at(PARENT, 0x2004) != key(92, 0x5004) {
        return TestResult::Fail("address reuse retained the prior object's key");
    }
    let owner = existing_mapping_owners(PARENT).unwrap();
    {
        let mut rows = owner.lock();
        let Ok(aliases) = prepare_aliases_locked(&rows, 0x3000, 0x9000, 0x1000) else {
            return TestResult::Fail("could not prepare mapping alias");
        };
        extend_owners_sorted(&mut rows, aliases);
    }
    if shared_futex_key_at(PARENT, 0x9004) != key(91, 0xa004) {
        return TestResult::Fail("remap alias changed the shared-futex file offset");
    }
    // Whole-table replacement must cross the same invalidation boundary.
    *owner.lock() = TcbChunks::new();
    if shared_futex_key_at(PARENT, 0x9004).is_some() {
        return TestResult::Fail("whole-table replacement left a stale key");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/filemap/futex_key",
    smoke_futex_key_split_reuse_fork_and_alias
);

fn smoke_futex_key_invalidated_before_vma_publication() -> TestResult {
    const SPACE: u64 = u64::MAX - 2104;
    let _spaces = Spaces(&[SPACE]);
    let observed = Arc::new(Observed::default());
    register(SPACE, 0x1000, 0x1000, 0, file(91, &observed), None, false);
    let _ = shared_futex_key_at(SPACE, 0x1004);
    let mut invalidated = false;
    let result = publish_current_unowned_mapping(
        SPACE,
        0x1000,
        0x1000,
        true,
        || {
            // Memory publishes its new VMA here, before the owner punch.
            // A concurrent futex must fall back and wait on the owner lock.
            invalidated = mapping_owner_shard(SPACE)
                .futex_owners
                .lookup(SPACE, 0x1004)
                .is_none();
            Ok(())
        },
        |_| Ok(()),
    );
    if result.is_err() || !invalidated || shared_futex_key_at(SPACE, 0x1004).is_some() {
        return TestResult::Fail("VMA publication exposed the previous owner's cached key");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/filemap/futex_key",
    smoke_futex_key_invalidated_before_vma_publication
);

fn smoke_futex_key_retirement_releases_file_without_grace_period() -> TestResult {
    const SPACE: u64 = u64::MAX - 2103;
    const OTHER: u64 = SPACE - MAPPING_OWNER_SHARDS as u64;
    let _spaces = Spaces(&[SPACE, OTHER]);
    let observed = Arc::new(Observed::default());
    // A published directory can report an absent address space; inserting it
    // must replace that directory before lookups can keep reporting the miss.
    drop(mapping_owners(OTHER));
    let shard = mapping_owner_shard(SPACE);
    if shard.futex_owners.lookup(SPACE, 0x1004) != Some(None) {
        return TestResult::Fail("published directory did not resolve missing space");
    }
    register(SPACE, 0x1000, 0x1000, 0, file(0, &observed), None, false);
    let expected = Some(SharedFutexKey {
        identity: SharedFutexIdentity::Object(0xfeed),
        offset: 4,
    });
    if shared_futex_key_at(SPACE, 0x1004) != expected {
        return TestResult::Fail("insertion retained a stale directory miss");
    }
    drop_address_space(SPACE);
    // No RCU sync: weak directories and scalar rows must not retain FileOps.
    if observed.drops.load(Ordering::Relaxed) != 1
        || observed.dropped_pinned.load(Ordering::Relaxed)
        || shard.futex_owners.lookup(SPACE, 0x1004) != Some(None)
    {
        return TestResult::Fail("retired key view retained file or dropped it under RCU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/filemap/futex_key",
    smoke_futex_key_retirement_releases_file_without_grace_period
);
