// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The structure of tree nodes (Linux `fs/btrfs/tree-checker.c`).

use super::*;
use narf_lib::tcb_arena::TcbArc;

const SECTOR: u64 = 4096;
/// Where the hand-made trees of [`trees`] begin.
const LOGICAL: u64 = 1 << 40;

fn key(objectid: u64) -> BtrfsKey {
    BtrfsKey::new(objectid, PLAIN_KEY, 0)
}

/// `btrfs_check_leaf` and `btrfs_check_node`: a node in order passes, one with
/// any of the faults they look for does not.
fn smoke_btrfs_check_node_structure() -> TestResult {
    let ok = |buf: &[u8]| btree::check_node(buf, SECTOR as u32).is_ok();
    let leaf = build_leaf(&[(key(1), b"one"), (key(2), b""), (key(3), b"three")]);
    let node = build_internal(1, &[(key(1), SECTOR), (key(2), 2 * SECTOR)]);
    if !ok(&leaf) || !ok(&node) || !ok(&build_leaf(&[])) {
        return TestResult::Fail("a node in order was refused");
    }

    // `(offset, bytes)` written over the leaf: its item table begins at 101,
    // with 25 bytes an item, of which the body's offset is at 17 and its size
    // at 21. The bodies end with the node, 3995 bytes after the header.
    let item = |slot: usize| HEADER_SIZE + slot * 25;
    let word = |value: u32| value.to_le_bytes().to_vec();
    let bad_leaves = [
        ("more items than fit", 96, word(160)),
        (
            "a key like the one before",
            item(1),
            1u64.to_le_bytes().to_vec(),
        ),
        (
            "a key below the one before",
            item(2),
            1u64.to_le_bytes().to_vec(),
        ),
        ("a first body that ends early", item(0) + 17, word(3991)),
        (
            "a body that is not next to the last",
            item(2) + 17,
            word(3986),
        ),
        ("a body past the node", item(0) + 21, word(4)),
        ("a body in the item table", item(2) + 17, word(0)),
        ("a level that there is not", 100, alloc::vec![8]),
    ];
    for (what, at, bytes) in bad_leaves {
        let mut bad = leaf.clone();
        bad[at..at + bytes.len()].copy_from_slice(&bytes);
        if ok(&bad) {
            return TestResult::Fail(what);
        }
    }
    let bad_nodes = [
        (
            "two children with one key",
            build_internal(1, &[(key(1), SECTOR), (key(1), 2 * SECTOR)]),
        ),
        (
            "children out of order",
            build_internal(1, &[(key(2), SECTOR), (key(1), 2 * SECTOR)]),
        ),
        ("a child at 0", build_internal(1, &[(key(1), 0)])),
        (
            "a child between sectors",
            build_internal(1, &[(key(1), 512)]),
        ),
        ("no child", build_internal(1, &[])),
    ];
    for (what, bad) in bad_nodes {
        if ok(&bad) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_node_structure);

/// The fixture with `nodes` after its end, the one at index `i` at the logical
/// address `LOGICAL + i * SECTOR`.
fn trees(nodes: Vec<Vec<u8>>) -> Option<TcbArc<BtrfsVolume<narf_block::SyncBlock>>> {
    let (total, mut runs) = decode_sparse_runs(FIXTURE_SPARSE);
    let length = nodes.len() as u64 * SECTOR;
    for (i, mut node) in nodes.into_iter().enumerate() {
        let offset = i as u64 * SECTOR;
        node[48..56].copy_from_slice(&(LOGICAL + offset).to_le_bytes());
        node[80..88].copy_from_slice(&7u64.to_le_bytes()); // `build_internal`'s
        let sum = checksum::block_csum(&node[format::CSUM_SIZE..]);
        node[..4].copy_from_slice(&sum.to_le_bytes());
        runs.push((total + offset, node));
    }
    let device = TcbArc::new(SparseImageDevice {
        runs,
        total: total + length,
        lba_size: 512,
    });
    let block = narf_block::SyncBlock::new(device as TcbArc<dyn narf_block::BlockDeviceSync>);
    let vol = poll_once(BtrfsVolume::mount(block, DomainId::DRIVER_0))?.ok()?;
    if vol.nodesize() as u64 != SECTOR {
        return None;
    }
    vol.add_chunk_mapping(LOGICAL, length, 1, total);
    Some(vol)
}

/// A walk goes through a tree in key order, each leaf once, and ends. Two
/// neighbours with overlapping keys, and a leaf without items under a parent,
/// end it with an error.
fn smoke_btrfs_walk_visits_a_leaf_once() -> TestResult {
    let at = |i: u64| LOGICAL + i * SECTOR;
    let nodes = alloc::vec![
        // 0: a tree in order. 1: its second child begins below the end of the
        // first. 2: both share their last leaf. 3: an empty leaf.
        build_internal(1, &[(key(300), at(4)), (key(302), at(5))]),
        build_internal(1, &[(key(300), at(4)), (key(301), at(6))]),
        build_internal(2, &[(key(300), at(7)), (key(302), at(8))]),
        build_internal(1, &[(key(300), at(4)), (key(400), at(9))]),
        build_leaf(&[(key(300), b"a"), (key(301), b"b")]),
        build_leaf(&[(key(302), b"c"), (key(303), b"d")]),
        build_leaf(&[(key(301), b"b"), (key(303), b"d")]),
        build_internal(1, &[(key(300), at(4)), (key(320), at(10))]),
        build_internal(1, &[(key(302), at(5)), (key(320), at(10))]),
        build_leaf(&[]),
        build_leaf(&[(key(320), b"e")]),
    ];
    let Some(vol) = trees(nodes) else {
        return TestResult::Fail("the fixture failed to mount");
    };
    let walk = |root: u64| {
        poll_once(async {
            let mut cursor = btree::Cursor::seek(&*vol, root, &BtrfsKey::new(0, 0, 0)).await?;
            let mut keys = Vec::new();
            while let Some((key, _)) = cursor.current()? {
                keys.push(key.objectid);
                cursor.advance().await?;
            }
            Ok::<_, FsError>(keys)
        })
    };
    if walk(at(0)) != Some(Ok(alloc::vec![300, 301, 302, 303])) {
        return TestResult::Fail("a tree in order was not walked in order");
    }
    for (what, root) in [
        ("neighbours with overlapping keys were walked", at(1)),
        ("a leaf was walked twice", at(2)),
        ("an empty leaf under a parent was accepted", at(3)),
    ] {
        if !matches!(walk(root), Some(Err(_))) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_walk_visits_a_leaf_once);

/// `read_block_for_search`: the descent of a commit goes one level down with
/// every step, so it ends. A child that is not one level below its parent, or
/// not the one that its parent names, ends it with an error.
fn smoke_btrfs_commit_descends_to_a_leaf() -> TestResult {
    use crate::write::{Edit, PathCow};

    let at = |i: u64| LOGICAL + i * SECTOR;
    let nodes = alloc::vec![
        // 0: its own child. 1: a leaf two levels below. 2: a leaf that begins
        // with another key.
        build_internal(1, &[(key(300), at(0))]),
        build_internal(2, &[(key(300), at(3))]),
        build_internal(1, &[(key(299), at(3))]),
        build_leaf(&[(key(300), b"a")]),
    ];
    let Some(vol) = trees(nodes) else {
        return TestResult::Fail("the fixture failed to mount");
    };
    let Some(Ok(mut alloc)) = poll_once(crate::allocator::Allocator::build(&vol)) else {
        return TestResult::Fail("the fixture has no allocator");
    };
    let gen = vol.superblock().generation + 1;
    for (what, root, level) in [
        ("a node was its own child", at(0), 1),
        ("a child two levels below was accepted", at(1), 2),
        ("a child with another key was accepted", at(2), 1),
    ] {
        let edits = [Edit::Upsert(key(301), b"b".to_vec())];
        let done = poll_once(async {
            let cow = PathCow::new(&vol, gen, root, level).await?;
            cow.apply(&mut alloc, &edits).await.map(|_| ())
        });
        if done != Some(Err(crate::volume::DAMAGED)) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_commit_descends_to_a_leaf);
