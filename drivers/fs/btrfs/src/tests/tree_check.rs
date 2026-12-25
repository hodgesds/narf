// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the items of a tree block may say (Linux `check_leaf_item` in
//! `fs/btrfs/tree-checker.c`).

use super::*;
use crate::tree_checker::{check_block, Limits};

const SECTOR: u64 = 4096;
/// The committed generation the items here are held against.
const GENERATION: u64 = 9;
const INO: u64 = 300;

fn limits() -> Limits {
    Limits {
        sectorsize: SECTOR as u32,
        csum_size: 4,
        max_generation: GENERATION + 1,
    }
}

/// A leaf of tree `owner` with `items`.
fn leaf(owner: u64, items: &[(BtrfsKey, &[u8])]) -> Vec<u8> {
    let mut node = build_leaf(items);
    node[88..96].copy_from_slice(&owner.to_le_bytes());
    node
}

/// `body` with `bytes` written at `at`.
fn with(body: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    body[at..at + bytes.len()].copy_from_slice(bytes);
    body
}

/// An item in order, and changes of its key or body that nobody may read.
struct Case {
    owner: u64,
    /// What has to come before the item.
    before: Vec<(BtrfsKey, Vec<u8>)>,
    good: (BtrfsKey, Vec<u8>),
    bad: Vec<(&'static str, BtrfsKey, Vec<u8>)>,
}

/// The item in order passes, each change of it does not.
fn run(cases: Vec<Case>) -> TestResult {
    for case in cases {
        let check = |key: BtrfsKey, body: &[u8]| {
            let mut items: Vec<(BtrfsKey, &[u8])> = case
                .before
                .iter()
                .map(|(key, body)| (*key, body.as_slice()))
                .collect();
            items.push((key, body));
            check_block(&leaf(case.owner, &items), &limits())
        };
        if let Err(reason) = check(case.good.0, &case.good.1) {
            return TestResult::Fail(reason);
        }
        for (what, key, body) in &case.bad {
            if check(*key, body).is_ok() {
                return TestResult::Fail(what);
            }
        }
    }
    TestResult::Pass
}

fn inode_body(mode: u32, nlink: u32) -> Vec<u8> {
    let mut body = alloc::vec![0u8; 160];
    body[..8].copy_from_slice(&GENERATION.to_le_bytes());
    body[8..16].copy_from_slice(&(GENERATION + 1).to_le_bytes());
    body[40..44].copy_from_slice(&nlink.to_le_bytes());
    body[52..56].copy_from_slice(&mode.to_le_bytes());
    body
}

fn inode_key() -> BtrfsKey {
    BtrfsKey::new(INO, format::INODE_ITEM_KEY, 0)
}

/// The inode item that the items of `INO` follow.
fn inode() -> Vec<(BtrfsKey, Vec<u8>)> {
    alloc::vec![(inode_key(), inode_body(0o100_644, 1))]
}

fn entry(location: BtrfsKey, kind: u8, name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&location.objectid.to_le_bytes());
    body.push(location.item_type);
    body.extend_from_slice(&location.offset.to_le_bytes());
    body.extend_from_slice(&1u64.to_le_bytes()); // transid
    body.extend_from_slice(&(value.len() as u16).to_le_bytes());
    body.extend_from_slice(&(name.len() as u16).to_le_bytes());
    body.push(kind);
    body.extend_from_slice(name);
    body.extend_from_slice(value);
    body
}

/// A regular file extent of `len` bytes at the start of an extent.
fn extent(len: u64) -> Vec<u8> {
    let mut body = alloc::vec![0u8; 53];
    body[20] = format::FILE_EXTENT_REG;
    for (at, value) in [(8, len), (21, 1 << 20), (29, len), (45, len)] {
        body[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    body
}

fn smoke_btrfs_check_inode_items() -> TestResult {
    let good = inode_body(0o100_644, 1);
    let key = inode_key();
    let future = (GENERATION + 2).to_le_bytes();
    let reference = alloc::vec![0, 0, 0, 0, 0, 0, 0, 0, 1, 0, b'a'];
    let ref_key = BtrfsKey::new(INO, format::INODE_REF_KEY, 256);
    run(alloc::vec![
        Case {
            owner: 5,
            before: Vec::new(),
            good: (key, good.clone()),
            bad: alloc::vec![
                ("a short inode item", key, good[..159].to_vec()),
                ("a long inode item", key, with(&[0; 161], 0, &good)),
                ("a generation of the future", key, with(&good, 0, &future)),
                ("a transid of the future", key, with(&good, 8, &future)),
                (
                    "a mode without a type",
                    key,
                    with(&good, 52, &0o644u32.to_le_bytes()),
                ),
                (
                    "a mode of two types",
                    key,
                    with(&good, 52, &0o150_644u32.to_le_bytes()),
                ),
                (
                    "a mode with unknown bits",
                    key,
                    with(&good, 52, &0o300_644u32.to_le_bytes()),
                ),
                ("a directory with two links", key, inode_body(0o40_755, 2)),
                (
                    "unknown inode flags",
                    key,
                    with(&good, 64, &(1u64 << 12).to_le_bytes()),
                ),
                (
                    "an inode number below the first",
                    BtrfsKey::new(255, format::INODE_ITEM_KEY, 0),
                    good.clone(),
                ),
                (
                    "an inode key with an offset",
                    BtrfsKey::new(INO, format::INODE_ITEM_KEY, 1),
                    good.clone(),
                ),
            ],
        },
        Case {
            owner: 5,
            before: inode(),
            good: (ref_key, reference.clone()),
            bad: alloc::vec![
                (
                    "a reference without a name",
                    ref_key,
                    reference[..10].to_vec(),
                ),
                (
                    "a name past its reference",
                    ref_key,
                    with(&reference, 8, &[2, 0]),
                ),
                (
                    "a reference of an inode that is not there",
                    BtrfsKey::new(INO + 1, format::INODE_REF_KEY, 256),
                    reference.clone(),
                ),
            ],
        },
        Case {
            owner: 5,
            before: inode(),
            good: (
                BtrfsKey::new(INO, format::INODE_EXTREF_KEY, 1),
                with(&[0u8; 19], 16, &[1, 0, b'a']),
            ),
            bad: alloc::vec![(
                "a name past its extended reference",
                BtrfsKey::new(INO, format::INODE_EXTREF_KEY, 1),
                with(&[0u8; 19], 16, &[2, 0, b'a']),
            )],
        },
        // A log has items of an inode without its inode item before them.
        Case {
            owner: format::TREE_LOG_OBJECTID,
            before: inode(),
            good: (
                BtrfsKey::new(INO + 1, format::INODE_REF_KEY, 256),
                reference,
            ),
            bad: Vec::new(),
        },
        Case {
            owner: 5,
            before: Vec::new(),
            good: (crate::orphans::key(INO), Vec::new()),
            bad: alloc::vec![
                (
                    "an orphan item with a body",
                    crate::orphans::key(INO),
                    alloc::vec![0],
                ),
                (
                    "an orphan item under another object",
                    BtrfsKey::new(INO, crate::orphans::ORPHAN_ITEM_KEY, INO),
                    Vec::new(),
                ),
            ],
        },
    ])
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_inode_items);

fn smoke_btrfs_check_directory_items() -> TestResult {
    let to = BtrfsKey::new(301, format::INODE_ITEM_KEY, 0);
    let none = BtrfsKey::new(0, 0, 0);
    let hash = |name: &[u8]| u64::from(checksum::name_hash(name));
    let key = BtrfsKey::new(INO, format::DIR_ITEM_KEY, hash(b"name"));
    let index = BtrfsKey::new(INO, format::DIR_INDEX_KEY, 2);
    let attr = BtrfsKey::new(INO, format::XATTR_ITEM_KEY, hash(b"user.a"));
    let good = entry(to, format::FT_REG_FILE, b"name", b"");
    let xattr = entry(none, format::FT_XATTR, b"user.a", b"value");
    let subvolume = |id| {
        let location = BtrfsKey::new(id, format::ROOT_ITEM_KEY, u64::MAX);
        entry(location, format::FT_DIR, b"name", b"")
    };
    run(alloc::vec![
        Case {
            owner: 5,
            before: inode(),
            good: (key, good.clone()),
            bad: alloc::vec![
                ("a name under another hash", key, {
                    entry(to, format::FT_REG_FILE, b"nome", b"")
                }),
                ("an entry that ends early", key, good[..33].to_vec()),
                (
                    "part of an entry after one",
                    key,
                    [good.as_slice(), &good[..29]].concat(),
                ),
                ("a value in a directory", key, {
                    entry(to, format::FT_REG_FILE, b"name", b"v")
                }),
                ("the type 0", key, entry(to, 0, b"name", b"")),
                ("the type of an xattr", key, {
                    entry(to, format::FT_XATTR, b"name", b"")
                }),
                ("a type past the last", key, entry(to, 9, b"name", b"")),
                ("an entry of an extent", key, {
                    let location = BtrfsKey::new(301, format::EXTENT_DATA_KEY, 0);
                    entry(location, format::FT_REG_FILE, b"name", b"")
                }),
                ("an entry of no inode", key, {
                    let location = BtrfsKey::new(12, format::INODE_ITEM_KEY, 0);
                    entry(location, format::FT_REG_FILE, b"name", b"")
                }),
                (
                    "an entry of the extent tree",
                    key,
                    subvolume(format::EXTENT_TREE_OBJECTID),
                ),
                (
                    "an entry of an inode that is not there",
                    BtrfsKey::new(INO + 1, format::DIR_ITEM_KEY, hash(b"name")),
                    good.clone(),
                ),
            ],
        },
        // An index names no hash, and a subvolume is an entry like any other.
        Case {
            owner: 5,
            before: inode(),
            good: (index, subvolume(300)),
            bad: Vec::new(),
        },
        Case {
            owner: 5,
            before: inode(),
            good: (attr, xattr.clone()),
            bad: alloc::vec![
                ("an xattr with a location", attr, {
                    entry(to, format::FT_XATTR, b"user.a", b"value")
                }),
                ("an xattr of a file's type", attr, {
                    entry(none, format::FT_REG_FILE, b"user.a", b"")
                }),
                (
                    "a value past its xattr",
                    attr,
                    xattr[..xattr.len() - 1].to_vec(),
                ),
            ],
        },
    ])
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_directory_items);

fn smoke_btrfs_check_file_extents_and_checksums() -> TestResult {
    let key = BtrfsKey::new(INO, format::EXTENT_DATA_KEY, 2 * SECTOR);
    let first = BtrfsKey::new(INO, format::EXTENT_DATA_KEY, 0);
    let good = extent(SECTOR);
    let mut inline = alloc::vec![0u8; 24];
    inline[8] = 3; // ram_bytes
    let after_two_sectors = || {
        let mut before = inode();
        before.push((first, extent(2 * SECTOR)));
        before
    };
    let csum = |offset| {
        BtrfsKey::new(
            format::EXTENT_CSUM_OBJECTID,
            format::EXTENT_CSUM_KEY,
            offset,
        )
    };
    let unaligned = |at| with(&good, at, &(SECTOR + 1).to_le_bytes());
    run(alloc::vec![
        Case {
            owner: 5,
            before: after_two_sectors(),
            good: (key, good.clone()),
            bad: alloc::vec![
                (
                    "an extent between sectors",
                    BtrfsKey::new(INO, format::EXTENT_DATA_KEY, 2 * SECTOR + 1),
                    good.clone(),
                ),
                (
                    "overlapping extents",
                    BtrfsKey::new(INO, format::EXTENT_DATA_KEY, SECTOR),
                    good.clone(),
                ),
                (
                    "an extent without its inode",
                    BtrfsKey::new(INO + 1, format::EXTENT_DATA_KEY, 0),
                    good.clone(),
                ),
                ("an extent item that ends early", key, good[..20].to_vec()),
                ("a short extent item", key, good[..52].to_vec()),
                ("an unknown extent type", key, with(&good, 20, &[3])),
                ("an unknown compression", key, with(&good, 16, &[4])),
                ("an encrypted extent", key, with(&good, 17, &[1])),
                ("an inline extent further in", key, inline.clone()),
                ("part of a sector decoded", key, unaligned(8)),
                ("a disk address between sectors", key, unaligned(21)),
                ("part of a sector on disk", key, unaligned(29)),
                ("an offset between sectors", key, unaligned(37)),
                ("part of a sector in the file", key, unaligned(45)),
                (
                    "an extent past the largest offset",
                    key,
                    with(&good, 45, &(u64::MAX - SECTOR + 1).to_le_bytes()),
                ),
            ],
        },
        Case {
            owner: 5,
            before: inode(),
            good: (first, inline.clone()),
            bad: alloc::vec![("an inline extent of another size", first, {
                with(&inline, 8, &[4])
            })],
        },
        Case {
            owner: format::CSUM_TREE_OBJECTID,
            before: alloc::vec![(csum(SECTOR), alloc::vec![0; 8])],
            good: (csum(3 * SECTOR), alloc::vec![0; 4]),
            bad: alloc::vec![
                ("overlapping checksums", csum(2 * SECTOR), alloc::vec![0; 4]),
                (
                    "checksums between sectors",
                    csum(3 * SECTOR + 1),
                    alloc::vec![0; 4],
                ),
                ("part of a checksum", csum(3 * SECTOR), alloc::vec![0; 5]),
            ],
        },
    ])
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_check_file_extents_and_checksums
);

fn smoke_btrfs_check_root_items() -> TestResult {
    let mut good = alloc::vec![0u8; 439];
    good[160..168].copy_from_slice(&GENERATION.to_le_bytes());
    good[176..184].copy_from_slice(&(1u64 << 20).to_le_bytes());
    good[216..220].copy_from_slice(&1u32.to_le_bytes());
    let key = BtrfsKey::new(256, format::ROOT_ITEM_KEY, 0);
    let future = (GENERATION + 2).to_le_bytes();
    let reloc = |offset| BtrfsKey::new((-8i64) as u64, format::ROOT_ITEM_KEY, offset);
    run(alloc::vec![
        Case {
            owner: format::ROOT_TREE_OBJECTID,
            before: Vec::new(),
            good: (key, good.clone()),
            bad: alloc::vec![
                ("a short root item", key, good[..438].to_vec()),
                ("a generation of the future", key, with(&good, 160, &future)),
                ("a snapshot of the future", key, with(&good, 200, &future)),
                (
                    "a second generation of the future",
                    key,
                    with(&good, 239, &future)
                ),
                ("a root between sectors", key, with(&good, 176, &[1])),
                ("a root of level 8", key, with(&good, 238, &[8])),
                ("a deletion at level 8", key, with(&good, 237, &[8])),
                ("a deletion at a leaf", key, with(&good, 220, &[1])),
                ("unknown root flags", key, with(&good, 208, &[2])),
                (
                    "a tree with the id 0",
                    BtrfsKey::new(0, format::ROOT_ITEM_KEY, 0),
                    good.clone(),
                ),
                ("a relocation of no subvolume", reloc(2), good.clone()),
            ],
        },
        // As they were before there were subvolume UUIDs.
        Case {
            owner: format::ROOT_TREE_OBJECTID,
            before: Vec::new(),
            good: (reloc(5), good[..239].to_vec()),
            bad: Vec::new(),
        },
    ])
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_root_items);

/// A tree that is never empty is not, a block was written whole, and what no
/// reader would take is not written.
fn smoke_btrfs_check_block_before_it_is_used() -> TestResult {
    let ok = |node: &[u8]| check_block(node, &limits()).is_ok();
    let log = leaf(format::TREE_LOG_OBJECTID, &[]);
    if !ok(&log) || !ok(&leaf(format::CSUM_TREE_OBJECTID, &[])) {
        return TestResult::Fail("an empty tree was refused");
    }
    for owner in [0, 1, 2, 3, 4, 5, (-9i64) as u64] {
        if ok(&leaf(owner, &[])) {
            return TestResult::Fail("an empty leaf of a tree that is never empty passed");
        }
    }
    let mut unwritten = log;
    unwritten[56] = 0;
    if ok(&unwritten) {
        return TestResult::Fail("a block without the written flag passed");
    }

    let device = writable_sparse(FIXTURE_MANYFILES_SPARSE);
    let vol = match mount_writable(device.clone()) {
        Ok(vol) if vol.supports_writes() => vol,
        _ => return TestResult::Fail("the fixture did not mount writable"),
    };
    let (root, _) = vol.fs_tree_root();
    let before = device.overlay.lock().clone();
    let mut bad = leaf(5, &[(inode_key(), &[0; 8])]);
    bad[48..56].copy_from_slice(&root.to_le_bytes());
    if poll_once(vol.write_node(root, &bad)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("a block that no reader would take was written");
    }
    if *device.overlay.lock() != before {
        return TestResult::Fail("a refused block reached the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_check_block_before_it_is_used
);
