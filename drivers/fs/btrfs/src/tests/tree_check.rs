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
        incompat: format::INCOMPAT_SKINNY_METADATA,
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

/// `btrfs_chunk` at 1 MiB of `kind` with `stripes` stripes.
fn chunk(kind: u64, stripes: u16, sub_stripes: u16) -> Vec<u8> {
    let mut body = alloc::vec![0u8; 48 + 32 * usize::from(stripes)];
    for (at, value) in [(0, 8u64 << 20), (8, 3), (16, 64 << 10), (24, kind)] {
        body[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    body[40..44].copy_from_slice(&(SECTOR as u32).to_le_bytes());
    body[44..46].copy_from_slice(&stripes.to_le_bytes());
    body[46..48].copy_from_slice(&sub_stripes.to_le_bytes());
    body
}

fn smoke_btrfs_check_chunk_items() -> TestResult {
    use format::{
        BLOCK_GROUP_DATA as DATA, BLOCK_GROUP_DUP as DUP, BLOCK_GROUP_METADATA as METADATA,
        BLOCK_GROUP_RAID1 as RAID1, BLOCK_GROUP_RAID10 as RAID10, BLOCK_GROUP_RAID6 as RAID6,
        BLOCK_GROUP_SYSTEM as SYSTEM,
    };
    let at = |logical| BtrfsKey::new(256, format::CHUNK_ITEM_KEY, logical);
    let key = at(1 << 20);
    let good = chunk(DATA, 1, 0);
    let dev_key = BtrfsKey::new(1, format::DEV_ITEM_KEY, 1);
    let mut device = alloc::vec![0u8; 98];
    for (at, value) in [(0, 1u64), (8, 1 << 30), (16, 1 << 20)] {
        device[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let chunks = |good: Vec<u8>, bad| Case {
        owner: format::CHUNK_TREE_OBJECTID,
        before: Vec::new(),
        good: (key, good),
        bad,
    };
    run(alloc::vec![
        chunks(
            good.clone(),
            alloc::vec![
                ("a chunk between sectors", at(1), good.clone()),
                (
                    "a chunk past the largest address",
                    at(u64::MAX - SECTOR + 1),
                    good.clone(),
                ),
                ("a chunk without a length", key, with(&good, 0, &[0; 8])),
                ("part of a sector in a chunk", key, with(&good, 0, &[1])),
                ("a chunk without stripes", key, chunk(DATA, 0, 0)),
                ("a stripe that is not there", key, with(&good, 44, &[2])),
                ("another stripe length", key, with(&good, 18, &[2])),
                ("another sector size", key, with(&good, 41, &[32])),
                ("a chunk without a type", key, chunk(0, 1, 0)),
                ("a chunk of an unknown type", key, {
                    chunk(DATA | (1 << 11), 1, 0)
                }),
                ("two profiles", key, chunk(DATA | DUP | RAID1, 2, 0)),
                ("system and data", key, chunk(SYSTEM | DATA, 1, 0)),
                ("a mixed chunk", key, chunk(METADATA | DATA, 1, 0)),
                ("two single stripes", key, chunk(DATA, 2, 0)),
                ("a mirror of one", key, chunk(DATA | RAID1, 1, 0)),
                ("a mirror of three", key, chunk(DATA | RAID1, 3, 0)),
                ("two stripes with two parities", key, {
                    chunk(DATA | RAID6, 2, 0)
                }),
                ("half a mirror in a stripe", key, {
                    chunk(DATA | RAID10, 5, 2)
                }),
                ("a mirror without halves", key, {
                    chunk(DATA | RAID10, 4, 1)
                }),
            ],
        ),
        chunks(chunk(SYSTEM | DUP, 2, 0), Vec::new()),
        chunks(chunk(METADATA | RAID10, 4, 2), Vec::new()),
        chunks(chunk(METADATA | RAID6, 3, 0), Vec::new()),
        Case {
            owner: format::CHUNK_TREE_OBJECTID,
            before: Vec::new(),
            good: (dev_key, device.clone()),
            bad: alloc::vec![
                ("a short device item", dev_key, device[..97].to_vec()),
                ("another device's id", dev_key, with(&device, 0, &[2])),
                (
                    "more in use than there is",
                    dev_key,
                    with(&device, 16, &(2u64 << 30).to_le_bytes()),
                ),
                (
                    "a device under another object",
                    BtrfsKey::new(2, format::DEV_ITEM_KEY, 1),
                    device.clone(),
                ),
            ],
        },
    ])
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_chunk_items);

/// An extent item: `refs`, a generation, `flags` and `inline` references.
fn extent_item(refs: u64, flags: u64, inline: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for value in [refs, GENERATION, flags] {
        body.extend_from_slice(&value.to_le_bytes());
    }
    body.extend(inline.iter().flat_map(|bytes| bytes.iter()));
    body
}

/// An inline reference of type `kind`: its words, and a count.
fn inline_ref(kind: u8, words: &[u64], count: Option<u32>) -> Vec<u8> {
    let mut body = alloc::vec![kind];
    for word in words {
        body.extend_from_slice(&word.to_le_bytes());
    }
    body.extend(count.into_iter().flat_map(u32::to_le_bytes));
    body
}

fn smoke_btrfs_check_extent_items() -> TestResult {
    const DATA: u64 = 1;
    const BLOCK: u64 = 2;
    const FULL: u64 = 1 << 8;
    let at = 1u64 << 20;
    let block = BtrfsKey::new(at, format::METADATA_ITEM_KEY, 1);
    let data = BtrfsKey::new(at, format::EXTENT_ITEM_KEY, 2 * SECTOR);
    let tree = |root: u64| inline_ref(176, &[root], None);
    let of_file = |root: u64, ino: u64, offset: u64, count| {
        inline_ref(178, &[root, ino, offset], Some(count))
    };
    let in_leaf = |parent: u64, count| inline_ref(184, &[parent], Some(count));
    let shared = inline_ref(182, &[8 * SECTOR], None);
    let one = |reference: Vec<u8>| extent_item(1, DATA, &[&reference]);
    let good = extent_item(3, DATA, &[&of_file(5, 257, 0, 2), &in_leaf(SECTOR, 1)]);
    let blocks = extent_item(3, BLOCK, &[&tree(300), &tree(257), &shared]);
    let keyed = |kind, offset| BtrfsKey::new(at, kind, offset);
    let count_and = |body: Vec<u8>| body[1..].to_vec();
    run(alloc::vec![
        Case {
            owner: format::EXTENT_TREE_OBJECTID,
            before: alloc::vec![(
                BtrfsKey::new(at - SECTOR, format::METADATA_ITEM_KEY, 0),
                extent_item(1, BLOCK, &[&tree(5)]),
            )],
            good: (data, good.clone()),
            bad: alloc::vec![
                ("a short extent item", data, good[..23].to_vec()),
                (
                    "overlapping extents",
                    BtrfsKey::new(at - SECTOR, format::METADATA_ITEM_KEY, 1),
                    extent_item(1, BLOCK, &[&tree(5)]),
                ),
                (
                    "part of a sector",
                    BtrfsKey::new(at, format::EXTENT_ITEM_KEY, SECTOR + 1),
                    good.clone(),
                ),
                (
                    "a data extent between sectors",
                    BtrfsKey::new(at + 1, format::EXTENT_ITEM_KEY, SECTOR),
                    good.clone(),
                ),
                ("neither data nor a block", data, extent_item(1, 0, &[])),
                ("data and a block", data, extent_item(1, 3, &[])),
                ("data with a block's flag", data, {
                    extent_item(1, DATA | FULL, &[])
                }),
                (
                    "a block of another length",
                    data,
                    extent_item(1, BLOCK, &[])
                ),
                ("data under a block's key", block, good.clone()),
                (
                    "a generation of the future",
                    data,
                    with(&good, 8, &(GENERATION + 2).to_le_bytes()),
                ),
                (
                    "a reference that ends early",
                    data,
                    good[..good.len() - 1].to_vec(),
                ),
                (
                    "an unknown reference",
                    data,
                    one(inline_ref(175, &[5], None))
                ),
                ("more references than counted", data, {
                    extent_item(2, DATA, &[&of_file(5, 257, 0, 3)])
                }),
                ("references out of order", data, {
                    let (leaf, file) = (in_leaf(SECTOR, 1), of_file(5, 257, 0, 1));
                    extent_item(2, DATA, &[&leaf, &file])
                }),
                ("parents out of order", data, {
                    let (low, high) = (in_leaf(SECTOR, 1), in_leaf(2 * SECTOR, 1));
                    extent_item(2, DATA, &[&low, &high])
                }),
                ("a parent between sectors", data, one(in_leaf(7, 1))),
                ("a parent without references", data, one(in_leaf(SECTOR, 0))),
                (
                    "a file without references",
                    data,
                    one(of_file(5, 257, 0, 0))
                ),
                (
                    "a file of the extent tree",
                    data,
                    one(of_file(2, 257, 0, 1))
                ),
                ("a reference of no inode", data, one(of_file(5, 255, 0, 1))),
                (
                    "a reference between sectors",
                    data,
                    one(of_file(5, 257, 1, 1))
                ),
            ],
        },
        Case {
            owner: format::EXTENT_TREE_OBJECTID,
            before: Vec::new(),
            good: (block, blocks.clone()),
            bad: alloc::vec![(
                "a block of level 8",
                BtrfsKey::new(at, format::METADATA_ITEM_KEY, 8),
                blocks,
            )],
        },
        Case {
            owner: format::EXTENT_TREE_OBJECTID,
            before: Vec::new(),
            good: (keyed(176, 5), Vec::new()),
            bad: alloc::vec![
                ("a tree's reference with a body", keyed(176, 5), {
                    alloc::vec![0]
                }),
                ("a parent between sectors", keyed(182, 5), Vec::new()),
                ("a shared reference without a count", keyed(184, SECTOR), {
                    Vec::new()
                }),
            ],
        },
        Case {
            owner: format::EXTENT_TREE_OBJECTID,
            before: Vec::new(),
            good: (keyed(178, 77), count_and(of_file(257, 300, SECTOR, 1))),
            bad: alloc::vec![
                ("an empty data reference", keyed(178, 77), Vec::new()),
                ("a data reference of no inode", keyed(178, 77), {
                    count_and(of_file(257, 3, SECTOR, 1))
                }),
                ("a data reference that counts 0", keyed(178, 77), {
                    count_and(of_file(257, 300, SECTOR, 0))
                }),
            ],
        },
    ])
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_extent_items);

fn smoke_btrfs_check_space_items() -> TestResult {
    let start = 1u64 << 20;
    let length = 1u64 << 20;
    let key = |kind, at, len| BtrfsKey::new(at, kind, len);
    let group_key = key(format::BLOCK_GROUP_ITEM_KEY, start, length);
    let group = |used: u64, chunk: u64, flags: u64| {
        let mut body = Vec::new();
        for value in [used, chunk, flags] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body
    };
    let info_key = key(format::FREE_SPACE_INFO_KEY, start, length);
    let info = |extents: u32, flags: u32| {
        let mut body = extents.to_le_bytes().to_vec();
        body.extend_from_slice(&flags.to_le_bytes());
        body
    };
    let free = |at, len| key(format::FREE_SPACE_EXTENT_KEY, at, len);
    let bits = |at, len| key(format::FREE_SPACE_BITMAP_KEY, at, len);
    let mut dev_extent = Vec::new();
    for value in [3, 256, start, length, 0, 0] {
        dev_extent.extend_from_slice(&u64::to_le_bytes(value));
    }
    let on_device = |physical| key(format::DEV_EXTENT_KEY, 1, physical);
    run(alloc::vec![
        Case {
            owner: format::BLOCK_GROUP_TREE_OBJECTID,
            before: Vec::new(),
            good: (group_key, group(length, 256, 1)),
            bad: alloc::vec![
                (
                    "a block group without a length",
                    key(format::BLOCK_GROUP_ITEM_KEY, start, 0),
                    group(0, 256, 1),
                ),
                ("more in use than there is", group_key, {
                    group(length + 1, 256, 1)
                }),
                ("another object's chunk", group_key, group(0, 257, 1)),
                ("a block group without a type", group_key, group(0, 256, 0)),
                ("system and data", group_key, group(0, 256, 3)),
                ("two profiles", group_key, group(0, 256, 1 | 16 | 32)),
                ("a short block group item", group_key, {
                    group(0, 256, 1)[..23].to_vec()
                }),
            ],
        },
        Case {
            owner: format::DEV_TREE_OBJECTID,
            before: alloc::vec![(on_device(start), dev_extent.clone())],
            good: (on_device(start + length), dev_extent.clone()),
            bad: alloc::vec![
                (
                    "overlapping device extents",
                    on_device(start + SECTOR),
                    dev_extent.clone(),
                ),
                (
                    "a device extent between sectors",
                    on_device(start + length + 1),
                    dev_extent.clone(),
                ),
                (
                    "a device extent of another tree",
                    on_device(start + length),
                    with(&dev_extent, 0, &[4]),
                ),
                (
                    "a short device extent",
                    on_device(start + length),
                    dev_extent[..47].to_vec(),
                ),
            ],
        },
        Case {
            owner: format::FREE_SPACE_TREE_OBJECTID,
            before: Vec::new(),
            good: (info_key, info(256, 0)),
            bad: alloc::vec![
                ("more free extents than sectors", info_key, info(257, 0)),
                ("unknown free-space flags", info_key, info(1, 2)),
                (
                    "a short free-space info",
                    info_key,
                    info(1, 0)[..7].to_vec()
                ),
                (
                    "a free-space info between sectors",
                    key(format::FREE_SPACE_INFO_KEY, start + 1, length),
                    info(1, 0),
                ),
            ],
        },
        Case {
            owner: format::FREE_SPACE_TREE_OBJECTID,
            before: alloc::vec![
                (info_key, info(2, 0)),
                (free(start, 2 * SECTOR), Vec::new()),
            ],
            good: (free(start + 3 * SECTOR, SECTOR), Vec::new()),
            bad: alloc::vec![
                (
                    "overlapping free space",
                    free(start + SECTOR, SECTOR),
                    Vec::new(),
                ),
                (
                    "free space without a length",
                    free(start + 3 * SECTOR, 0),
                    Vec::new(),
                ),
                (
                    "a free extent with a body",
                    free(start + 3 * SECTOR, SECTOR),
                    alloc::vec![0],
                ),
                (
                    "free space in two forms",
                    bits(start + 3 * SECTOR, SECTOR),
                    alloc::vec![1],
                ),
            ],
        },
        Case {
            owner: format::FREE_SPACE_TREE_OBJECTID,
            before: alloc::vec![(info_key, info(1, 1))],
            good: (bits(start, 9 * SECTOR), alloc::vec![1, 0]),
            bad: alloc::vec![
                (
                    "a bitmap of another size",
                    bits(start, 9 * SECTOR),
                    alloc::vec![1],
                ),
                (
                    "a bitmap past its block group",
                    bits(start, length + SECTOR),
                    alloc::vec![0; 33],
                ),
                (
                    "a free extent in a group of bitmaps",
                    free(start + SECTOR, SECTOR),
                    Vec::new(),
                ),
            ],
        },
        Case {
            owner: format::EXTENT_TREE_OBJECTID,
            before: Vec::new(),
            good: (key(PLAIN_KEY, start, 0), alloc::vec![7]),
            bad: alloc::vec![(
                "a stripe extent in a filesystem without them",
                key(230, start, SECTOR),
                alloc::vec![0; 16],
            )],
        },
    ])
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_space_items);

/// The system chunks of a superblock are valid chunks of that type.
fn smoke_btrfs_check_superblock_chunks() -> TestResult {
    let image = decode_sparse(FIXTURE_FST_SPARSE);
    let at = format::SUPERBLOCK_OFFSET as usize;
    let Ok(sb) = Superblock::decode(&image[at..at + format::SUPERBLOCK_SIZE]) else {
        return TestResult::Fail("the fixture's superblock does not decode");
    };
    let check = |sb: &Superblock| crate::tree_checker::check_sys_chunks(sb).is_ok();
    if !check(&sb) || ChunkMap::seed_from_superblock(&sb).is_err() {
        return TestResult::Fail("the fixture's system chunks were refused");
    }
    // The first chunk's type, stripe length and sector size, after its key.
    for (what, at, byte) in [
        ("a data chunk among the system chunks passed", 24, 1),
        ("a system chunk of another stripe length passed", 18, 2),
        ("a system chunk of another sector size passed", 41, 32),
    ] {
        let mut bad = sb.clone();
        bad.sys_chunk_array[format::DISK_KEY_SIZE + at] = byte;
        if check(&bad) || ChunkMap::seed_from_superblock(&bad).is_ok() {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_check_superblock_chunks);
