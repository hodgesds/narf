// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: fs/ext4/super.c (`ext4_load_super`),
// fs/ext4/ext4.h (`ext4_rec_len_from_disk`).
// Linux kernel credits: see LICENSES.md.

//! Filesystem blocks larger than a page, on disks whose blocks may be as
//! large, and block sizes that a disk or a feature does not allow.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::ram::RamBlockDevice;
use narf_filesystem::{FileOps, FsError, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use super::{build_ext2_image, ftype, poll_once, put_u16, put_u32};
use crate::dir::{check_dir_entry, rec_len_to_disk, splice};
use crate::htree::{
    dx_node_limit, dx_root_limit, hash_version, DX_NODE_HEAD_OFF, DX_ROOT_HEAD_OFF,
};
use crate::volume::Ext2Volume;
use narf_lib::tcb_arena::TcbArc;

const BS: usize = 65536;

/// 1 MiB in blocks of 64 KiB: superblock 0, descriptors 1, bitmaps 2 and 3,
/// inode table 4, root directory 5, and `data` of 10 bytes in block 6.
fn image() -> Vec<u8> {
    const BLOCKS: usize = 16;
    const INODES: usize = BS / 128;
    let mut img = vec![0u8; BLOCKS * BS];
    let sb = &mut img[1024..2048];
    put_u32(sb, 0, INODES as u32);
    put_u32(sb, 4, BLOCKS as u32);
    put_u32(sb, 12, BLOCKS as u32 - 7); // s_free_blocks_count
    put_u32(sb, 16, INODES as u32 - 12); // s_free_inodes_count
    put_u32(sb, 24, 6); // s_log_block_size
    put_u32(sb, 32, BLOCKS as u32); // s_blocks_per_group
    put_u32(sb, 40, INODES as u32); // s_inodes_per_group
    put_u16(sb, 56, 0xEF53);
    put_u32(sb, 76, 1); // s_rev_level
    put_u32(sb, 84, 11); // s_first_ino
    put_u16(sb, 88, 128); // s_inode_size
    for (at, value) in [(0, 2), (4, 3), (8, 4)] {
        put_u32(&mut img, BS + at, value);
    }
    put_u16(&mut img, BS + 12, BLOCKS as u16 - 7);
    put_u16(&mut img, BS + 14, INODES as u16 - 12);
    put_u16(&mut img, BS + 16, 1);
    // Blocks 0 to 6 are used, and what a bitmap has past the end.
    img[2 * BS..3 * BS].fill(0xFF);
    img[2 * BS] = 0x7F;
    img[2 * BS + 1] = 0;
    img[3 * BS..4 * BS].fill(0xFF);
    img[3 * BS..3 * BS + INODES / 8].fill(0);
    img[3 * BS] = 0xFF;
    img[3 * BS + 1] = 0x0F;
    let inode = |img: &mut [u8], number: usize, mode: u16, links: u16, size: u32, block: u32| {
        let at = 4 * BS + (number - 1) * 128;
        put_u16(img, at, mode);
        put_u32(img, at + 4, size);
        put_u16(img, at + 26, links);
        put_u32(img, at + 28, (BS / 512) as u32);
        put_u32(img, at + 40, block);
    };
    inode(&mut img, 2, 0x4000 | 0o755, 2, BS as u32, 5);
    inode(&mut img, 12, 0x8000 | 0o644, 1, 10, 6);
    let root = &mut img[5 * BS..6 * BS];
    splice::make_empty_dir(root, 2, 2);
    let _ = splice::insert_entry(root, 12, b"data", ftype::REGULAR);
    img[6 * BS..6 * BS + 10].copy_from_slice(b"page cache");
    img
}

/// [`image`] with an index of two levels in the root directory: its root in
/// block 5, the only node in block 7, and the only leaf in block 8.
fn indexed_image() -> Vec<u8> {
    let mut img = image();
    put_u32(&mut img, 1024 + 12, 7); // s_free_blocks_count
    put_u32(&mut img, 1024 + 92, 0x20); // dir_index
    put_u16(&mut img, BS + 12, 7);
    img[2 * BS] = 0xFF;
    img[2 * BS + 1] = 1;
    let inode = 4 * BS + 128;
    put_u32(&mut img, inode + 4, 3 * BS as u32);
    put_u32(&mut img, inode + 28, (3 * BS / 512) as u32);
    put_u32(&mut img, inode + 32, 0x1000); // EXT4_INDEX_FL
    put_u32(&mut img, inode + 44, 7);
    put_u32(&mut img, inode + 48, 8);

    let root = &mut img[5 * BS..6 * BS];
    splice::make_empty_dir(root, 2, 2);
    // `dx_root_info`: the hash, its own length, and one level of nodes.
    root[28..31].copy_from_slice(&[hash_version::HALF_MD4, 8, 1]);
    put_u16(root, DX_ROOT_HEAD_OFF, dx_root_limit(BS, false));
    put_u16(root, DX_ROOT_HEAD_OFF + 2, 1);
    put_u32(root, DX_ROOT_HEAD_OFF + 4, 1);
    let node = &mut img[7 * BS..8 * BS];
    node[4..6].copy_from_slice(&rec_len_to_disk(BS));
    put_u16(node, DX_NODE_HEAD_OFF, dx_node_limit(BS, false));
    put_u16(node, DX_NODE_HEAD_OFF + 2, 1);
    put_u32(node, DX_NODE_HEAD_OFF + 4, 2);
    let leaf = &mut img[8 * BS..9 * BS];
    leaf[4..6].copy_from_slice(&rec_len_to_disk(BS));
    let _ = splice::insert_entry(leaf, 12, b"data", ftype::REGULAR);
    img
}

type Volume = TcbArc<Ext2Volume<RamBlockDevice>>;

fn mount(lbs: u32, img: Vec<u8>) -> Option<Result<Volume, FsError>> {
    let device = RamBlockDevice::from_image(lbs, img);
    poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0))
}

fn data_file(volume: &Volume) -> Result<TcbArc<dyn FileOps>, &'static str> {
    match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(file)) => Ok(file),
        _ => Err("lookup failed"),
    }
}

/// Bytes `[from, from + len)` of `file`.
fn read(file: &dyn FileOps, from: usize, len: usize) -> Result<Vec<u8>, &'static str> {
    let mut out = vec![0xEEu8; len];
    let mut done = 0;
    while done < len {
        match poll_once(file.read((from + done) as u64, &mut out[done..])) {
            Some(Ok(n)) if n > 0 => done += n,
            _ => return Err("read failed"),
        }
    }
    Ok(out)
}

fn round_trip(lbs: u32) -> Result<(), &'static str> {
    let Some(Ok(volume)) = mount(lbs, image()) else {
        return Err("mount failed");
    };
    let file = data_file(&volume)?;
    if read(&*file, 0, 10)? != b"page cache" {
        return Err("the file reads wrong");
    }
    // Into the second block, then cut inside it, pages before what it holds.
    let data: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8 + 1).collect();
    let mut done = 0;
    while done < data.len() {
        match poll_once(file.write((60_000 + done) as u64, &data[done..])) {
            Some(Ok(n)) if n > 0 => done += n,
            _ => return Err("write failed"),
        }
    }
    if !matches!(poll_once(volume.root().mkdir("sub")), Some(Ok(_))) {
        return Err("mkdir failed");
    }
    let sync = || matches!(poll_once(file.syncfs()), Some(Ok(())));
    if !sync() {
        return Err("syncfs failed");
    }
    for size in [70_000, 120_000] {
        if !matches!(poll_once(file.truncate(size)), Some(Ok(()))) {
            return Err("truncate failed");
        }
    }
    if !sync() {
        return Err("second syncfs failed");
    }
    // What the cache has, and what a new mount finds on the disk.
    let Some(Ok(again)) = mount(lbs, volume.device.snapshot()) else {
        return Err("second mount failed");
    };
    if !matches!(poll_once(again.root().lookup_dir_async("sub")), Some(Ok(_))) {
        return Err("the new directory was lost");
    }
    for file in [file, data_file(&again)?] {
        let got = read(&*file, 0, 120_000)?;
        if got[..10] != *b"page cache" || got[10..60_000].iter().any(|&b| b != 0) {
            return Err("the first block reads wrong");
        }
        if got[60_000..70_000] != data[..10_000] {
            return Err("the written data reads wrong");
        }
        if got[70_000..].iter().any(|&b| b != 0) {
            return Err("bytes that a truncate cut came back");
        }
    }
    Ok(())
}

fn smoke_ext4_blocks_above_page() -> TestResult {
    for lbs in [512, 16384, 65536] {
        if let Err(why) = round_trip(lbs) {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_blocks_above_page);

/// A name is found, added and removed through an index whose second level is
/// a block of 64 KiB: its fake record has the length that no 16 bits hold.
fn smoke_ext4_index_nodes_of_largest_block() -> TestResult {
    let Some(Ok(volume)) = mount(65536, indexed_image()) else {
        return TestResult::Fail("mount failed");
    };
    match data_file(&volume).and_then(|file| read(&*file, 0, 10)) {
        Ok(bytes) if bytes == b"page cache" => {}
        _ => return TestResult::Fail("a name was not found through the index"),
    }
    let root = volume.root();
    if !matches!(poll_once(root.mkdir("sub")), Some(Ok(_)))
        || !matches!(poll_once(root.lookup_dir_async("sub")), Some(Ok(_)))
    {
        return TestResult::Fail("a name was not added through the index");
    }
    if !matches!(poll_once(root.unlink("data")), Some(Ok(())))
        || !matches!(
            poll_once(root.lookup_async("data")),
            Some(Err(FsError::NotFound))
        )
    {
        return TestResult::Fail("a name was not removed through the index");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_index_nodes_of_largest_block);

/// "bad block size", and the features that need blocks of at most a page.
fn smoke_ext4_block_size_refusals() -> TestResult {
    let refused = |lbs, img| matches!(mount(lbs, img), Some(Err(FsError::InvalidData)));
    if !refused(2048, build_ext2_image(b"x")) {
        return TestResult::Fail("blocks smaller than those of the disk were mounted");
    }
    for (field, feature) in [(96, 0x1_0000), (100, 0x8000)] {
        let mut img = image();
        put_u32(&mut img, 1024 + field, feature);
        if !refused(512, img) {
            return TestResult::Fail("a feature without large blocks was mounted with them");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_block_size_refusals);

/// One record that fills a block of 64 KiB.
fn smoke_ext4_dirent_fills_largest_block() -> TestResult {
    let mut block = vec![0u8; BS];
    block[4..6].copy_from_slice(&rec_len_to_disk(BS));
    if block[4..6] != [0xFF, 0xFF] {
        return TestResult::Fail("a record of 64 KiB is written wrong");
    }
    for raw in [[0xFF, 0xFF], [0, 0]] {
        block[4..6].copy_from_slice(&raw);
        match check_dir_entry(&block, 0, 32) {
            Some(entry) if entry.rec_len as usize == BS => {}
            _ => return TestResult::Fail("a record of 64 KiB is read wrong"),
        }
        // Not in a smaller block, nor anywhere but at the start.
        if check_dir_entry(&block[..32768], 0, 32).is_some()
            || check_dir_entry(&[&block[..12], &block[..BS - 12]].concat(), 12, 32).is_some()
        {
            return TestResult::Fail("a record past its block was accepted");
        }
    }
    // Split by an insert, and one again after the delete.
    let first = splice::insert_entry(&mut block, 7, b"a", ftype::REGULAR);
    let second = splice::insert_entry(&mut block, 8, b"b", ftype::REGULAR);
    if first != (splice::InsertResult::Ok { offset: 0 })
        || second != (splice::InsertResult::Ok { offset: 12 })
        || splice::delete_entry(&mut block, 12).is_err()
        || block[4..6] != [0xFF, 0xFF]
    {
        return TestResult::Fail("a record of 64 KiB did not come back");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_dirent_fills_largest_block);
