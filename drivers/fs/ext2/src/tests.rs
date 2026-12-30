// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test entries for ext2.
//!
//! Two tiers:
//!  - Pure-logic smokes (superblock magic + block-size decode, dirent
//!    walker, inode-to-block-group math).
//!  - End-to-end mount + read against a heap-backed `RamBlockDevice`.
//!    The image is built byte-by-byte in `build_ext2_image` — the
//!    load-bearing proof that this driver is real, not paperware.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use super::dir::{ftype, parse_entry};
use super::group_desc::GroupDesc;
use super::inode::Inode;
use super::metadata_csum::{
    bitmap_checksum, crc32c, directory_block_checksum, extent_block_checksum, group_desc_checksum,
    htree_block_checksum, inode_checksum, seed, verify_extent_block_checksum,
    verify_group_desc_checksum, verify_htree_block_checksum, verify_inode_checksum,
    verify_superblock, write_bitmap_checksum, write_directory_block_checksum,
    write_extent_block_checksum, write_group_desc_checksum, write_htree_block_checksum,
    write_inode_checksum, write_superblock_checksum,
};
use super::superblock::Superblock;

// ── Pure-logic smokes ──────────────────────────────────────────────

fn smoke_ext2_superblock_magic_and_block_size() -> TestResult {
    // OSDev "Ext2 — Superblock": magic at offset 56, block size =
    // 1024 << s_log_block_size. We synthesise a 1024-byte superblock
    // with `s_log_block_size = 2` (4 KiB block) and verify the
    // decoder.
    let mut buf = vec![0u8; 1024];
    // s_inodes_count
    buf[0..4].copy_from_slice(&100u32.to_le_bytes());
    // s_blocks_count
    buf[4..8].copy_from_slice(&200u32.to_le_bytes());
    // s_first_data_block
    buf[20..24].copy_from_slice(&0u32.to_le_bytes());
    // s_log_block_size = 2 → 4096-byte blocks
    buf[24..28].copy_from_slice(&2u32.to_le_bytes());
    // s_blocks_per_group
    buf[32..36].copy_from_slice(&200u32.to_le_bytes());
    // s_inodes_per_group
    buf[40..44].copy_from_slice(&100u32.to_le_bytes());
    // s_magic
    buf[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());

    let sb = match Superblock::parse(&buf) {
        Some(s) => s,
        None => return TestResult::Fail("superblock parse failed"),
    };
    if sb.magic != 0xEF53 {
        return TestResult::Fail("magic mismatch");
    }
    if sb.block_size() != 4096 {
        return TestResult::Fail("block size != 4096 for log_block_size=2");
    }
    if sb.block_group_count() != 1 {
        return TestResult::Fail("expected exactly 1 block group");
    }

    // Wrong magic must reject.
    let mut bad = buf.clone();
    bad[56..58].copy_from_slice(&0u16.to_le_bytes());
    if Superblock::parse(&bad).is_some() {
        return TestResult::Fail("parse must reject wrong magic");
    }

    TestResult::Pass
}

fn smoke_ext4_csum_seed_validates_superblock() -> TestResult {
    // CRC32C's familiar wire-format test vector includes a final xor; ext4
    // chains the raw running state, so its equivalent seed convention leaves
    // the complement here.
    if crc32c(!0, b"123456789") != 0x1cf9_6d7c {
        return TestResult::Fail("CRC32C running-state convention mismatch");
    }

    let mut buf = vec![0u8; 1024];
    buf[0..4].copy_from_slice(&16u32.to_le_bytes());
    buf[4..8].copy_from_slice(&64u32.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..36].copy_from_slice(&64u32.to_le_bytes());
    buf[40..44].copy_from_slice(&16u32.to_le_bytes());
    buf[56..58].copy_from_slice(&0xef53u16.to_le_bytes());
    buf[96..100].copy_from_slice(
        &(super::superblock::incompat::EXTENTS | super::superblock::incompat::CSUM_SEED)
            .to_le_bytes(),
    );
    buf[100..104].copy_from_slice(&super::superblock::ro_compat::METADATA_CSUM.to_le_bytes());
    buf[104..120].copy_from_slice(b"narf-ext4-csum!!");
    buf[624..628].copy_from_slice(&0x4d3c_2b1au32.to_le_bytes());

    let sb = match Superblock::parse(&buf) {
        Some(sb) => sb,
        None => return TestResult::Fail("metadata-csum superblock did not parse"),
    };
    if !sb.has_metadata_csum() || !sb.uses_csum_seed() || seed(&sb) != 0x4d3c_2b1a {
        return TestResult::Fail("metadata-csum feature/seed decode mismatch");
    }
    // ext4 superblock checksum intentionally ignores csum_seed.
    let checksum = crc32c(!0, &buf[..0x3fc]);
    buf[0x3fc..0x400].copy_from_slice(&checksum.to_le_bytes());
    if !verify_superblock(&sb, &buf) {
        return TestResult::Fail("valid csum_seed superblock rejected");
    }
    buf[120] ^= 1;
    if verify_superblock(&sb, &buf) {
        return TestResult::Fail("corrupt csum_seed superblock accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_csum_seed_validates_superblock);

fn smoke_ext2_scratch_waitqueue_wakes_and_handoffs() -> TestResult {
    if super::volume::__test_scratch_waitqueue_wakes_and_handoffs() {
        TestResult::Pass
    } else {
        TestResult::Fail("ext2 scratch waitqueue lost a wake or cancellation handoff")
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_scratch_waitqueue_wakes_and_handoffs
);

fn smoke_ext4_csum_seed_metadata_writers_cover_checksum_fields() -> TestResult {
    let mut sb_bytes = vec![0u8; 1024];
    sb_bytes[56..58].copy_from_slice(&0xef53u16.to_le_bytes());
    sb_bytes[96..100].copy_from_slice(&super::superblock::incompat::CSUM_SEED.to_le_bytes());
    sb_bytes[100..104].copy_from_slice(&super::superblock::ro_compat::METADATA_CSUM.to_le_bytes());
    sb_bytes[624..628].copy_from_slice(&0x4d3c_2b1au32.to_le_bytes());
    let sb = match Superblock::parse(&sb_bytes) {
        Some(sb) => sb,
        None => return TestResult::Fail("checksummed superblock did not parse"),
    };

    let mut inode = vec![0x5a; 256];
    inode[100..104].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    inode[128..130].copy_from_slice(&32u16.to_le_bytes());
    let before = match inode_checksum(&sb, 42, &inode) {
        Some(v) => v,
        None => return TestResult::Fail("inode checksum unavailable"),
    };
    if write_inode_checksum(&sb, 42, &mut inode).is_none()
        || inode_checksum(&sb, 42, &inode) != Some(before)
        || !verify_inode_checksum(&sb, 42, &inode)
        || u16::from_le_bytes([inode[124], inode[125]]) != before as u16
        || u16::from_le_bytes([inode[130], inode[131]]) != (before >> 16) as u16
    {
        return TestResult::Fail("inode checksum fields were not written correctly");
    }

    let mut desc = vec![0x31; 64];
    let group_before = match group_desc_checksum(&sb, 7, &desc) {
        Some(v) => v,
        None => return TestResult::Fail("group descriptor checksum unavailable"),
    };
    if write_group_desc_checksum(&sb, 7, &mut desc).is_none()
        || group_desc_checksum(&sb, 7, &desc) != Some(group_before)
        || !verify_group_desc_checksum(&sb, 7, &desc)
    {
        return TestResult::Fail("group descriptor checksum was not stable");
    }
    let bitmap = [0x55; 64];
    if bitmap_checksum(&sb, &bitmap) == bitmap_checksum(&sb, &[0x56; 64]) {
        return TestResult::Fail("bitmap checksum did not cover bitmap bytes");
    }
    if write_bitmap_checksum(&sb, &mut desc, &bitmap, false).is_none()
        || u16::from_le_bytes([desc[0x18], desc[0x19]])
            != bitmap_checksum(&sb, &bitmap).expect("metadata checksum enabled") as u16
    {
        return TestResult::Fail("bitmap checksum was not written to descriptor");
    }

    let mut directory = vec![0u8; 1024];
    let tail = directory.len() - 12;
    directory[tail + 4..tail + 6].copy_from_slice(&12u16.to_le_bytes());
    directory[tail + 7] = 0xde;
    let dir_before = match directory_block_checksum(&sb, 42, 0x0102_0304, &directory) {
        Some(v) => v,
        None => return TestResult::Fail("directory checksum unavailable"),
    };
    if write_directory_block_checksum(&sb, 42, 0x0102_0304, &mut directory).is_none()
        || directory_block_checksum(&sb, 42, 0x0102_0304, &directory) != Some(dir_before)
    {
        return TestResult::Fail("directory checksum was not stable");
    }

    // One-level HTREE root: entry zero's hash word is the count/limit
    // overlay, and its block word immediately follows it.
    let mut htree = vec![0u8; 1024];
    htree[0..4].copy_from_slice(&42u32.to_le_bytes());
    htree[4..6].copy_from_slice(&12u16.to_le_bytes());
    htree[6] = 1;
    htree[7] = ftype::DIR;
    htree[8] = b'.';
    htree[12..16].copy_from_slice(&2u32.to_le_bytes());
    htree[16..18].copy_from_slice(&(1024u16 - 12).to_le_bytes());
    htree[18] = 2;
    htree[19] = ftype::DIR;
    htree[20..22].copy_from_slice(b"..");
    htree[28] = super::htree::hash_version::TEA;
    htree[29] = 8;
    let limit = ((1024 - 32 - 8) / 8) as u16;
    htree[32..34].copy_from_slice(&limit.to_le_bytes());
    htree[34..36].copy_from_slice(&2u16.to_le_bytes());
    htree[36..40].copy_from_slice(&1u32.to_le_bytes());
    htree[40..44].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    htree[44..48].copy_from_slice(&2u32.to_le_bytes());
    let dx_tail = 32 + limit as usize * 8;
    // A Linux directory converted from a leaf can retain these four
    // bytes of the old dirent tail in dx_tail.dt_reserved.
    let reserved = [12, 0, 0, 0xde];
    htree[dx_tail..dx_tail + 4].copy_from_slice(&reserved);
    let before = match htree_block_checksum(&sb, 42, 0x0102_0304, &htree) {
        Some(checksum) => checksum,
        None => return TestResult::Fail("HTREE checksum unavailable"),
    };
    if write_htree_block_checksum(&sb, 42, 0x0102_0304, &mut htree).is_none()
        || !verify_htree_block_checksum(&sb, 42, 0x0102_0304, &htree)
        || htree[dx_tail..dx_tail + 4] != reserved
        || u32::from_le_bytes(htree[dx_tail + 4..dx_tail + 8].try_into().unwrap()) != before
    {
        return TestResult::Fail("HTREE checksum writer did not round-trip");
    }
    htree[dx_tail] ^= 1;
    if verify_htree_block_checksum(&sb, 42, 0x0102_0304, &htree) {
        return TestResult::Fail("HTREE checksum accepted a changed reserved word");
    }
    htree[dx_tail] ^= 1;
    htree[40] ^= 1;
    if verify_htree_block_checksum(&sb, 42, 0x0102_0304, &htree) {
        return TestResult::Fail("HTREE checksum accepted a changed index entry");
    }

    // `EXT4_EXTENT_TAIL_OFFSET` follows `eh_max`: the block's last four
    // bytes at 4 KiB (340 entries), but 2040 of 2048 (169 entries).
    for (bs, max, tail) in [
        (4096usize, 340u16, 4092usize),
        (2048, 169, 2040),
        (1024, 84, 1020),
    ] {
        let mut extent = vec![0xa5; bs];
        extent[0..2].copy_from_slice(&0xf30au16.to_le_bytes());
        extent[2..4].copy_from_slice(&3u16.to_le_bytes());
        extent[4..6].copy_from_slice(&max.to_le_bytes());
        extent[6..8].fill(0);
        let extent_before = match extent_block_checksum(&sb, 42, 0x0102_0304, &extent) {
            Some(v) => v,
            None => return TestResult::Fail("extent checksum unavailable"),
        };
        let mut want = crc32c(seed(&sb), &42u32.to_le_bytes());
        want = crc32c(want, &0x0102_0304u32.to_le_bytes());
        want = crc32c(want, &extent[..tail]);
        if extent_before != want {
            return TestResult::Fail("extent checksum does not cover exactly the eh_max slots");
        }
        let after_tail = extent[tail + 4..].to_vec();
        if write_extent_block_checksum(&sb, 42, 0x0102_0304, &mut extent).is_none()
            || extent[tail..tail + 4] != want.to_le_bytes()
            || extent[tail + 4..] != after_tail[..]
            || !verify_extent_block_checksum(&sb, 42, 0x0102_0304, &extent)
        {
            return TestResult::Fail("extent checksum not stored at EXT4_EXTENT_TAIL_OFFSET");
        }
        extent[12] ^= 1;
        if verify_extent_block_checksum(&sb, 42, 0x0102_0304, &extent) {
            return TestResult::Fail("extent checksum accepted a changed entry");
        }
    }
    let mut superblock = sb_bytes;
    if write_superblock_checksum(&sb, &mut superblock).is_none()
        || !verify_superblock(&sb, &superblock)
    {
        return TestResult::Fail("superblock checksum writer did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_csum_seed_metadata_writers_cover_checksum_fields
);

fn smoke_ext2_dirent_walk_two_entries() -> TestResult {
    // Synthesise a 64-byte directory block with two entries:
    //   { inode=2, rec_len=12, name_len=1, file_type=DIR, name="." }
    //   { inode=3, rec_len=52, name_len=8, file_type=REG,
    //     name="hello.txt" + pad to 52 bytes }
    let mut buf = vec![0u8; 64];

    // Entry 0
    buf[0..4].copy_from_slice(&2u32.to_le_bytes());
    buf[4..6].copy_from_slice(&12u16.to_le_bytes());
    buf[6] = 1;
    buf[7] = ftype::DIR;
    buf[8] = b'.';
    // (bytes 9-11 are padding; rec_len = 12 advances past them)

    // Entry 1
    buf[12..16].copy_from_slice(&3u32.to_le_bytes());
    buf[16..18].copy_from_slice(&52u16.to_le_bytes());
    buf[18] = 8;
    buf[19] = ftype::REGULAR;
    buf[20..28].copy_from_slice(b"hi.world"); // 8 bytes
                                              // bytes 28..64 are padding

    // First entry
    let e0 = match parse_entry(&buf, 0) {
        Some(e) => e,
        None => return TestResult::Fail("entry 0 parse failed"),
    };
    if e0.inode != 2 || e0.rec_len != 12 || e0.name != b"." {
        return TestResult::Fail("entry 0 fields mismatch");
    }
    if e0.file_type != ftype::DIR {
        return TestResult::Fail("entry 0 file_type mismatch");
    }

    let e1 = match parse_entry(&buf, 12) {
        Some(e) => e,
        None => return TestResult::Fail("entry 1 parse failed"),
    };
    if e1.inode != 3 || e1.rec_len != 52 || e1.name != b"hi.world" {
        return TestResult::Fail("entry 1 fields mismatch");
    }
    if e1.file_type != ftype::REGULAR {
        return TestResult::Fail("entry 1 file_type mismatch");
    }

    // Out-of-bounds rec_len must fail
    let mut bad = vec![0u8; 16];
    bad[0..4].copy_from_slice(&5u32.to_le_bytes());
    bad[4..6].copy_from_slice(&100u16.to_le_bytes()); // rec_len too big
    bad[6] = 4;
    bad[7] = 1;
    if parse_entry(&bad, 0).is_some() {
        return TestResult::Fail("oversized rec_len must reject");
    }

    TestResult::Pass
}

fn smoke_ext2_inode_group_index_math() -> TestResult {
    // (inode - 1) / s_inodes_per_group = group index;
    // (inode - 1) % s_inodes_per_group = slot inside the group.
    // From the design paper §"Inodes".
    let inodes_per_group: u32 = 32;

    let pairs: &[(u32, u32, u32)] = &[
        (1, 0, 0),
        (2, 0, 1), // root
        (32, 0, 31),
        (33, 1, 0),
        (64, 1, 31),
        (65, 2, 0),
    ];
    for &(ino, group, idx) in pairs {
        let zero = ino - 1;
        let g = zero / inodes_per_group;
        let i = zero % inodes_per_group;
        if g != group || i != idx {
            return TestResult::Fail("inode group/index math wrong");
        }
    }

    TestResult::Pass
}

fn smoke_ext2_group_desc_parse() -> TestResult {
    // 32-byte group descriptor with hand-picked values.
    let mut buf = vec![0u8; 32];
    buf[0..4].copy_from_slice(&3u32.to_le_bytes()); // bg_block_bitmap
    buf[4..8].copy_from_slice(&4u32.to_le_bytes()); // bg_inode_bitmap
    buf[8..12].copy_from_slice(&5u32.to_le_bytes()); // bg_inode_table
    buf[12..14].copy_from_slice(&100u16.to_le_bytes()); // free blocks
    buf[14..16].copy_from_slice(&50u16.to_le_bytes()); // free inodes
    buf[16..18].copy_from_slice(&7u16.to_le_bytes()); // used dirs

    let gd = match GroupDesc::parse(&buf) {
        Some(g) => g,
        None => return TestResult::Fail("group desc parse failed"),
    };
    if gd.block_bitmap != 3
        || gd.inode_bitmap != 4
        || gd.inode_table != 5
        || gd.free_blocks_count != 100
        || gd.free_inodes_count != 50
        || gd.used_dirs_count != 7
    {
        return TestResult::Fail("group desc field mismatch");
    }
    TestResult::Pass
}

fn smoke_ext2_inode_parse_block_pointers() -> TestResult {
    // 128-byte inode with a directory mode + a couple of direct
    // block pointers + a single-indirect pointer.
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(&0x41EDu16.to_le_bytes()); // S_IFDIR | 0755
    buf[2..4].copy_from_slice(&0x5678u16.to_le_bytes()); // i_uid low
    buf[4..8].copy_from_slice(&1024u32.to_le_bytes()); // size
    buf[28..32].copy_from_slice(&2u32.to_le_bytes()); // i_blocks (sectors)
    buf[24..26].copy_from_slice(&0xdef0u16.to_le_bytes()); // i_gid low
    buf[120..122].copy_from_slice(&0x1234u16.to_le_bytes()); // i_uid high
    buf[122..124].copy_from_slice(&0x9abcu16.to_le_bytes()); // i_gid high
                                                             // i_block[0..14]
    let ptrs: [u32; 15] = [
        9, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 12 direct
        77, 0, 0, // single, double, triple
    ];
    for (i, p) in ptrs.iter().enumerate() {
        let off = 40 + i * 4;
        buf[off..off + 4].copy_from_slice(&p.to_le_bytes());
    }

    let inode = match Inode::parse(&buf) {
        Some(i) => i,
        None => return TestResult::Fail("inode parse failed"),
    };
    if !inode.is_dir() {
        return TestResult::Fail("S_IFDIR not detected");
    }
    if inode.size != 1024 {
        return TestResult::Fail("size mismatch");
    }
    if inode.uid != 0x1234_5678 || inode.gid != 0x9abc_def0 {
        return TestResult::Fail("32-bit inode owners mismatch");
    }
    if inode.block[0] != 9 || inode.block[1] != 10 || inode.block[12] != 77 {
        return TestResult::Fail("block pointer mismatch");
    }
    let mut encoded = vec![0u8; 128];
    inode.encode_into(&mut encoded);
    let reparsed = match Inode::parse(&encoded) {
        Some(inode) => inode,
        None => return TestResult::Fail("encoded inode did not parse"),
    };
    if reparsed.uid != inode.uid || reparsed.gid != inode.gid {
        return TestResult::Fail("32-bit inode owners did not encode round-trip");
    }
    TestResult::Pass
}

/// A file's on-disk `i_mtime` must survive to `stat`: the node builds
/// `Stat.mtime_cycles` from it via `ns_to_cycles`, and statx decodes that back
/// with `cycles_to_ns`. Regression guard for the bug where `stat_from_inode`
/// hardcoded `mtime_cycles: 0`, so every ext2 file reported mtime 1970.
fn smoke_ext2_stat_reports_real_mtime() -> TestResult {
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(&0x81A4u16.to_le_bytes()); // S_IFREG | 0644
    buf[4..8].copy_from_slice(&512u32.to_le_bytes()); // size
    let mtime_secs: u32 = 1_700_000_000; // a real (2023) timestamp, not 0
    buf[16..20].copy_from_slice(&mtime_secs.to_le_bytes()); // i_mtime
    let inode = match Inode::parse(&buf) {
        Some(i) => i,
        None => return TestResult::Fail("inode parse failed"),
    };
    if inode.mtime != mtime_secs {
        return TestResult::Fail("i_mtime not parsed from the inode");
    }
    // The exact encode the stat path uses…
    let cycles = narf_time::ns_to_cycles((inode.mtime as u64) * 1_000_000_000);
    if cycles == 0 {
        return TestResult::Fail("a real mtime encoded to 0 (the pre-fix bug)");
    }
    // …decoded the way statx does; whole-second inputs must round-trip to the
    // same second (allow sub-second conversion rounding).
    let decoded_ns = narf_time::cycles_to_ns(cycles);
    let expected_ns = (mtime_secs as u64) * 1_000_000_000;
    if decoded_ns.abs_diff(expected_ns) >= 1_000_000_000 {
        return TestResult::Fail("mtime did not round-trip through statx's cycles<->ns");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_superblock_magic_and_block_size
);
kernel_test_in!("drivers/fs/ext2", smoke_ext2_dirent_walk_two_entries);
kernel_test_in!("drivers/fs/ext2", smoke_ext2_stat_reports_real_mtime);
kernel_test_in!("drivers/fs/ext2", smoke_ext2_inode_group_index_math);
kernel_test_in!("drivers/fs/ext2", smoke_ext2_group_desc_parse);
kernel_test_in!("drivers/fs/ext2", smoke_ext2_inode_parse_block_pointers);

// ── End-to-end mount + read against RamBlockDevice ─────────────────

/// Synchronous-only future poll. RamBlockDevice's `submit` returns
/// `Ready` after the in-memory copy, so every ext2 op completes on
/// the first poll.
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: `raw_waker()` returns a RawWaker built from `VTAB`, whose clone
    // function returns another such RawWaker and whose wake/drop functions are
    // no-ops, so every vtable contract is upheld and the null data pointer is
    // never dereferenced.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local owned by this function and never moved again
    // after this point (it is only polled through the returned pin), so the
    // pinning guarantee holds for the rest of the function.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Write a 32-bit LE value to `buf` at `off`.
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

/// Build a minimal ext2 image:
///
/// - Block size: 1024
/// - 1 block group
/// - Layout (block index → contents):
///   - 0: boot/reserved
///   - 1: superblock (1024 bytes)
///   - 2: block group descriptor table (one 32-byte descriptor)
///   - 3: block bitmap (1 block)
///   - 4: inode bitmap (1 block)
///   - 5..=8: inode table (4 blocks → 32 inodes × 128 bytes)
///   - 9: root directory data
///   - 10: file data
///
/// Inode 2 = root directory (mode S_IFDIR, points to block 9).
/// Inode 12 = `data` file (mode S_IFREG, points to block 10).
/// The free counts mke2fs records, derived from the bitmaps of a
/// one-group, 1 KiB-block fixture (group from block 1, so `total - 1`
/// block bits): the group descriptor's and the superblock's. Linux sums the
/// descriptors into its free-cluster counter at mount, so a fixture that
/// leaves them 0 is a full filesystem to it (ENOSPC), and to NARF's
/// allocator, which skips a group whose descriptor says it has nothing free.
fn set_free_counts(img: &mut [u8], total_blocks: u32, inodes: u32) {
    const BS: usize = 1024;
    let clear = |base: usize, bits: u32| {
        (0..bits as usize)
            .filter(|&b| img[base + b / 8] & (1 << (b % 8)) == 0)
            .count() as u32
    };
    let free_blocks = clear(3 * BS, total_blocks - 1);
    let free_inodes = clear(4 * BS, inodes);
    put_u32(img, BS + 12, free_blocks);
    put_u32(img, BS + 16, free_inodes);
    put_u16(img, 2 * BS + 12, free_blocks as u16);
    put_u16(img, 2 * BS + 14, free_inodes as u16);
}

fn build_ext2_image(file_data: &[u8]) -> Vec<u8> {
    const BS: usize = 1024;
    const TOTAL_BLOCKS: u32 = 64;
    const INODES_PER_GROUP: u32 = 32;
    const INODE_SIZE: u16 = 128;
    const BLOCKS_PER_GROUP: u32 = 64;

    let mut img = vec![0u8; BS * TOTAL_BLOCKS as usize];

    // ── Superblock at byte 1024 ──────────────────────────────────
    let sb = &mut img[1024..2048];
    put_u32(sb, 0, INODES_PER_GROUP); // inodes_count (single group)
    put_u32(sb, 4, TOTAL_BLOCKS); // blocks_count
    put_u32(sb, 20, 1); // s_first_data_block (1-KiB blocks)
    put_u32(sb, 24, 0); // s_log_block_size = 0 → 1024 byte blocks
    put_u32(sb, 32, BLOCKS_PER_GROUP); // blocks_per_group
    put_u32(sb, 40, INODES_PER_GROUP); // inodes_per_group
    put_u16(sb, 56, 0xEF53); // magic
    put_u32(sb, 76, 1); // s_rev_level = 1 (so s_inode_size is honoured)
    put_u32(sb, 84, 11); // s_first_ino (rev-1 volumes must name it; Linux rejects < 11)
    put_u16(sb, 88, INODE_SIZE); // s_inode_size

    // ── Block group descriptor at start of block 2 ──────────────
    let gdt_off = 2 * BS;
    put_u32(&mut img, gdt_off, 3); // bg_block_bitmap
    put_u32(&mut img, gdt_off + 4, 4); // bg_inode_bitmap
    put_u32(&mut img, gdt_off + 8, 5); // bg_inode_table
    put_u16(&mut img, gdt_off + 12, 0); // free blocks (we don't track in this test)
    put_u16(&mut img, gdt_off + 14, 0); // free inodes
    put_u16(&mut img, gdt_off + 16, 1); // used dirs (root)

    // ── Block bitmap (block 3) — mark blocks 0..=10 as used ─────
    // (Bitmap is little-endian per byte, bit 0 = first block in the
    // group. We only need the read path to ignore it.)
    let bm_off = 3 * BS;
    img[bm_off] = 0xFF; // blocks 0..=7 used
    img[bm_off + 1] = 0x07; // blocks 8..=10 used

    // ── Inode bitmap (block 4) — mark inodes 1, 2, 12 used ──────
    // Inode bitmap is 1-bit-per-inode; bit 0 = inode 1.
    let ibm_off = 4 * BS;
    img[ibm_off] = 0b0000_0011; // inodes 1, 2 used
    img[ibm_off + 1] = 0b0000_1000; // inode 12 used (bit 3 of byte 1)

    // ── Inode table (blocks 5..=8) ──────────────────────────────
    let itab_off = 5 * BS;

    // Root directory inode (#2) sits at index 1 of the table.
    let root_off = itab_off + INODE_SIZE as usize;
    put_u16(&mut img, root_off, 0x4000 | 0o755); // S_IFDIR | 0755
    put_u16(&mut img, root_off + 26, 2); // i_links_count
    put_u32(&mut img, root_off + 4, BS as u32); // size = 1 block
    put_u32(&mut img, root_off + 28, (BS / 512) as u32); // i_blocks
                                                         // i_block[0] = 9 (data block for the root dir)
    put_u32(&mut img, root_off + 40, 9);

    // File inode (#12) at index 11.
    let file_off = itab_off + 11 * INODE_SIZE as usize;
    put_u16(&mut img, file_off, 0x8000 | 0o644); // S_IFREG | 0644
    put_u16(&mut img, file_off + 26, 1); // i_links_count
    put_u32(&mut img, file_off + 4, file_data.len() as u32); // size
    put_u32(
        &mut img,
        file_off + 28,
        file_data.len().div_ceil(512) as u32,
    );
    if !file_data.is_empty() {
        put_u32(&mut img, file_off + 40, 10); // i_block[0] = 10
    }

    // ── Root directory data (block 9) ───────────────────────────
    // Three entries, padded so every record starts on a 4-byte
    // boundary and the last record extends to the end of the block.
    let root_data = 9 * BS;
    let mut cursor = 0usize;

    // "." → inode 2
    {
        let off = root_data + cursor;
        put_u32(&mut img, off, 2);
        put_u16(&mut img, off + 4, 12); // rec_len
        img[off + 6] = 1; // name_len
        img[off + 7] = ftype::DIR;
        img[off + 8] = b'.';
        cursor += 12;
    }

    // ".." → inode 2 (root's parent is itself in this trivial image)
    {
        let off = root_data + cursor;
        put_u32(&mut img, off, 2);
        put_u16(&mut img, off + 4, 12);
        img[off + 6] = 2;
        img[off + 7] = ftype::DIR;
        img[off + 8] = b'.';
        img[off + 9] = b'.';
        cursor += 12;
    }

    // "data" → inode 12 — last record fills the rest of the block
    {
        let off = root_data + cursor;
        let name = b"data";
        let remaining = BS - cursor;
        put_u32(&mut img, off, 12);
        put_u16(&mut img, off + 4, remaining as u16);
        img[off + 6] = name.len() as u8;
        img[off + 7] = ftype::REGULAR;
        img[off + 8..off + 8 + name.len()].copy_from_slice(name);
    }

    // ── File data (block 10) ────────────────────────────────────
    if !file_data.is_empty() {
        let data_off = 10 * BS;
        img[data_off..data_off + file_data.len()].copy_from_slice(file_data);
    }

    set_free_counts(&mut img, TOTAL_BLOCKS, INODES_PER_GROUP);
    img
}

/// A two-group version of [`build_ext2_image`]: 64 blocks, 32 per group,
/// 32 inodes per group. Group 0 keeps the one-group layout (GDT block 2,
/// bitmaps 3/4, inode table 5..=8, root dir block 9, file data block 10);
/// group 1's bitmaps are 35/36 and its inode table is 37..=40. Only group
/// 0 holds inodes the mount reads, so group 1's table stays zeroed.
fn build_ext2_image_2group() -> Vec<u8> {
    const BS: usize = 1024;
    const INODES_PER_GROUP: u32 = 32;
    const BLOCKS_PER_GROUP: u32 = 32;

    let mut img = build_ext2_image(b"data");
    // The one-group builder wrote a 64-block group; re-declare the
    // geometry as two 32-block groups with twice the inodes.
    let sb = &mut img[1024..2048];
    put_u32(sb, 0, INODES_PER_GROUP * 2); // inodes_count
    put_u32(sb, 32, BLOCKS_PER_GROUP); // blocks_per_group

    // Group 1's descriptor follows group 0's in block 2.
    let gdt1 = 2 * BS + 32;
    put_u32(&mut img, gdt1, 35); // bg_block_bitmap
    put_u32(&mut img, gdt1 + 4, 36); // bg_inode_bitmap
    put_u32(&mut img, gdt1 + 8, 37); // bg_inode_table
    put_u16(&mut img, gdt1 + 16, 0); // used dirs

    // Group 1's bitmaps: mark nothing used; the mount never allocates.
    img
}

/// Extend the minimal image's root directory across two cache folios. The
/// first named entry remains in block 9; `late` is placed in block 15, with
/// valid empty dirents in between. This lets the I/O-counting smoke prove that
/// lookup stops at the matching folio instead of flattening the whole inode.
fn build_ext2_multi_folio_directory_image() -> Vec<u8> {
    const BS: usize = 1024;
    const INODE_SIZE: usize = 128;
    let mut img = build_ext2_image(b"folio directory");
    let root_off = 5 * BS + INODE_SIZE;
    put_u32(&mut img, root_off + 4, (6 * BS) as u32);
    put_u32(&mut img, root_off + 28, (6 * BS / 512) as u32);
    for (logical, physical) in [9u32, 11, 12, 13, 14, 15].into_iter().enumerate() {
        put_u32(&mut img, root_off + 40 + logical * 4, physical);
    }

    for physical in [11usize, 12, 13, 14] {
        let off = physical * BS;
        put_u16(&mut img, off + 4, BS as u16);
    }
    let late = 15 * BS;
    put_u32(&mut img, late, 12);
    put_u16(&mut img, late + 4, BS as u16);
    img[late + 6] = 4;
    img[late + 7] = ftype::REGULAR;
    img[late + 8..late + 12].copy_from_slice(b"late");
    img
}

fn smoke_ext2_mount_ramblock_round_trip() -> TestResult {
    // End-to-end: build a minimal ext2 image, wrap it in
    // RamBlockDevice, mount via Ext2Volume::mount, enumerate the
    // root directory, look up `data`, read its bytes. Proves the
    // cap-bound DMA layer + superblock/BGDT/inode/dir walk all
    // work end-to-end.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let payload = b"narf-ext2\n";
    let img = build_ext2_image(payload);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("Ext2Volume::mount failed"),
    };
    if volume.name() != "ext2" {
        return TestResult::Fail("expected ext2 name");
    }

    let root = volume.root();
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate_async failed"),
    };
    // Root has ".", "..", "data". The driver's enumerator returns
    // every non-zero-inode entry; check that "data" is present.
    if !entries
        .iter()
        .any(|(n, t)| n == "data" && *t == FileType::File)
    {
        return TestResult::Fail("enumerate did not list `data` as File");
    }

    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup_async data failed"),
    };
    if file.stat().size != payload.len() as u64 {
        return TestResult::Fail("stat.size mismatch");
    }
    let mut buf = [0u8; 16];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read failed"),
    };
    if n != payload.len() || &buf[..n] != payload {
        return TestResult::Fail("file content mismatch");
    }

    // NotFound for a missing name.
    use narf_filesystem::FsError;
    match poll_once(root.lookup_async("does-not-exist")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("lookup of missing name should NotFound"),
    }

    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_mount_ramblock_round_trip);

/// A mounted volume answers `FsInstance::reconfigure` — the step
/// `mount -o remount` reaches with the fstab's ext4 parameters. The volume
/// used to inherit the trait's `Unsupported` for every string, so
/// `systemd-remount-fs` failed -EINVAL on any fstab line with an ext4
/// option in it.
fn smoke_ext2_volume_reconfigure_takes_ext4_params() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, build_ext2_image(b"x"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("Ext2Volume::mount failed"),
    };
    if volume
        .reconfigure("commit=60,errors=remount-ro,discard")
        .is_err()
    {
        return TestResult::Fail("reconfigure refused fstab ext4 parameters");
    }
    // An unknown parameter is `InvalidData` -> -EINVAL, the errno
    // `vfs_parse_fs_param` reports for "Unknown parameter"; it used to be
    // `Unsupported`, which the mount path maps to -EOPNOTSUPP.
    match volume.reconfigure("commit=60,not_an_ext4_option") {
        Err(FsError::InvalidData) => TestResult::Pass,
        _ => TestResult::Fail("reconfigure accepted a parameter ext4 does not have"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_volume_reconfigure_takes_ext4_params
);

fn smoke_ext2_page_cache_reuses_1k_data_block() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_block::{
        ram::RamBlockDevice, BlockCompletion, BlockDevice, BlockFeature, BlockOp, BlockRequest,
        CancelResult, LbaRange,
    };
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    struct CountingBlock {
        inner: Arc<RamBlockDevice>,
        reads: AtomicUsize,
    }

    impl BlockDevice for CountingBlock {
        fn logical_block_size(&self) -> u32 {
            self.inner.logical_block_size()
        }
        fn physical_block_size(&self) -> u32 {
            self.inner.physical_block_size()
        }
        fn capacity_blocks(&self) -> u64 {
            self.inner.capacity_blocks()
        }
        fn supports(&self, feature: BlockFeature) -> bool {
            self.inner.supports(feature)
        }
        fn submit(
            &self,
            request: BlockRequest,
        ) -> impl core::future::Future<Output = BlockCompletion> + Send {
            if matches!(request.op, BlockOp::Read) {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.submit(request)
        }
        fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
            self.inner.flush()
        }
        fn discard(&self, range: LbaRange) -> impl core::future::Future<Output = ()> + Send {
            self.inner.discard(range)
        }
        fn cancel(&self, tag: u64) -> impl core::future::Future<Output = CancelResult> + Send {
            self.inner.cancel(tag)
        }
    }

    let device = Arc::new(CountingBlock {
        inner: RamBlockDevice::from_image(512, build_ext2_image(b"page cache")),
        reads: AtomicUsize::new(0),
    });
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut first = [0u8; 10];
    if !matches!(poll_once(file.read(0, &mut first)), Some(Ok(10))) {
        return TestResult::Fail("first read failed");
    }
    let reads_after_first = device.reads.load(Ordering::Relaxed);
    let mut second = [0u8; 10];
    if !matches!(poll_once(file.read(0, &mut second)), Some(Ok(10))) {
        return TestResult::Fail("second read failed");
    }
    if first != second || device.reads.load(Ordering::Relaxed) != reads_after_first {
        return TestResult::Fail("second read missed the cached 1 KiB ext block");
    }
    TestResult::Pass
}

/// A block write invalidates only the cache pages it covers. The volume used
/// to drop its whole clean page cache on every `write_byte_range`, so each
/// small metadata or data write forced every later read on the volume back to
/// the device — a Plasma login writing its caches to an ext4 home re-read
/// plasmashell's libraries page by page and sat on a black screen for minutes.
fn smoke_ext2_block_write_invalidates_only_its_pages() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_block::{
        ram::RamBlockDevice, BlockCompletion, BlockDevice, BlockFeature, BlockOp, BlockRequest,
        CancelResult, LbaRange,
    };
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    struct CountingBlock {
        inner: Arc<RamBlockDevice>,
        reads: AtomicUsize,
    }

    impl BlockDevice for CountingBlock {
        fn logical_block_size(&self) -> u32 {
            self.inner.logical_block_size()
        }
        fn physical_block_size(&self) -> u32 {
            self.inner.physical_block_size()
        }
        fn capacity_blocks(&self) -> u64 {
            self.inner.capacity_blocks()
        }
        fn supports(&self, feature: BlockFeature) -> bool {
            self.inner.supports(feature)
        }
        fn submit(
            &self,
            request: BlockRequest,
        ) -> impl core::future::Future<Output = BlockCompletion> + Send {
            if matches!(request.op, BlockOp::Read) {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.submit(request)
        }
        fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
            self.inner.flush()
        }
        fn discard(&self, range: LbaRange) -> impl core::future::Future<Output = ()> + Send {
            self.inner.discard(range)
        }
        fn cancel(&self, tag: u64) -> impl core::future::Future<Output = CancelResult> + Send {
            self.inner.cancel(tag)
        }
    }

    const BS: u64 = 1024;
    let device = Arc::new(CountingBlock {
        inner: RamBlockDevice::from_image(512, build_ext2_image(b"page cache")),
        reads: AtomicUsize::new(0),
    });
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    // Block 10 (4 KiB device page 2, blocks 8-11) through the block-device
    // mapping. File data has its own per-inode mapping, which device writes
    // do not touch — on Linux too, writing the block device under a mounted
    // filesystem is not coherent with the files' page cache.
    let mut block = [0u8; BS as usize];
    if !matches!(poll_once(volume.read_block(10, &mut block)), Some(Ok(()))) {
        return TestResult::Fail("first block read failed");
    }

    // Block 20 is device page 5, which block 10 does not share.
    if !matches!(
        poll_once(volume.write_byte_range(20 * BS, &[0xa5; 16])),
        Some(Ok(()))
    ) {
        return TestResult::Fail("write to an unrelated block failed");
    }
    let reads_before = device.reads.load(Ordering::Relaxed);
    if !matches!(poll_once(volume.read_block(10, &mut block)), Some(Ok(())))
        || &block[..10] != b"page cache"
    {
        return TestResult::Fail("read after an unrelated write failed");
    }
    if device.reads.load(Ordering::Relaxed) != reads_before {
        return TestResult::Fail("a write to another page evicted the cached block");
    }

    // A write over the block itself must not leave the old bytes cached.
    if !matches!(
        poll_once(volume.write_byte_range(10 * BS, b"PAGE")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("write over the cached block failed");
    }
    if !matches!(poll_once(volume.read_block(10, &mut block)), Some(Ok(())))
        || &block[..10] != b"PAGE cache"
    {
        return TestResult::Fail("a write over a cached block left the stale bytes visible");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_block_write_invalidates_only_its_pages
);
/// A page-cache miss holds only its own page's fill lock, and a write never
/// waits for fills: with a read of one page stalled at the device, a write to
/// another page completes at once. The fill lock used to be volume-wide and
/// the write took it for its whole device round trip, so one slow miss
/// stalled every write (and every other miss) on the volume. A fill that read
/// a page before a write landed must still not cache those old bytes.
fn smoke_ext2_write_does_not_wait_for_a_stalled_fill() -> TestResult {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::future::Future;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_block::{
        ram::RamBlockDevice, BlockCompletion, BlockDevice, BlockFeature, BlockOp, BlockRequest,
        CancelResult, LbaRange,
    };
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    /// Holds every read at the device while `held` is set.
    struct GatedBlock {
        inner: Arc<RamBlockDevice>,
        held: AtomicBool,
    }

    impl BlockDevice for GatedBlock {
        fn logical_block_size(&self) -> u32 {
            self.inner.logical_block_size()
        }
        fn physical_block_size(&self) -> u32 {
            self.inner.physical_block_size()
        }
        fn capacity_blocks(&self) -> u64 {
            self.inner.capacity_blocks()
        }
        fn supports(&self, feature: BlockFeature) -> bool {
            self.inner.supports(feature)
        }
        fn submit(
            &self,
            request: BlockRequest,
        ) -> impl core::future::Future<Output = BlockCompletion> + Send {
            let gated = matches!(request.op, BlockOp::Read);
            async move {
                if gated {
                    core::future::poll_fn(|_| {
                        if self.held.load(Ordering::Acquire) {
                            Poll::Pending
                        } else {
                            Poll::Ready(())
                        }
                    })
                    .await;
                }
                self.inner.submit(request).await
            }
        }
        fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
            self.inner.flush()
        }
        fn discard(&self, range: LbaRange) -> impl core::future::Future<Output = ()> + Send {
            self.inner.discard(range)
        }
        fn cancel(&self, tag: u64) -> impl core::future::Future<Output = CancelResult> + Send {
            self.inner.cancel(tag)
        }
    }

    fn noop_waker() -> Waker {
        fn raw() -> RawWaker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                raw()
            }
            unsafe fn noop(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: every vtable function is a no-op or rebuilds the same
        // RawWaker; the null data pointer is never dereferenced.
        unsafe { Waker::from_raw(raw()) }
    }

    const BS: u64 = 1024;
    let device = Arc::new(GatedBlock {
        inner: RamBlockDevice::from_image(512, build_ext2_image(b"page cache")),
        held: AtomicBool::new(false),
    });
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    // Stall a miss on block 40 (page 10, which nothing has read) at the
    // device.
    device.held.store(true, Ordering::Release);
    let mut buf = [0u8; BS as usize];
    let mut fill = Box::pin(volume.read_block(40, &mut buf));
    if fill.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the gated read completed without the device");
    }

    // Whole, aligned 512-byte sectors, so the writes need no read-modify-write
    // read (which the gate would hold).
    let sector = [0xa5u8; 512];
    let mut page_sector = [0xa5u8; 512];
    page_sector[..4].copy_from_slice(b"PAGE");
    // A write to another page (block 20, page 5) must not wait for it.
    let mut other = Box::pin(volume.write_byte_range(20 * BS, &sector));
    match other.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(_)) => return TestResult::Fail("write to another page failed"),
        Poll::Pending => return TestResult::Fail("a write waited behind a stalled fill"),
    }
    // A write over the page being filled lands while the fill is stalled.
    let mut over = Box::pin(volume.write_byte_range(40 * BS, &page_sector));
    if !matches!(over.as_mut().poll(&mut cx), Poll::Ready(Ok(()))) {
        return TestResult::Fail("write over the filling page did not complete");
    }

    // Release the device; the stalled fill finishes with whatever it read.
    device.held.store(false, Ordering::Release);
    let mut finished = false;
    for _ in 0..16 {
        if let Poll::Ready(r) = fill.as_mut().poll(&mut cx) {
            if r.is_err() {
                return TestResult::Fail("the stalled read failed");
            }
            finished = true;
            break;
        }
    }
    drop(fill);
    if !finished {
        return TestResult::Fail("the stalled read never finished after release");
    }

    // Whatever the racing fill read must not have been cached over the write.
    let mut after = [0u8; BS as usize];
    if !matches!(poll_once(volume.read_block(40, &mut after)), Some(Ok(_)))
        || &after[..4] != b"PAGE"
    {
        return TestResult::Fail("a fill that raced a write cached the old bytes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_write_does_not_wait_for_a_stalled_fill
);
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_page_cache_reuses_1k_data_block
);

/// A `write(2)` that changes neither size nor block map still updates
/// mtime and ctime, on disk as well as in `stat` — the in-place overwrite
/// used to leave the on-disk times stale (Linux `file_modified`).
fn smoke_ext2_write_updates_times_on_overwrite() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    // A real (2023) timestamp, far from both the wall clock and 0, so a
    // stale time cannot pass as a fresh one.
    const OLD: u32 = 1_700_000_000;
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"page cache"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    // Backdate the times on disk (and in the node's cache, via the write
    // funnel) so the overwrite has something stale to move.
    let mut inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not read the file inode"),
    };
    inode.ctime = OLD;
    inode.mtime = OLD;
    if !matches!(poll_once(volume.write_inode(12, &inode)), Some(Ok(()))) {
        return TestResult::Fail("could not backdate the file inode");
    }
    if file.inode_attrs().mtime_ns != narf_filesystem::wall_ns(OLD.into(), 0) {
        return TestResult::Fail("the backdated mtime did not reach the node");
    }
    // In-place overwrite: one byte at offset 0, no size or block change.
    let t0 = Ext2Volume::<RamBlockDevice>::now_secs();
    if !matches!(poll_once(file.write(0, b"X")), Some(Ok(1))) {
        return TestResult::Fail("the overwrite failed");
    }
    let t1 = Ext2Volume::<RamBlockDevice>::now_secs();
    if file.stat().size != 10 {
        return TestResult::Fail("the overwrite changed the size");
    }
    let in_window = |secs: u32| secs >= t0.saturating_sub(1) && secs <= t1 + 1;
    // Visible in stat at once...
    let attrs = file.inode_attrs();
    if !in_window((attrs.mtime_ns / 1_000_000_000) as u32)
        || !in_window((attrs.ctime_ns / 1_000_000_000) as u32)
    {
        return TestResult::Fail("the overwrite did not move mtime and ctime to now");
    }
    // ...and on disk after a sync, not just in the cache.
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("syncfs failed");
    }
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not re-read the file inode"),
    };
    if !in_window(inode.mtime) || !in_window(inode.ctime) {
        return TestResult::Fail("the overwrite did not persist mtime and ctime");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_write_updates_times_on_overwrite
);

/// A `write(2)` that allocates on a non-journaled volume does not persist
/// the inode synchronously: the on-disk size and block count stay stale
/// until writeback, and a sync then persists them.
fn smoke_ext2_allocating_write_defers_inode_to_writeback() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, build_ext2_image(b"page cache"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    if volume.journaling() {
        return TestResult::Fail("the test image is journaled");
    }
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let before = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not read the file inode"),
    };
    if before.size != 10 {
        return TestResult::Fail("the test file is not 10 bytes");
    }
    // Extend past EOF: a fresh page, so the write allocates blocks.
    if !matches!(poll_once(file.write(8192, b"X")), Some(Ok(1))) {
        return TestResult::Fail("the extending write failed");
    }
    // In stat at once...
    if file.stat().size != 8193 {
        return TestResult::Fail("the extending write did not grow the file");
    }
    if file.inode_attrs().mtime_ns == before.mtime_ns() {
        return TestResult::Fail("the extending write did not move mtime");
    }
    // ...but not on disk: the inode write went through writeback.
    let on_disk = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not re-read the file inode"),
    };
    if on_disk.size != 10 || on_disk.blocks != before.blocks {
        return TestResult::Fail("the allocating write persisted the inode synchronously");
    }
    // A sync persists it through writeback.
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("syncfs failed");
    }
    let after = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not read the file inode after sync"),
    };
    if after.size != 8193 || after.blocks <= before.blocks {
        return TestResult::Fail("sync did not persist the allocated inode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_allocating_write_defers_inode_to_writeback
);

/// A store through a shared mapping updates mtime and ctime too (Linux
/// `page_mkwrite` -> `file_update_time`): the fault moves the times in
/// the cached inode at once, and a sync persists them to disk.
fn smoke_ext2_mmap_store_updates_times() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{page_cache, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const OLD: u32 = 1_700_000_000;
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"page cache"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not read the file inode"),
    };
    inode.ctime = OLD;
    inode.mtime = OLD;
    if !matches!(poll_once(volume.write_inode(12, &inode)), Some(Ok(()))) {
        return TestResult::Fail("could not backdate the file inode");
    }
    if file.inode_attrs().mtime_ns != narf_filesystem::wall_ns(OLD.into(), 0) {
        return TestResult::Fail("the backdated mtime did not reach the node");
    }
    // Fault the first page in, as MAP_SHARED does: clean, so not writable.
    let phys = match poll_once(file.mmap_fault_async(0)) {
        Some(Ok(p)) => p,
        _ => return TestResult::Fail("mmap fault failed"),
    };
    if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
        page_cache::release_mapped_folio(phys);
        return TestResult::Fail("a clean mapped page is writable");
    }
    // The store: the write-protect fault, which dirties page and inode.
    let t0 = Ext2Volume::<RamBlockDevice>::now_secs();
    if !page_cache::mapped_folio_write_fault(phys) {
        page_cache::release_mapped_folio(phys);
        return TestResult::Fail("the store to a mapped page was not taken");
    }
    let t1 = Ext2Volume::<RamBlockDevice>::now_secs();
    if page_cache::mapped_folio_write_enabled(phys) != Some(true) {
        page_cache::release_mapped_folio(phys);
        return TestResult::Fail("a dirty mapped page is not writable");
    }
    // Times moved in the cached inode at once — before any sync.
    let attrs = file.inode_attrs();
    let in_window = |secs: u32| secs >= t0.saturating_sub(1) && secs <= t1 + 1;
    if !in_window((attrs.mtime_ns / 1_000_000_000) as u32)
        || !in_window((attrs.ctime_ns / 1_000_000_000) as u32)
    {
        page_cache::release_mapped_folio(phys);
        return TestResult::Fail("the mapped store did not move mtime and ctime");
    }
    // ...and a sync persists them to disk.
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        page_cache::release_mapped_folio(phys);
        return TestResult::Fail("syncfs failed");
    }
    page_cache::release_mapped_folio(phys);
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not re-read the file inode"),
    };
    if !in_window(inode.mtime) || !in_window(inode.ctime) {
        return TestResult::Fail("the sync did not persist mtime and ctime");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_mmap_store_updates_times);

/// Writeback data I/O does not hold the volume update lock: while one
/// folio's device write is held at the gate, a metadata operation on
/// the volume (chmod, which takes `inode_update_lock`) still
/// completes. Linux holds no filesystem lock across `->writepages`
/// data I/O; the lock is only for resolving the folio's blocks.
fn smoke_ext2_writeback_data_io_releases_volume_lock() -> TestResult {
    use alloc::boxed::Box;
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = GatedCountingBlock::new(build_ext2_image(b"page cache"));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    // Dirty one mapped page; the write itself is not gated.
    if !matches!(poll_once(file.write(0, b"X")), Some(Ok(1))) {
        return TestResult::Fail("the dirtying write failed");
    }
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    // Hold the writeback data write at the device.
    device.write_held.store(true, Ordering::Release);
    device.hold_next_write.store(true, Ordering::Release);
    let mut sync = Box::pin(file.fsync(false));
    if !matches!(sync.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("fsync completed while its data write was held");
    }
    // A metadata operation takes the volume update lock: it must not
    // wait for the held data write.
    let mut chmod = Box::pin(file.set_perms(0o600));
    if !matches!(chmod.as_mut().poll(&mut cx), Poll::Ready(Ok(()))) {
        return TestResult::Fail("chmod waited on writeback data I/O");
    }
    drop(chmod);
    device.write_held.store(false, Ordering::Release);
    let mut finished = false;
    for _ in 0..32 {
        if let Poll::Ready(r) = sync.as_mut().poll(&mut cx) {
            if r.is_err() {
                return TestResult::Fail("fsync failed after the gate opened");
            }
            finished = true;
            break;
        }
    }
    if !finished {
        return TestResult::Fail("fsync never finished after the gate opened");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_writeback_data_io_releases_volume_lock
);

/// A truncate racing writeback waits for the folio under writeback
/// before freeing its blocks, and moves mtime and ctime (Linux
/// `do_truncate` sets ATTR_MTIME | ATTR_CTIME, even at the same size).
fn smoke_ext2_truncate_waits_writeback_and_moves_times() -> TestResult {
    use alloc::boxed::Box;
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const OLD: u32 = 1_700_000_000;
    let device = GatedCountingBlock::new(build_ext2_image(b"page cache"));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not read the file inode"),
    };
    inode.ctime = OLD;
    inode.mtime = OLD;
    if !matches!(poll_once(volume.write_inode(12, &inode)), Some(Ok(()))) {
        return TestResult::Fail("could not backdate the file inode");
    }
    if !matches!(poll_once(file.write(0, b"X")), Some(Ok(1))) {
        return TestResult::Fail("the dirtying write failed");
    }
    // The write moved the times; backdate again so the truncate has
    // stale times to move. The cached inode follows the write funnel.
    let mut inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not re-read the file inode"),
    };
    inode.ctime = OLD;
    inode.mtime = OLD;
    if !matches!(poll_once(volume.write_inode(12, &inode)), Some(Ok(()))) {
        return TestResult::Fail("could not re-backdate the file inode");
    }
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    device.write_held.store(true, Ordering::Release);
    device.hold_next_write.store(true, Ordering::Release);
    let mut sync = Box::pin(file.fsync(false));
    if !matches!(sync.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("fsync completed while its data write was held");
    }
    // Truncate to zero must wait for the held folio, not free its
    // block under the in-flight write.
    let t0 = Ext2Volume::<GatedCountingBlock>::now_secs();
    let mut truncate = Box::pin(file.truncate(0));
    if !matches!(truncate.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("truncate freed blocks under in-flight writeback");
    }
    device.write_held.store(false, Ordering::Release);
    let mut finished = false;
    for _ in 0..32 {
        let sync_done = matches!(sync.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        if let Poll::Ready(r) = truncate.as_mut().poll(&mut cx) {
            if r.is_err() {
                return TestResult::Fail("truncate failed after the gate opened");
            }
            finished = sync_done;
            break;
        }
    }
    if !finished {
        return TestResult::Fail("truncate or fsync never finished after the gate opened");
    }
    let t1 = Ext2Volume::<GatedCountingBlock>::now_secs();
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("could not re-read the file inode"),
    };
    if inode.size != 0 {
        return TestResult::Fail("truncate did not shrink the file");
    }
    let in_window = |secs: u32| secs >= t0.saturating_sub(1) && secs <= t1 + 1;
    if !in_window(inode.mtime) || !in_window(inode.ctime) {
        return TestResult::Fail("truncate did not move mtime and ctime");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_truncate_waits_writeback_and_moves_times
);

/// A block device that counts reads and can hold every read at the device
/// (`held`). Shared by the page-cache concurrency smokes below.
pub(crate) struct GatedCountingBlock {
    pub(crate) inner: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
    pub(crate) held: core::sync::atomic::AtomicBool,
    /// Hold the next device write at the gate until `write_held`
    /// clears; consumed by that one write, so later writes pass.
    pub(crate) hold_next_write: core::sync::atomic::AtomicBool,
    pub(crate) write_held: core::sync::atomic::AtomicBool,
    /// Every write waits for one more poll, so that a test can look in
    /// before each of them.
    pub(crate) step_writes: core::sync::atomic::AtomicBool,
    pub(crate) reads: core::sync::atomic::AtomicUsize,
    writes: core::sync::atomic::AtomicUsize,
    flushes: core::sync::atomic::AtomicUsize,
    fail_flush: core::sync::atomic::AtomicBool,
}

impl GatedCountingBlock {
    pub(crate) fn new(image: Vec<u8>) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Self {
            inner: narf_block::ram::RamBlockDevice::from_image(512, image),
            held: core::sync::atomic::AtomicBool::new(false),
            hold_next_write: core::sync::atomic::AtomicBool::new(false),
            write_held: core::sync::atomic::AtomicBool::new(false),
            step_writes: core::sync::atomic::AtomicBool::new(false),
            reads: core::sync::atomic::AtomicUsize::new(0),
            writes: core::sync::atomic::AtomicUsize::new(0),
            flushes: core::sync::atomic::AtomicUsize::new(0),
            fail_flush: core::sync::atomic::AtomicBool::new(false),
        })
    }
}

impl narf_block::BlockDevice for GatedCountingBlock {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, feature: narf_block::BlockFeature) -> bool {
        self.inner.supports(feature)
    }
    fn submit(
        &self,
        request: narf_block::BlockRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        use core::sync::atomic::Ordering;
        let gated_read = matches!(request.op, narf_block::BlockOp::Read);
        let gated_write = matches!(request.op, narf_block::BlockOp::Write { .. })
            && self.hold_next_write.swap(false, Ordering::AcqRel);
        let gated = gated_read || gated_write;
        if matches!(request.op, narf_block::BlockOp::Write { .. }) {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        if gated {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        let mut step = matches!(request.op, narf_block::BlockOp::Write { .. })
            && self.step_writes.load(Ordering::Acquire);
        async move {
            core::future::poll_fn(|_| {
                if core::mem::take(&mut step) {
                    core::task::Poll::Pending
                } else {
                    core::task::Poll::Ready(())
                }
            })
            .await;
            if gated {
                core::future::poll_fn(|_| {
                    let held = if gated_write {
                        self.write_held.load(Ordering::Acquire)
                    } else {
                        self.held.load(Ordering::Acquire)
                    };
                    if held {
                        core::task::Poll::Pending
                    } else {
                        core::task::Poll::Ready(())
                    }
                })
                .await;
            }
            self.inner.submit(request).await
        }
    }
    fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
        self.inner.flush()
    }
    async fn flush_result(&self) -> Result<(), narf_block::BlockError> {
        use core::sync::atomic::Ordering;
        self.flushes.fetch_add(1, Ordering::Relaxed);
        if self.fail_flush.load(Ordering::Relaxed) {
            Err(narf_block::BlockError::IOError)
        } else {
            self.inner.flush().await;
            Ok(())
        }
    }
    fn discard(
        &self,
        range: narf_block::LbaRange,
    ) -> impl core::future::Future<Output = ()> + Send {
        self.inner.discard(range)
    }
    fn cancel(
        &self,
        tag: u64,
    ) -> impl core::future::Future<Output = narf_block::CancelResult> + Send {
        self.inner.cancel(tag)
    }
}

/// A waker whose wake is a no-op, for hand-polling futures in smokes.
pub(crate) fn noop_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    fn raw() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw()
        }
        unsafe fn noop(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: every vtable function is a no-op or rebuilds the same RawWaker;
    // the null data pointer is never dereferenced.
    unsafe { Waker::from_raw(raw()) }
}

/// A direct file `mmap` fault exposes its in-flight page-cache fill as one
/// pending Future. The common fault bridge can therefore park the task on its
/// waker; a second fault must join the same fill rather than starting another
/// device read, then both must receive the canonical cache frame.
fn smoke_ext2_file_fault_async_waits_for_inflight_cache_fill() -> TestResult {
    use alloc::boxed::Box;
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let device = GatedCountingBlock::new(testing::hard_link_image(&[0xa5; 6000]));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("lookup failed"),
    };
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    device.held.store(true, Ordering::Release);
    let mut owner = Box::pin(file.mmap_fault_async(0));
    if !matches!(owner.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("the owner fault completed before its I/O gate opened");
    }
    let reads_after_owner = device.reads.load(Ordering::Relaxed);
    let mut waiter = Box::pin(file.mmap_fault_async(0));
    if !matches!(waiter.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("the joining fault completed before its I/O gate opened");
    }
    if device.reads.load(Ordering::Relaxed) != reads_after_owner {
        return TestResult::Fail("the joining mmap fault issued a duplicate device read");
    }

    device.held.store(false, Ordering::Release);
    let owner_frame = match owner.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(frame)) => frame,
        _ => return TestResult::Fail("the owner fault did not complete after its I/O wake"),
    };
    let waiter_frame = match waiter.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(frame)) => frame,
        _ => return TestResult::Fail("the joining fault did not complete after its I/O wake"),
    };
    if owner_frame != waiter_frame {
        return TestResult::Fail("the mmap faults did not receive one canonical cache frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_file_fault_async_waits_for_inflight_cache_fill
);

/// A write to one page does not void a concurrent fill of a DIFFERENT page.
/// Linux invalidates exactly the written range (`invalidate_mapping_pages`,
/// the locked folio being filled); a fill whose own page was not written
/// publishes normally. The volume used to snapshot one volume-global
/// generation before every fill and refuse to publish if ANY write landed
/// meanwhile, so on a busy volume a fill's work was thrown away and the very
/// next read of that page went back to the device.
fn smoke_ext2_write_elsewhere_does_not_void_a_concurrent_fill() -> TestResult {
    use alloc::boxed::Box;
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const BS: u64 = 1024;
    let device = GatedCountingBlock::new(build_ext2_image(b"page cache"));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    // Stall a miss on block 40 (page 10) at the device.
    device.held.store(true, Ordering::Release);
    let mut buf = [0u8; BS as usize];
    let mut fill = Box::pin(volume.read_block(40, &mut buf));
    if fill.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the gated read completed without the device");
    }
    // A whole-sector write to block 20 (page 5): no read-modify-write read.
    let sector = [0x5au8; 512];
    let mut other = Box::pin(volume.write_byte_range(20 * BS, &sector));
    if !matches!(other.as_mut().poll(&mut cx), Poll::Ready(Ok(()))) {
        return TestResult::Fail("write to another page did not complete");
    }
    drop(other);
    device.held.store(false, Ordering::Release);
    let mut finished = false;
    for _ in 0..16 {
        if let Poll::Ready(r) = fill.as_mut().poll(&mut cx) {
            if r.is_err() {
                return TestResult::Fail("the stalled read failed");
            }
            finished = true;
            break;
        }
    }
    drop(fill);
    if !finished {
        return TestResult::Fail("the stalled read never finished after release");
    }

    // Page 10 was never written, so the fill must have been cached.
    let reads_before = device.reads.load(Ordering::Relaxed);
    let mut again = [0u8; BS as usize];
    if !matches!(poll_once(volume.read_block(40, &mut again)), Some(Ok(()))) {
        return TestResult::Fail("re-read of the filled block failed");
    }
    if device.reads.load(Ordering::Relaxed) != reads_before {
        return TestResult::Fail(
            "a write to another page voided the concurrent fill: the re-read went to the device",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_write_elsewhere_does_not_void_a_concurrent_fill
);
fn smoke_ext2_directory_lookup_stops_at_matching_folio() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_block::{
        ram::RamBlockDevice, BlockCompletion, BlockDevice, BlockFeature, BlockOp, BlockRequest,
        CancelResult, LbaRange,
    };
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    struct DirectoryCountingBlock {
        inner: Arc<RamBlockDevice>,
        reads: AtomicUsize,
    }

    impl BlockDevice for DirectoryCountingBlock {
        fn logical_block_size(&self) -> u32 {
            self.inner.logical_block_size()
        }
        fn physical_block_size(&self) -> u32 {
            self.inner.physical_block_size()
        }
        fn capacity_blocks(&self) -> u64 {
            self.inner.capacity_blocks()
        }
        fn supports(&self, feature: BlockFeature) -> bool {
            self.inner.supports(feature)
        }
        fn submit(
            &self,
            request: BlockRequest,
        ) -> impl core::future::Future<Output = BlockCompletion> + Send {
            if matches!(request.op, BlockOp::Read) {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.submit(request)
        }
        fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
            self.inner.flush()
        }
        fn discard(&self, range: LbaRange) -> impl core::future::Future<Output = ()> + Send {
            self.inner.discard(range)
        }
        fn cancel(&self, tag: u64) -> impl core::future::Future<Output = CancelResult> + Send {
            self.inner.cancel(tag)
        }
    }

    let device = Arc::new(DirectoryCountingBlock {
        inner: RamBlockDevice::from_image(512, build_ext2_multi_folio_directory_image()),
        reads: AtomicUsize::new(0),
    });
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("mount failed"),
    };
    let root_inode = match poll_once(volume.read_inode(super::EXT2_ROOT_INO)) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("root inode read failed"),
    };
    if !matches!(
        poll_once(volume.dir_lookup(super::EXT2_ROOT_INO, &root_inode, b"data")),
        Some(Ok((12, _)))
    ) {
        return TestResult::Fail("first-folio directory lookup failed");
    }
    let reads_after_early = device.reads.load(Ordering::Relaxed);
    if !matches!(
        poll_once(volume.dir_lookup(super::EXT2_ROOT_INO, &root_inode, b"late")),
        Some(Ok((12, _)))
    ) {
        return TestResult::Fail("later-folio directory lookup failed");
    }
    let reads_after_late = device.reads.load(Ordering::Relaxed);
    if reads_after_late <= reads_after_early {
        return TestResult::Fail("early lookup had already read the later directory folio");
    }
    if !matches!(
        poll_once(volume.dir_lookup(super::EXT2_ROOT_INO, &root_inode, b"data")),
        Some(Ok((12, _)))
    ) || device.reads.load(Ordering::Relaxed) != reads_after_late
    {
        return TestResult::Fail("repeated lookup did not reuse the retained cache folio");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_directory_lookup_stops_at_matching_folio
);

/// Build a minimal EXT4 image: same block layout as `build_ext2_image`,
/// but the superblock sets the EXTENTS incompat feature and every inode
/// stores an extent tree in its `i_block[]` region instead of the
/// direct/indirect pointer chain. This exercises the ext4 read path —
/// `map_block` → `map_block_extents` — end to end (the thing a real
/// `mkfs.ext4` rootfs uses that a legacy ext2 image never touches).
fn build_ext4_extent_image(file_data: &[u8]) -> Vec<u8> {
    build_ext4_extent_image_sized(file_data, 128)
}

/// [`build_ext4_extent_image`] with `inode_size`-byte inodes. At 256 every
/// inode carries `i_extra_isize = 32`, leaving the in-inode xattr region
/// Linux's mkfs.ext4 default gives; the inode table grows to 8 blocks and
/// the directory/file data move to blocks 13/14.
fn build_ext4_extent_image_sized(file_data: &[u8], inode_size: u16) -> Vec<u8> {
    const BS: usize = 1024;
    const TOTAL_BLOCKS: u32 = 64;
    const INODES_PER_GROUP: u32 = 32;
    const BLOCKS_PER_GROUP: u32 = 64;
    let table_blocks = INODES_PER_GROUP as usize * inode_size as usize / BS;
    let dir_blk = 5 + table_blocks;
    let file_blk = dir_blk + 1;

    let mut img = vec![0u8; BS * TOTAL_BLOCKS as usize];

    // Superblock at byte 1024.
    let sb = 1024usize;
    put_u32(&mut img, sb, INODES_PER_GROUP);
    put_u32(&mut img, sb + 4, TOTAL_BLOCKS);
    put_u32(&mut img, sb + 20, 1); // s_first_data_block
    put_u32(&mut img, sb + 24, 0); // s_log_block_size → 1024
    put_u32(&mut img, sb + 32, BLOCKS_PER_GROUP);
    put_u32(&mut img, sb + 40, INODES_PER_GROUP);
    put_u16(&mut img, sb + 56, 0xEF53); // magic
    put_u32(&mut img, sb + 76, 1); // s_rev_level = 1
    put_u32(&mut img, sb + 84, 11); // s_first_ino (rev-1 volumes must name it; Linux rejects < 11)
    put_u16(&mut img, sb + 88, inode_size);
    put_u32(&mut img, sb + 96, 0x40); // s_feature_incompat = INCOMPAT_EXTENTS
    if inode_size > 128 {
        put_u16(&mut img, sb + 0x15C, 32); // s_min_extra_isize
        put_u16(&mut img, sb + 0x15E, 32); // s_want_extra_isize
    }

    // Block group descriptor at start of block 2.
    let gdt = 2 * BS;
    put_u32(&mut img, gdt, 3); // block bitmap
    put_u32(&mut img, gdt + 4, 4); // inode bitmap
    put_u32(&mut img, gdt + 8, 5); // inode table
    put_u16(&mut img, gdt + 16, 1); // used dirs (root)

    // Bitmaps (blocks 3, 4) — mark blocks 0..=file_blk and inodes 1,2,12 used.
    for bit in 0..=file_blk {
        img[3 * BS + bit / 8] |= 1 << (bit % 8);
    }
    img[4 * BS] = 0b0000_0011;
    img[4 * BS + 1] = 0b0000_1000;

    let itab = 5 * BS;

    // Write an extent-tree root (header + one leaf extent) into an inode's
    // 60-byte i_block region, mapping logical block 0 → `phys` for `len`.
    fn write_extent_root(img: &mut [u8], inode_off: usize, phys: u32, len: u16, isize: u16) {
        if isize > 128 {
            put_u16(img, inode_off + 128, 32); // i_extra_isize
        }
        put_u32(img, inode_off + 32, 0x0008_0000); // i_flags: EXT4_EXTENTS_FL
        let ib = inode_off + 40; // i_block[0]
        put_u16(img, ib, 0xF30A); // eh_magic
        put_u16(img, ib + 2, 1); // eh_entries
        put_u16(img, ib + 4, 4); // eh_max
        put_u16(img, ib + 6, 0); // eh_depth (0 = leaf)
        put_u32(img, ib + 8, 0); // eh_generation
        put_u32(img, ib + 12, 0); // ee_block (logical 0)
        put_u16(img, ib + 16, len); // ee_len
        put_u16(img, ib + 18, 0); // ee_start_hi
        put_u32(img, ib + 20, phys); // ee_start_lo
    }

    // Root directory inode (#2) at table index 1 — extent → dir data (blk 9).
    let root_off = itab + inode_size as usize;
    put_u16(&mut img, root_off, 0x4000 | 0o755); // S_IFDIR | 0755
    put_u16(&mut img, root_off + 26, 2); // i_links_count
    put_u32(&mut img, root_off + 4, BS as u32); // size = 1 block
    put_u32(&mut img, root_off + 28, (BS / 512) as u32); // i_blocks
    write_extent_root(&mut img, root_off, dir_blk as u32, 1, inode_size);

    // File inode (#12) at table index 11 — extent → file data (blk 10).
    let file_off = itab + 11 * inode_size as usize;
    put_u16(&mut img, file_off, 0x8000 | 0o644); // S_IFREG | 0644
    put_u16(&mut img, file_off + 26, 1); // i_links_count
    put_u32(&mut img, file_off + 4, file_data.len() as u32);
    put_u32(
        &mut img,
        file_off + 28,
        (file_data.len().div_ceil(BS) * (BS / 512)) as u32,
    );
    if !file_data.is_empty() {
        write_extent_root(&mut img, file_off, file_blk as u32, 1, inode_size);
    }

    // Root directory data (block 9): ".", "..", "data" → inode 12.
    let rd = dir_blk * BS;
    put_u32(&mut img, rd, 2);
    put_u16(&mut img, rd + 4, 12);
    img[rd + 6] = 1;
    img[rd + 7] = ftype::DIR;
    img[rd + 8] = b'.';
    put_u32(&mut img, rd + 12, 2);
    put_u16(&mut img, rd + 16, 12);
    img[rd + 18] = 2;
    img[rd + 19] = ftype::DIR;
    img[rd + 20] = b'.';
    img[rd + 21] = b'.';
    let e3 = rd + 24;
    let name = b"data";
    put_u32(&mut img, e3, 12);
    put_u16(&mut img, e3 + 4, (BS - 24) as u16);
    img[e3 + 6] = name.len() as u8;
    img[e3 + 7] = ftype::REGULAR;
    img[e3 + 8..e3 + 8 + name.len()].copy_from_slice(name);

    // File data (block 10).
    if !file_data.is_empty() {
        let data_off = file_blk * BS;
        img[data_off..data_off + file_data.len()].copy_from_slice(file_data);
    }

    set_free_counts(&mut img, TOTAL_BLOCKS, INODES_PER_GROUP);
    img
}

/// Turn the small extent fixture into a checksummed ext4 image. This mirrors
/// the real mount order: feature bits and seed first, then every dependent
/// inode and group descriptor, then the superblock checksum last.
fn sign_ext4_metadata_csum_fixture(img: &mut [u8]) -> Result<(), &'static str> {
    const BS: usize = 1024;
    const INODE_SIZE: usize = 128;
    const SB: usize = 1024;
    const GDT: usize = 2 * BS;
    const ITABLE: usize = 5 * BS;

    put_u32(
        img,
        SB + 96,
        super::superblock::incompat::EXTENTS | super::superblock::incompat::CSUM_SEED,
    );
    put_u32(img, SB + 100, super::superblock::ro_compat::METADATA_CSUM);
    put_u32(img, SB + 624, 0x4d3c_2b1a);
    let sb = Superblock::parse(&img[SB..SB + 1024]).ok_or("fixture superblock did not parse")?;

    // The fixture uses blocks 0..=10 and inodes 1, 2, and 12.
    put_u32(img, SB + 12, 53);
    put_u32(img, SB + 16, 29);
    put_u16(img, GDT + 12, 53);
    put_u16(img, GDT + 14, 29);
    // Inode 12 is the highest initialized inode, leaving 20 slots in the
    // uninitialized tail. Linux rejects newly allocated inodes beyond this
    // boundary unless the allocator advances it in the group descriptor.
    put_u16(img, GDT + 28, 20);

    // metadata_csum classic directories reserve the last 12 bytes for the
    // checksum carrier. Shorten the final "data" dirent to end at the tail.
    let root_dir = 9 * BS;
    put_u16(img, root_dir + 24 + 4, (BS - 24 - 12) as u16);
    let tail = root_dir + BS - 12;
    put_u32(img, tail, 0);
    put_u16(img, tail + 4, 12);
    img[tail + 6] = 0;
    img[tail + 7] = 0xde;
    put_u32(img, tail + 8, 0);
    write_directory_block_checksum(&sb, 2, 0, &mut img[root_dir..root_dir + BS])
        .ok_or("fixture root directory did not checksum")?;

    let block_bitmap = img[3 * BS..3 * BS + 8].to_vec();
    let inode_bitmap = img[4 * BS..4 * BS + 4].to_vec();
    write_bitmap_checksum(&sb, &mut img[GDT..GDT + 32], &block_bitmap, false)
        .ok_or("fixture block bitmap did not checksum")?;
    write_bitmap_checksum(&sb, &mut img[GDT..GDT + 32], &inode_bitmap, true)
        .ok_or("fixture inode bitmap did not checksum")?;

    for inode_no in [2u32, 12] {
        let index = (inode_no - 1) as usize;
        let inode = &mut img[ITABLE + index * INODE_SIZE..ITABLE + (index + 1) * INODE_SIZE];
        write_inode_checksum(&sb, inode_no, inode).ok_or("fixture inode did not checksum")?;
    }
    write_group_desc_checksum(&sb, 0, &mut img[GDT..GDT + 32])
        .ok_or("fixture group descriptor did not checksum")?;
    write_superblock_checksum(&sb, &mut img[SB..SB + 1024])
        .ok_or("fixture superblock did not checksum")?;
    Ok(())
}

fn smoke_ext4_metadata_csum_mount_and_corruption_rejection() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let mut good = build_ext4_extent_image(b"checksummed extent data");
    if sign_ext4_metadata_csum_fixture(&mut good).is_err() {
        return TestResult::Fail("could not sign metadata-csum fixture");
    }
    let volume = match poll_once(Ext2Volume::mount(
        RamBlockDevice::from_image(512, good.clone()),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("checksummed ext4 fixture did not mount"),
    };
    if !matches!(poll_once(volume.root().lookup_async("data")), Some(Ok(_))) {
        return TestResult::Fail("checksummed ext4 fixture did not read inode metadata");
    }

    let mut bad_group = good.clone();
    bad_group[2 * 1024 + 8] ^= 1;
    if !matches!(
        poll_once(Ext2Volume::mount(
            RamBlockDevice::from_image(512, bad_group),
            DomainId::DRIVER_0,
        )),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("mount accepted a corrupt group descriptor checksum");
    }

    let mut bad_inode = good;
    bad_inode[5 * 1024 + 128 + 4] ^= 1; // inode 2's size
    if !matches!(
        poll_once(Ext2Volume::mount(
            RamBlockDevice::from_image(512, bad_inode),
            DomainId::DRIVER_0,
        )),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("mount accepted a corrupt root-inode checksum");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_metadata_csum_mount_and_corruption_rejection
);

/// A directory block that fails its metadata checksum, or whose
/// records fail the entry checks, errors on the read paths
/// (lookup and enumeration) instead of being silently trusted.
fn smoke_ext4_corrupt_directory_block_reads_error_cleanly() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const BS: usize = 1024;
    // Root directory data is block 9 in the extent fixture; "data"
    // is its third record, at offset 24. s_inodes_count is 32.
    let root_dir = 9 * BS;

    // Bad block checksum: flip a padding byte inside the "data"
    // record's slack. The structure still parses; only the
    // checksum catches it.
    let mut image = build_ext4_extent_image(b"checksummed extent data");
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("could not sign metadata-csum fixture");
    }
    image[root_dir + 100] ^= 1;
    let volume = match poll_once(Ext2Volume::mount(
        RamBlockDevice::from_image(512, image),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("bad-dir-checksum fixture did not mount"),
    };
    if !matches!(
        poll_once(volume.root().lookup_async("data")),
        Some(Err(FsError::BadChecksum))
    ) {
        return TestResult::Fail("lookup must refuse a directory block with a bad checksum");
    }
    if !matches!(
        poll_once(volume.root().enumerate_async(0, 16)),
        Some(Err(FsError::BadChecksum))
    ) {
        return TestResult::Fail("enumeration must refuse a directory block with a bad checksum");
    }
    drop(volume);

    // Misaligned rec_len on ".." (no checksum feature): the walk
    // to "data" is corruption, not a landing mid-record.
    let mut image = build_ext4_extent_image(b"extent data");
    put_u16(&mut image, root_dir + 12 + 4, 13);
    let volume = match poll_once(Ext2Volume::mount(
        RamBlockDevice::from_image(512, image),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("misaligned-dirent fixture did not mount"),
    };
    if !matches!(
        poll_once(volume.root().lookup_async("data")),
        Some(Err(FsError::Corrupted))
    ) {
        return TestResult::Fail("lookup must refuse a misaligned rec_len");
    }
    drop(volume);

    // "data" pointing past s_inodes_count.
    let mut image = build_ext4_extent_image(b"extent data");
    put_u32(&mut image, root_dir + 24, 999);
    let volume = match poll_once(Ext2Volume::mount(
        RamBlockDevice::from_image(512, image),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("inode-out-of-bounds fixture did not mount"),
    };
    if !matches!(
        poll_once(volume.root().lookup_async("data")),
        Some(Err(FsError::Corrupted))
    ) {
        return TestResult::Fail("lookup must refuse an inode past s_inodes_count");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_corrupt_directory_block_reads_error_cleanly
);

fn smoke_ext4_metadata_csum_allocator_quarantines_bad_bitmap() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const BS: usize = 1024;
    let mut image = build_ext4_extent_image(b"checksummed extent data");
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("could not sign bitmap-quarantine fixture");
    }
    // Corrupt only the block bitmap. Mount validates the superblock, group
    // descriptor, and inodes; the allocator is responsible for validating a
    // bitmap immediately before it changes a bit.
    image[3 * BS + 7] ^= 0x80;
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("bitmap-quarantine fixture did not mount"),
    };
    let before = device.snapshot();
    if !matches!(poll_once(volume.alloc_block()), Some(Err(FsError::NoSpace))) {
        return TestResult::Fail("allocator did not quarantine checksum-invalid group");
    }
    if device.snapshot() != before {
        return TestResult::Fail("allocator mutated a checksum-invalid group");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_metadata_csum_allocator_quarantines_bad_bitmap
);

fn smoke_ext4_metadata_csum_writable_mkdir_survives_remount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let mut image = build_ext4_extent_image(b"checksummed extent data");
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("could not sign writable metadata-csum fixture");
    }
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("writable metadata-csum fixture did not mount"),
    };
    let root = volume.root();
    if !matches!(poll_once(root.mkdir("linger")), Some(Ok(_))) {
        return TestResult::Fail("mkdir failed on clean metadata-csum volume");
    }
    if !matches!(poll_once(root.mkdir("past-tail")), Some(Ok(_))) {
        return TestResult::Fail("second mkdir failed on clean metadata-csum volume");
    }
    let after = device.snapshot();
    let descriptor = &after[2 * 1024..2 * 1024 + 32];
    if u16::from_le_bytes([descriptor[28], descriptor[29]]) != 19 {
        return TestResult::Fail("inode allocation did not advance bg_itable_unused");
    }
    let sb = match Superblock::parse(&after[1024..2048]) {
        Some(sb) => sb,
        None => return TestResult::Fail("mutated superblock did not parse"),
    };
    if !verify_group_desc_checksum(&sb, 0, descriptor) {
        return TestResult::Fail("itable-unused update left stale group checksum");
    }
    drop(root);
    drop(volume);

    let remounted = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => {
            return TestResult::Fail("metadata-csum volume failed checksum validation after mkdir")
        }
    };
    if !matches!(
        poll_once(remounted.root().lookup_dir_async("linger")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("created directory was not readable after remount");
    }
    if !matches!(
        poll_once(remounted.root().lookup_dir_async("past-tail")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("tail-advancing directory was not readable after remount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_metadata_csum_writable_mkdir_survives_remount
);

/// `open(O_CREAT)` on a real ext4 root must persist the creator's ownership
/// and final mode, including special mode bits, through a remount.  Desktop
/// lock files use this path; publishing a root-owned `0644` placeholder and
/// correcting it afterward is neither atomic nor crash-safe.
fn smoke_ext4_metadata_csum_create_persists_initial_attrs() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let mut image = build_ext4_extent_image(b"checksummed extent data");
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("could not sign metadata-csum fixture");
    }
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("metadata-csum fixture did not mount"),
    };
    let file = match poll_once(
        volume
            .root()
            .create_with_attrs("narf-lock", 0o6754, 1000, 1001),
    ) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("create_with_attrs failed on metadata-csum ext4"),
    };
    if file.owners() != (1000, 1001) || file.stat().mode.perms != 0o6754 {
        return TestResult::Fail("created inode did not retain its requested owner or mode");
    }
    drop(file);
    drop(volume);

    let remounted = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("metadata-csum volume failed to remount after create"),
    };
    let file = match poll_once(remounted.root().lookup_async("narf-lock")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("created inode disappeared after remount"),
    };
    if file.owners() != (1000, 1001) || file.stat().mode.perms != 0o6754 {
        return TestResult::Fail("remounted created inode lost owner or mode metadata");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_metadata_csum_create_persists_initial_attrs
);

/// The ext4 backend must preserve the root owner and setuid bit that sudo's
/// legacy-stat check and the generic exec credential path both consume.
fn smoke_ext4_sudo_mode_stat_views_survive_remount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    let mut image = build_ext4_extent_image(b"sudo-like");
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("metadata-csum fixture signing failed");
    }
    let device = RamBlockDevice::from_image(512, image);
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(value) => value,
        Err(error) => return TestResult::Fail(error),
    };
    if !matches!(poll_once(file.set_owners(0, 0)), Some(Ok(())))
        || !matches!(poll_once(file.set_perms(0o4755)), Some(Ok(())))
    {
        return TestResult::Fail("sudo-like ext4 metadata update failed");
    }
    // A fresh backing device prevents an inode cache from satisfying the
    // second observation without reading the persisted checksummed inode.
    let fresh_device = RamBlockDevice::from_image(512, device.snapshot());
    let (_fresh_volume, fresh_file) = match mount_ext4_data(fresh_device) {
        Ok(value) => value,
        Err(error) => return TestResult::Fail(error),
    };
    for node in [&file, &fresh_file] {
        if node.owners() != (0, 0)
            || node.stat().mode.perms != 0o4755
            || !matches!(poll_once(node.stat_async()), Some(Ok(stat)) if stat.mode.perms == 0o4755)
        {
            return TestResult::Fail("ext4 stat hid setuid or root ownership");
        }
        // ext-family nodes use sys_statx's legacy-stat fallback rather than
        // a native statx hook. That fallback combines the checked stat above
        // with owners()/inode_attrs(); Unsupported is the hook contract.
        match poll_once(node.statx_async(0, 0x7ff)) {
            Some(Err(narf_filesystem::FsError::Unsupported)) => {}
            Some(Ok(stat)) if stat.uid == 0 && stat.gid == 0 && stat.mode == 0o104755 => {}
            _ => return TestResult::Fail("ext4 native statx disagreed with legacy metadata"),
        }
    }
    drop(volume);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/special_mode",
    smoke_ext4_sudo_mode_stat_views_survive_remount
);

/// Rolling back a created inode must leave a valid deleted on-disk record.
/// Clearing only its bitmap bit leaves a zero deletion time and stale mode,
/// which e2fsck reports as a corrupt free inode.
fn smoke_ext2_free_inode_clears_deleted_slot() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::inode::Inode;
    use crate::volume::Ext2Volume;

    let volume = match poll_once(Ext2Volume::mount(
        RamBlockDevice::from_image(512, build_ext2_image(b"data")),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("ext2 fixture did not mount"),
    };
    let ino = match poll_once(volume.alloc_inode()) {
        Some(Ok(ino)) => ino,
        _ => return TestResult::Fail("inode allocation failed"),
    };
    if !matches!(
        poll_once(volume.write_new_inode(ino, &Inode::new_regular(0o600))),
        Some(Ok(()))
    ) {
        return TestResult::Fail("could not initialise test inode");
    }
    if !matches!(poll_once(volume.free_inode(ino)), Some(Ok(()))) {
        return TestResult::Fail("free_inode failed");
    }
    let deleted = match poll_once(volume.read_inode(ino)) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("deleted inode no longer decodes"),
    };
    if deleted.mode != 0 || deleted.links_count != 0 || deleted.dtime == 0 {
        return TestResult::Fail("freed inode retained live metadata or lacked deletion time");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_free_inode_clears_deleted_slot);

/// #3588: a newly created inode gets a nonzero, per-inode
/// `i_generation` (Linux `s_next_generation++`, in-memory only) and an
/// `i_crtime` stamped at creation; freeing it keeps both on the
/// deleted slot instead of resetting them to the shared 0.
fn smoke_ext4_new_inode_generation_and_crtime() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    // 256-byte inodes with `s_want_extra_isize = 32`, so `i_crtime`
    // (offset 144) fits in a fresh inode.
    let volume = match poll_once(Ext2Volume::mount(
        RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"data", 256)),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("ext4 fixture did not mount"),
    };
    let root = crate::EXT2_ROOT_INO;
    let file_ino = match poll_once(volume.dir_create_regular(root, b"gen-file", 0o644)) {
        Some(Ok(ino)) => ino,
        _ => return TestResult::Fail("regular create failed"),
    };
    let dir_ino = match poll_once(volume.dir_create_directory(root, b"gen-dir", 0o755)) {
        Some(Ok(ino)) => ino,
        _ => return TestResult::Fail("directory create failed"),
    };
    let sym_ino = match poll_once(volume.dir_create_symlink(root, b"gen-sym", b"data")) {
        Some(Ok(ino)) => ino,
        _ => return TestResult::Fail("symlink create failed"),
    };
    let mut generations = [0u32; 3];
    for (slot, ino) in generations.iter_mut().zip([file_ino, dir_ino, sym_ino]) {
        let inode = match poll_once(volume.read_inode(ino)) {
            Some(Ok(inode)) => inode,
            _ => return TestResult::Fail("created inode did not decode"),
        };
        if inode.generation == 0 {
            return TestResult::Fail("new inode kept generation 0");
        }
        // Stamped from the same `now` as ctime at creation. (Not
        // asserted nonzero: the test wall clock may be unset.)
        if inode.crtime != inode.ctime {
            return TestResult::Fail("new inode crtime was not stamped at creation");
        }
        *slot = inode.generation;
    }
    if generations[0] == generations[1]
        || generations[1] == generations[2]
        || generations[0] == generations[2]
    {
        return TestResult::Fail("new inodes share a generation");
    }
    // Freeing keeps the generation/crtime on the deleted slot.
    let before = match poll_once(volume.read_inode(file_ino)) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("file inode did not decode before free"),
    };
    if !matches!(poll_once(volume.free_inode(file_ino)), Some(Ok(()))) {
        return TestResult::Fail("free_inode failed");
    }
    let deleted = match poll_once(volume.read_inode(file_ino)) {
        Some(Ok(inode)) => inode,
        _ => return TestResult::Fail("deleted inode did not decode"),
    };
    if deleted.mode != 0 || deleted.dtime == 0 {
        return TestResult::Fail("deleted slot lost its deleted record");
    }
    if deleted.generation != before.generation || deleted.crtime != before.crtime {
        return TestResult::Fail("deleted slot reset generation/crtime to 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_new_inode_generation_and_crtime
);

/// `ExtentLeaf::parse`: an extent is uninitialized only when `ee_len > 32768`
/// (real length `ee_len - 32768`); `ee_len == 32768` is a MAX-LENGTH
/// INITIALIZED extent, not a hole. Masking bit 15 wrongly zeroed a 128 MiB
/// initialized run — block 0 of a 32768-block extent read as a hole, so a
/// large `.so` (libLLVM, whose first extent is exactly 32768 blocks) failed to
/// load with "invalid ELF header". Regression guard for that ext4 read bug.
fn smoke_ext4_extent_max_len_is_initialized() -> TestResult {
    use super::extent::ExtentLeaf;
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&0u32.to_le_bytes()); // ee_block = 0
    buf[4..6].copy_from_slice(&0x8000u16.to_le_bytes()); // ee_len = 32768
    buf[6..8].copy_from_slice(&0u16.to_le_bytes()); // ee_start_hi
    buf[8..12].copy_from_slice(&413696u32.to_le_bytes()); // ee_start_lo
    match ExtentLeaf::parse(&buf) {
        Some(l) if !l.is_uninitialized && l.len == 32768 && l.physical == 413696 => {}
        Some(_) => {
            return TestResult::Fail("ee_len==32768 must be an INITIALIZED len-32768 extent")
        }
        None => return TestResult::Fail("parse(ee_len=32768) returned None"),
    }
    // The genuinely uninitialized case: ee_len == 32769 → uninit, real len 1.
    buf[4..6].copy_from_slice(&0x8001u16.to_le_bytes());
    match ExtentLeaf::parse(&buf) {
        Some(l) if l.is_uninitialized && l.len == 1 => TestResult::Pass,
        _ => TestResult::Fail("ee_len>32768 must be uninitialized with len = ee_len - 32768"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_extent_max_len_is_initialized);

/// Build a two-block, one-level HTREE root on top of the compact ext4
/// fixture. Logical block zero is the checksummed index root and logical block
/// one is a classic checksummed leaf containing the original entries.
fn build_ext4_metadata_csum_htree_fixture() -> Result<Vec<u8>, &'static str> {
    build_ext4_metadata_csum_htree_fixture_blocks(2)
}

/// [`build_ext4_metadata_csum_htree_fixture`] with `dir_blocks` directory
/// blocks (2..=8) at blocks `9..9 + dir_blocks`: the root, the leaf with
/// the original entries, then empty checksummed leaves the index does not
/// name yet. The file's data moves to block `9 + dir_blocks`.
fn build_ext4_metadata_csum_htree_fixture_blocks(
    dir_blocks: usize,
) -> Result<Vec<u8>, &'static str> {
    const BS: usize = 1024;
    const SB: usize = BS;
    const GDT: usize = 2 * BS;
    const ITABLE: usize = 5 * BS;
    const INODE_SIZE: usize = 128;
    const ROOT_INODE: usize = ITABLE + INODE_SIZE;
    const FILE_INODE: usize = ITABLE + 11 * INODE_SIZE;

    if !(2..=8).contains(&dir_blocks) {
        return Err("HTREE fixture takes 2..=8 directory blocks");
    }
    let file_block = 9 + dir_blocks;
    let mut image = build_ext4_extent_image(b"htree-data");

    // Move the regular file from block 10 past the directory so blocks
    // 9..file_block can be the root directory's contiguous extent.
    image.copy_within(10 * BS..11 * BS, file_block * BS);
    image[10 * BS..file_block * BS].fill(0);
    put_u32(&mut image, FILE_INODE + 60, file_block as u32);
    for block in 11..=file_block {
        image[3 * BS + block / 8] |= 1 << (block % 8);
    }
    set_free_counts(&mut image, 64, 32);

    put_u32(&mut image, ROOT_INODE + 4, (dir_blocks * BS) as u32);
    put_u32(&mut image, ROOT_INODE + 28, (dir_blocks * BS / 512) as u32);
    put_u32(
        &mut image,
        ROOT_INODE + 32,
        super::inode::I_FLAGS_EXTENTS | super::inode::I_FLAGS_INDEX,
    );
    put_u16(&mut image, ROOT_INODE + 56, dir_blocks as u16); // extent length

    // Preserve the original linear directory as HTREE leaf block 1.
    image.copy_within(9 * BS..10 * BS, 10 * BS);
    put_u16(&mut image, 10 * BS + 24 + 4, (BS - 24 - 12) as u16);
    let leaf_tail = 11 * BS - 12;
    put_u32(&mut image, leaf_tail, 0);
    put_u16(&mut image, leaf_tail + 4, 12);
    image[leaf_tail + 6] = 0;
    image[leaf_tail + 7] = 0xde;
    put_u32(&mut image, leaf_tail + 8, 0);
    // Later leaves: one empty record, then the same tail.
    for block in 11..file_block {
        let leaf = &mut image[block * BS..(block + 1) * BS];
        put_u16(leaf, 4, (BS - 12) as u16);
        leaf[BS - 12..BS].copy_from_slice(&[0, 0, 0, 0, 12, 0, 0, 0xde, 0, 0, 0, 0]);
    }

    // Build the HTREE root. Entry zero's hash word is the `(limit, count)`
    // overlay; its block word points at logical directory block 1.
    let root = &mut image[9 * BS..10 * BS];
    root.fill(0);
    put_u32(root, 0, 2);
    put_u16(root, 4, 12);
    root[6] = 1;
    root[7] = ftype::DIR;
    root[8] = b'.';
    put_u32(root, 12, 2);
    put_u16(root, 16, (BS - 12) as u16);
    root[18] = 2;
    root[19] = ftype::DIR;
    root[20..22].copy_from_slice(b"..");
    root[28] = super::htree::hash_version::TEA;
    root[29] = 8;
    let limit = ((BS - 32 - 8) / 8) as u16;
    put_u16(root, 32, limit);
    put_u16(root, 34, 1);
    put_u32(root, 36, 1);
    let dx_tail = 32 + limit as usize * 8;
    put_u32(root, dx_tail, 0);
    put_u32(root, dx_tail + 4, 0);

    put_u32(&mut image, SB + 92, super::superblock::compat::DIR_INDEX);
    put_u32(
        &mut image,
        SB + 96,
        super::superblock::incompat::EXTENTS | super::superblock::incompat::CSUM_SEED,
    );
    put_u32(
        &mut image,
        SB + 100,
        super::superblock::ro_compat::METADATA_CSUM,
    );
    for (i, word) in [1u32, 2, 3, 4].iter().enumerate() {
        put_u32(&mut image, SB + 236 + i * 4, *word);
    }
    put_u32(&mut image, SB + 624, 0x4d3c_2b1a);
    let free = (64 - 1 - file_block) as u32; // 64 total - blocks 0..=file_block
    put_u32(&mut image, SB + 12, free);
    put_u32(&mut image, SB + 16, 29);
    put_u16(&mut image, GDT + 12, free as u16);
    put_u16(&mut image, GDT + 14, 29);

    let sb = Superblock::parse(&image[SB..SB + 1024]).ok_or("HTREE superblock parse")?;
    if sb.hash_seed != [1, 2, 3, 4] {
        return Err("HTREE hash seed did not parse");
    }
    for block in 10..file_block {
        write_directory_block_checksum(&sb, 2, 0, &mut image[block * BS..(block + 1) * BS])
            .ok_or("HTREE leaf checksum")?;
    }
    write_htree_block_checksum(&sb, 2, 0, &mut image[9 * BS..10 * BS])
        .ok_or("HTREE root checksum")?;
    let block_bitmap = image[3 * BS..3 * BS + 8].to_vec();
    let inode_bitmap = image[4 * BS..4 * BS + 4].to_vec();
    write_bitmap_checksum(&sb, &mut image[GDT..GDT + 32], &block_bitmap, false)
        .ok_or("HTREE block bitmap checksum")?;
    write_bitmap_checksum(&sb, &mut image[GDT..GDT + 32], &inode_bitmap, true)
        .ok_or("HTREE inode bitmap checksum")?;
    for inode_no in [2u32, 12] {
        let index = (inode_no - 1) as usize;
        write_inode_checksum(
            &sb,
            inode_no,
            &mut image[ITABLE + index * INODE_SIZE..ITABLE + (index + 1) * INODE_SIZE],
        )
        .ok_or("HTREE inode checksum")?;
    }
    write_group_desc_checksum(&sb, 0, &mut image[GDT..GDT + 32]).ok_or("HTREE group checksum")?;
    write_superblock_checksum(&sb, &mut image[SB..SB + 1024]).ok_or("HTREE superblock checksum")?;
    Ok(image)
}

fn smoke_ext4_metadata_csum_htree_insert_delete_survives_remount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let image = match build_ext4_metadata_csum_htree_fixture() {
        Ok(image) => image,
        Err(error) => return TestResult::Fail(error),
    };
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("checksummed HTREE fixture did not mount"),
    };
    let root = volume.root();
    let fresh = match poll_once(root.create("fresh")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("checksummed HTREE insertion failed"),
    };
    if !matches!(poll_once(fresh.write(0, b"journal-header")), Some(Ok(14))) {
        return TestResult::Fail("checksummed HTREE fresh-file write failed");
    }
    // Unmount syncs: an allocating write defers its inode and data to
    // writeback, so dropping the volume without a sync is a crash, not
    // a remount.
    if !matches!(poll_once(fresh.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync before remount failed");
    }
    drop(fresh);
    drop(root);
    drop(volume);

    let remounted = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("HTREE checksum validation failed after insertion"),
    };
    let root = remounted.root();
    let fresh = match poll_once(root.lookup_async("fresh")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("HTREE insertion was not durable"),
    };
    let mut payload = [0u8; 14];
    if !matches!(poll_once(fresh.read(0, &mut payload)), Some(Ok(14)))
        || &payload != b"journal-header"
    {
        return TestResult::Fail("checksummed HTREE fresh-file data was not durable");
    }
    drop(fresh);
    if !matches!(poll_once(root.unlink("fresh")), Some(Ok(()))) {
        return TestResult::Fail("checksummed HTREE deletion failed");
    }
    if !matches!(poll_once(root.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync before remount failed");
    }
    drop(root);
    drop(remounted);

    let remounted = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("HTREE checksum validation failed after deletion"),
    };
    let root = remounted.root();
    if !matches!(
        poll_once(root.lookup_async("fresh")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("HTREE deletion was not durable");
    }
    if !matches!(poll_once(root.lookup_async("data")), Some(Ok(_))) {
        return TestResult::Fail("HTREE mutation damaged an unrelated leaf entry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_metadata_csum_htree_insert_delete_survives_remount
);

/// `dx_probe` refuses a root whose `limit` is not `dx_root_limit`
/// (`ERR_BAD_DX_DIR`), and `ext4_readdir` then lists the directory
/// linearly. Here the bad root also points at a leaf past the directory:
/// trusting it would fail the listing, the linear fallback finds every
/// name, and lookup (linear) still finds them too (#2554).
fn smoke_ext4_htree_readdir_falls_back_on_a_bad_root_limit() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsInstance, DIR_POS_FIRST};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const BS: usize = 1024;
    let mut image = match build_ext4_metadata_csum_htree_fixture() {
        Ok(image) => image,
        Err(error) => return TestResult::Fail(error),
    };
    // The fixture's root is block 9 (logical 0); entry zero's block word
    // sits at byte 36. Point it at logical 5 (the directory has two
    // blocks) and give the root a limit one short of `dx_root_limit`,
    // re-signing it: `dx_probe` calls that a bad index (`ERR_BAD_DX_DIR`).
    // A limit past `dx_root_limit` leaves no room for the `dx_tail`, which
    // `ext4_dx_csum_verify` fails as EFSBADCRC instead.
    let root = 9 * BS;
    let (sb, generation) = {
        let device = RamBlockDevice::from_image(512, image.clone());
        let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(volume)) => volume,
            _ => return TestResult::Fail("HTREE fixture did not mount"),
        };
        match poll_once(volume.read_inode(crate::EXT2_ROOT_INO)) {
            Some(Ok(inode)) => (volume.superblock, inode.generation),
            _ => return TestResult::Fail("root inode read failed"),
        }
    };
    let limit = u16::from_le_bytes([image[root + 32], image[root + 33]]);
    image[root + 32..root + 34].copy_from_slice(&(limit - 1).to_le_bytes());
    image[root + 36..root + 40].copy_from_slice(&5u32.to_le_bytes());
    if crate::metadata_csum::write_htree_block_checksum(
        &sb,
        crate::EXT2_ROOT_INO,
        generation,
        &mut image[root..root + BS],
    )
    .is_none()
    {
        return TestResult::Fail("no dx_tail checksum for the root");
    }
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("HTREE fixture did not mount"),
    };
    let dir = volume.root();
    let names = match poll_once(dir.readdir_async(DIR_POS_FIRST, 64)) {
        Some(Ok(entries)) => entries,
        _ => return TestResult::Fail("a bad dx_root limit must fall back to a linear readdir"),
    };
    if !names.iter().any(|entry| entry.name == "data") {
        return TestResult::Fail("the linear readdir fallback missed a name");
    }
    if !matches!(poll_once(dir.lookup_async("data")), Some(Ok(_))) {
        return TestResult::Fail("lookup must still find names through a bad index");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_htree_readdir_falls_back_on_a_bad_root_limit
);

/// `ext4_dx_find_entry` falls back to a linear scan only for what
/// `dx_probe` calls a bad index (`ERR_BAD_DX_DIR`). A well-formed index
/// whose leaf lies past `i_size`, or whose root fails its `dx_tail`
/// checksum, fails the lookup as `ext4_read_dirblock` fails it (#2554).
fn smoke_ext4_htree_lookup_fails_on_a_bad_index_block() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const BS: usize = 1024;
    let fixture = match build_ext4_metadata_csum_htree_fixture() {
        Ok(image) => image,
        Err(error) => return TestResult::Fail(error),
    };
    let root = 9 * BS;
    let lookup = |image: alloc::vec::Vec<u8>| {
        let device = RamBlockDevice::from_image(512, image);
        let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(volume)) => volume,
            _ => return None,
        };
        poll_once(volume.root().lookup_async("data")).map(|r| r.is_ok())
    };
    if lookup(fixture.clone()) != Some(true) {
        return TestResult::Fail("the intact HTREE fixture must find its name");
    }
    // Every index entry points at logical block 5; the directory has two.
    let mut past_size = fixture.clone();
    let count = usize::from(u16::from_le_bytes([
        past_size[root + 34],
        past_size[root + 35],
    ]));
    for i in 0..count {
        let at = root + 36 + 8 * i;
        past_size[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
    }
    let limit = usize::from(u16::from_le_bytes([
        past_size[root + 32],
        past_size[root + 33],
    ]));
    let tail = root + 32 + 8 * limit + 4;
    // Keep the root's checksum good so only the leaf block is wrong.
    {
        let device = RamBlockDevice::from_image(512, fixture.clone());
        let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(volume)) => volume,
            _ => return TestResult::Fail("HTREE fixture did not mount"),
        };
        let dir = match poll_once(volume.read_inode(crate::EXT2_ROOT_INO)) {
            Some(Ok(inode)) => inode,
            _ => return TestResult::Fail("root inode read failed"),
        };
        if crate::metadata_csum::write_htree_block_checksum(
            &volume.superblock,
            crate::EXT2_ROOT_INO,
            dir.generation,
            &mut past_size[root..root + BS],
        )
        .is_none()
        {
            return TestResult::Fail("no dx_tail checksum for the root");
        }
    }
    if lookup(past_size) != Some(false) {
        return TestResult::Fail("a dx leaf past i_size must fail the lookup");
    }
    let mut bad_csum = fixture;
    bad_csum[tail] ^= 0xff;
    if lookup(bad_csum) != Some(false) {
        return TestResult::Fail("a dx root with a bad checksum must fail the lookup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_htree_lookup_fails_on_a_bad_index_block
);

/// `ext4_dx_find_entry` searches the leaf the name's hash selects, then
/// each next leaf whose index hash continues that hash
/// (`ext4_htree_next_block`: the low bit marks a run of equal hashes split
/// across leaves), and no other leaf. A name filed in a leaf the index does
/// not route its hash to is not found, though a linear scan would find it;
/// a continued leaf that cannot be read fails the lookup. `.` and `..` are
/// found in the first block.
fn smoke_ext4_htree_lookup_follows_only_continued_leaves() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    use crate::htree::{ext4fs_dirhash, hash_version, lookup_hash_version};
    use crate::volume::Ext2Volume;

    const BS: usize = 1024;
    let fixture = match build_ext4_metadata_csum_htree_fixture_blocks(3) {
        Ok(image) => image,
        Err(error) => return TestResult::Fail(error),
    };
    let (root, leaf2) = (9 * BS, 11 * BS);
    let (sb, generation) = {
        let device = RamBlockDevice::from_image(512, fixture.clone());
        let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(volume)) => volume,
            _ => return TestResult::Fail("three-block HTREE fixture did not mount"),
        };
        match poll_once(volume.read_inode(crate::EXT2_ROOT_INO)) {
            Some(Ok(inode)) => (volume.superblock, inode.generation),
            _ => return TestResult::Fail("root inode read failed"),
        }
    };
    let version = lookup_hash_version(hash_version::TEA, sb.hash_unsigned());
    let hash = |name: &[u8]| ext4fs_dirhash(name, version, &sb.hash_seed).map(|h| h.hash);
    let Some(data) = hash(b"data") else {
        return TestResult::Fail("no hash for data");
    };
    // A name hashing above "data", with room above its hash.
    let Some((moved, moved_hash)) = (0..64)
        .map(|i| alloc::format!("moved{i}"))
        .filter_map(|name| hash(name.as_bytes()).map(|h| (name, h)))
        .find(|&(_, h)| h > data && h < 0xffff_fff0)
    else {
        return TestResult::Fail("no candidate name hashes above data");
    };
    let moved = moved.as_bytes();
    // The fixture with root entry 1 = (`entry_hash`, logical `entry_block`)
    // and `moved` (inode 12, a regular file) filed in logical block 2.
    let image_with = |entry_hash: u32, entry_block: u32| -> Option<Vec<u8>> {
        let mut image = fixture.clone();
        put_u16(&mut image, root + 34, 2);
        put_u32(&mut image, root + 40, entry_hash);
        put_u32(&mut image, root + 44, entry_block);
        put_u32(&mut image, leaf2, 12);
        image[leaf2 + 6] = moved.len() as u8;
        image[leaf2 + 7] = ftype::REGULAR;
        image[leaf2 + 8..leaf2 + 8 + moved.len()].copy_from_slice(moved);
        write_directory_block_checksum(&sb, 2, generation, &mut image[leaf2..leaf2 + BS])?;
        write_htree_block_checksum(&sb, 2, generation, &mut image[root..root + BS])?;
        Some(image)
    };
    let lookup = |image: &Option<Vec<u8>>, name: &[u8]| {
        let device = RamBlockDevice::from_image(512, image.clone()?);
        let volume = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0))?.ok()?;
        let dir = poll_once(volume.read_inode(crate::EXT2_ROOT_INO))?.ok()?;
        poll_once(volume.dir_lookup(crate::EXT2_ROOT_INO, &dir, name))
    };
    let found =
        |r: Option<Result<(u32, u8), FsError>>, ino: u32| matches!(r, Some(Ok((i, _))) if i == ino);

    // The index routes `moved`'s hash to logical 2.
    let direct = image_with(moved_hash, 2);
    // Logical 2 continues the hash that starts in logical 1.
    let continued = image_with(moved_hash | 1, 2);
    // Logical 2 starts a higher hash: `moved` is filed in the wrong leaf.
    let misfiled = image_with(moved_hash + 2, 2);
    // The continuing leaf lies past `i_size`.
    let past_size = image_with(moved_hash | 1, 5);
    for image in [&direct, &continued, &misfiled, &past_size] {
        if image.is_none() {
            return TestResult::Fail("could not sign a three-block HTREE image");
        }
        if !found(lookup(image, b"data"), 12) {
            return TestResult::Fail("data, in the leaf its hash selects, was not found");
        }
    }
    if !found(lookup(&direct, moved), 12) {
        return TestResult::Fail("a name in the leaf its hash selects was not found");
    }
    if !found(lookup(&continued, moved), 12) {
        return TestResult::Fail("a name in a leaf continuing its hash was not found");
    }
    if !matches!(lookup(&misfiled, moved), Some(Err(FsError::NotFound))) {
        return TestResult::Fail(
            "a name in a leaf its hash does not reach was found: the lookup scanned the directory",
        );
    }
    match lookup(&past_size, moved) {
        Some(Err(FsError::NotFound)) | Some(Ok(_)) | None => {
            return TestResult::Fail("a continued leaf past i_size must fail the lookup")
        }
        Some(Err(_)) => {}
    }
    if !found(lookup(&misfiled, b"."), crate::EXT2_ROOT_INO)
        || !found(lookup(&misfiled, b".."), crate::EXT2_ROOT_INO)
    {
        return TestResult::Fail(". and .. must be found in the first block");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_htree_lookup_follows_only_continued_leaves
);

/// [`build_ext2_image`] with a two-block root: block 0 (physical 9) keeps
/// ".", ".." and "data" with room to spare, and block 1 (physical 11)
/// holds only "late", a second link to inode 12. An insert that looks for
/// a duplicate only in the block it writes adds "late" again to block 0.
fn build_ext2_name_in_later_block_image() -> Vec<u8> {
    const BS: usize = 1024;
    const INODE_SIZE: usize = 128;
    let mut img = build_ext2_image(b"later block");
    let root_off = 5 * BS + INODE_SIZE;
    put_u32(&mut img, root_off + 4, (2 * BS) as u32);
    put_u32(&mut img, root_off + 28, (2 * BS / 512) as u32);
    put_u32(&mut img, root_off + 44, 11); // i_block[1]
    put_u16(&mut img, 5 * BS + 11 * INODE_SIZE + 26, 2); // inode 12's links
    img[3 * BS + 1] |= 1 << 3; // block 11 in use
    let late = 11 * BS;
    put_u32(&mut img, late, 12);
    put_u16(&mut img, late + 4, BS as u16);
    img[late + 6] = 4;
    img[late + 7] = ftype::REGULAR;
    img[late + 8..late + 12].copy_from_slice(b"late");
    set_free_counts(&mut img, 64, 32);
    img
}

/// `filename_create`'s EEXIST is decided again under the update lock. The
/// VFS looks a new name up before it calls the filesystem but holds no
/// lock across the call, so a name another task created in between
/// reaches the driver: each call here is that call. mkdir and symlink
/// never looked, and added a second "late" to the first block with room;
/// in an indexed directory they found the name only in the leaf they
/// wrote, and answered EINVAL/EPERM there instead of EEXIST.
fn smoke_ext2_create_refuses_a_name_another_task_added() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let root = crate::EXT2_ROOT_INO;
    let device = RamBlockDevice::from_image(512, build_ext2_name_in_later_block_image());
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("later-block fixture did not mount"),
    };
    let listed = |name: &str| {
        poll_once(volume.root().enumerate_async(0, 64))
            .and_then(Result::ok)
            .map(|entries| entries.iter().filter(|(n, _)| n == name).count())
    };
    if listed("late") != Some(1) {
        return TestResult::Fail("fixture: late must be listed once");
    }
    // EEXIST (`Busy`), and the root still lists the name once.
    let refused = |result: Option<Result<(), FsError>>| {
        matches!(result, Some(Err(FsError::Busy))) && listed("late") == Some(1)
    };
    if !refused(poll_once(volume.dir_create_directory(root, b"late", 0o755)).map(|r| r.map(drop))) {
        return TestResult::Fail(
            "mkdir of a name in a later block was not EEXIST, or added it again",
        );
    }
    if !refused(poll_once(volume.dir_create_symlink(root, b"late", b"data")).map(|r| r.map(drop))) {
        return TestResult::Fail(
            "symlink of a name in a later block was not EEXIST, or added it again",
        );
    }
    if !refused(poll_once(volume.dir_create_regular(root, b"late", 0o644)).map(|r| r.map(drop))) {
        return TestResult::Fail(
            "create of a name in a later block was not EEXIST, or added it again",
        );
    }
    if !refused(poll_once(volume.dir_hardlink(root, b"late", 12))) {
        return TestResult::Fail(
            "link of a name in a later block was not EEXIST, or added it again",
        );
    }
    // Positive control: a free name is created, once.
    if !matches!(
        poll_once(volume.dir_create_directory(root, b"fresh", 0o755)),
        Some(Ok(_))
    ) || listed("fresh") != Some(1)
    {
        return TestResult::Fail("mkdir of a free name failed beside the refused ones");
    }

    // An indexed directory: "data" lives in the leaf its hash selects.
    let image = match build_ext4_metadata_csum_htree_fixture() {
        Ok(image) => image,
        Err(error) => return TestResult::Fail(error),
    };
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("HTREE fixture did not mount"),
    };
    if !matches!(
        poll_once(volume.dir_create_directory(root, b"data", 0o755)),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("mkdir of a name in an indexed directory was not EEXIST");
    }
    if !matches!(
        poll_once(volume.dir_create_symlink(root, b"data", b"x")),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("symlink of a name in an indexed directory was not EEXIST");
    }
    let found = poll_once(volume.read_inode(root))
        .and_then(Result::ok)
        .and_then(|dir| poll_once(volume.dir_lookup(root, &dir, b"data")).and_then(Result::ok));
    if !matches!(found, Some((12, _))) {
        return TestResult::Fail("the refused creates changed what data names");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_create_refuses_a_name_another_task_added
);

/// `RENAME_NOREPLACE` is decided under the update lock, as `do_renameat2`
/// decides it with both parents locked. The rename here waits for that
/// lock while another task, holding it, files the target name; the rename
/// must then refuse (EEXIST). The check used to run before the lock, so
/// the rename replaced the new name and dropped a link of its inode.
fn smoke_ext2_rename_noreplace_sees_a_name_made_while_it_waited() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const RENAME_NOREPLACE: u32 = 1;
    let root_ino = crate::EXT2_ROOT_INO;
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"noreplace"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("ext2 fixture did not mount"),
    };
    let Some(Ok(src)) = poll_once(volume.dir_create_regular(root_ino, b"src", 0o644)) else {
        return TestResult::Fail("could not create src");
    };
    let look = |name: &[u8]| {
        poll_once(async {
            let dir = volume.authoritative_inode(root_ino).await?;
            volume.dir_lookup(root_ino, &dir, name).await
        })
        .and_then(Result::ok)
        .map(|(ino, _)| ino)
    };
    let root = volume.root();
    // The other task holds the update lock ...
    let Some(Ok(update)) = poll_once(volume.lock_inode_updates()) else {
        return TestResult::Fail("could not take the update lock");
    };
    let mut rename = root.rename_to("src", &*root, "t", RENAME_NOREPLACE);
    if poll_once(&mut rename).is_some() {
        return TestResult::Fail("the rename finished without the update lock");
    }
    // ... and files "t", a second link to "data" (inode 12), under it.
    let filed = poll_once(async {
        let mut dir = volume.authoritative_inode(root_ino).await?;
        let mut data = volume.authoritative_inode(12).await?;
        data.links_count += 1;
        volume.write_inode(12, &data).await?;
        volume
            .dir_insert(root_ino, &mut dir, b"t", 12, data.mode)
            .await
    });
    if !matches!(filed, Some(Ok(()))) {
        return TestResult::Fail("could not file t under the lock");
    }
    drop(update);
    match poll_once(&mut rename) {
        Some(Err(FsError::AlreadyExists)) => {}
        Some(Ok(())) => {
            return TestResult::Fail(
                "RENAME_NOREPLACE replaced a name created while it waited for the lock",
            )
        }
        _ => return TestResult::Fail("RENAME_NOREPLACE did not finish with EEXIST"),
    }
    drop(rename);
    let links = poll_once(volume.authoritative_inode(12))
        .and_then(Result::ok)
        .map(|inode| inode.links_count);
    if look(b"t") != Some(12) || look(b"src") != Some(src) || links != Some(2) {
        return TestResult::Fail("the refused rename changed a name or a link count");
    }
    // Positive control: with no name in the way the same rename moves src.
    if !matches!(
        poll_once(root.rename_to("src", &*root, "u", RENAME_NOREPLACE)),
        Some(Ok(()))
    ) || look(b"u") != Some(src)
        || look(b"src").is_some()
    {
        return TestResult::Fail("RENAME_NOREPLACE onto a free name did not move src");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_rename_noreplace_sees_a_name_made_while_it_waited
);

/// `ext4_dx_readdir`: an indexed directory is read in hash order from hash
/// positions, so a leaf split between two reads — which moves the upper
/// half of the leaf's hashes to a new block and packs the rest to the front
/// of the old one — skips none of the names present throughout.
///
/// The names are made in descending hash order, the names made after the
/// first read hash above all of them, and the first read stops part-way:
/// a reader resuming at a byte offset in the split leaf would find the
/// lowest names packed below it.
fn smoke_ext4_htree_readdir_survives_a_leaf_split() -> TestResult {
    use alloc::collections::BTreeSet;

    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsInstance, DIR_POS_FIRST};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let image = match build_ext4_metadata_csum_htree_fixture() {
        Ok(image) => image,
        Err(error) => return TestResult::Fail(error),
    };
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("HTREE fixture did not mount"),
    };
    let root = volume.root();
    let version = super::htree::lookup_hash_version(
        super::htree::hash_version::TEA,
        volume.superblock.hash_unsigned(),
    );
    // Long names, so a 1 KiB leaf fills after a few of them.
    let mut names: Vec<(u32, String)> = (0..24)
        .map(|i| {
            let name = alloc::format!("htree-readdir-{i:02}-{}", "x".repeat(80));
            let hash = super::htree::ext4fs_dirhash(
                name.as_bytes(),
                version,
                &volume.superblock.hash_seed,
            )
            .map_or(0, |hash| hash.hash);
            (hash, name)
        })
        .collect();
    names.sort();
    let later = names.split_off(7);
    let mut present: BTreeSet<String> = BTreeSet::new();
    present.insert(String::from("data"));
    for (_, name) in names.iter().rev() {
        if !matches!(poll_once(root.create(name)), Some(Ok(_))) {
            return TestResult::Fail("creating a name in the HTREE leaf failed");
        }
        present.insert(name.clone());
    }
    let dir_size = || match poll_once(volume.read_inode(2)) {
        Some(Ok(inode)) => inode.size,
        _ => 0,
    };
    let before = dir_size();

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let first = match poll_once(root.readdir_async(DIR_POS_FIRST, 7)) {
        Some(Ok(entries)) => entries,
        _ => return TestResult::Fail("the first read of the HTREE directory failed"),
    };
    let Some(mut pos) = first.last().map(|entry| entry.next) else {
        return TestResult::Fail("the first read of the HTREE directory was empty");
    };
    seen.extend(first.into_iter().map(|entry| entry.name));

    for (_, name) in &later {
        if dir_size() > before {
            break;
        }
        if !matches!(poll_once(root.create(name)), Some(Ok(_))) {
            return TestResult::Fail("creating a name that splits the leaf failed");
        }
    }
    if dir_size() <= before {
        return TestResult::Fail("fixture: the HTREE leaf never split");
    }

    for _ in 0..64 {
        let batch = match poll_once(root.readdir_async(pos, 3)) {
            Some(Ok(entries)) => entries,
            _ => return TestResult::Fail("reading on after the leaf split failed"),
        };
        let done = batch.len() < 3;
        if let Some(last) = batch.last() {
            pos = last.next;
        }
        seen.extend(batch.into_iter().map(|entry| entry.name));
        if done {
            return if present.is_subset(&seen) {
                TestResult::Pass
            } else {
                TestResult::Fail("a name present throughout the read was skipped by a leaf split")
            };
        }
    }
    TestResult::Fail("the read after the leaf split never finished")
}
kernel_test_in!(
    "drivers/fs/ext2/readdir",
    smoke_ext4_htree_readdir_survives_a_leaf_split
);

fn smoke_ext4_mount_extent_round_trip() -> TestResult {
    // End-to-end ext4: mount an EXTENT-based image, enumerate the root,
    // look up `data`, and read it back — driving the extent-tree block
    // mapping the legacy indirect-block test never touches.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let payload = b"narf-ext4-extents\n";
    let img = build_ext4_extent_image(payload);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("Ext2Volume::mount (ext4) failed"),
    };

    let root = volume.root();
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate_async (ext4) failed"),
    };
    if !entries
        .iter()
        .any(|(n, t)| n == "data" && *t == FileType::File)
    {
        return TestResult::Fail("ext4 enumerate did not list `data`");
    }

    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("ext4 lookup_async data failed"),
    };
    if file.stat().size != payload.len() as u64 {
        return TestResult::Fail("ext4 stat.size mismatch");
    }
    let mut buf = [0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("ext4 file.read (extent path) failed"),
    };
    if n != payload.len() || &buf[..n] != payload {
        return TestResult::Fail("ext4 file content mismatch — extent map wrong");
    }
    match poll_once(root.lookup_async("nope")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("ext4 lookup of missing name should NotFound"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_mount_extent_round_trip);

// ── ext4 extent-tree write path ─────────────────────────────────────
//
// Every regular file Linux creates on ext4 carries EXT4_EXTENTS_FL. The
// driver could overwrite such a file in place but answered `Unsupported`
// (-EINVAL at write(2)) for any block that needed a new mapping, and for
// truncate/unlink — so glibc's updwtmpx append to /var/log/wtmp failed and
// systemd-update-utmp reported "Failed to write utmp record: Invalid
// argument".

/// Mount `img`, returning the volume and the `data` file.
#[allow(clippy::type_complexity)]
fn mount_ext4_data(
    device: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
) -> Result<
    (
        narf_lib::tcb_arena::TcbArc<crate::volume::Ext2Volume<narf_block::ram::RamBlockDevice>>,
        TcbArc<dyn narf_filesystem::FileOps>,
    ),
    &'static str,
> {
    use narf_filesystem::FsInstance;
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return Err("ext4 extent fixture did not mount"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return Err("lookup of the extent-mapped `data` failed"),
    };
    Ok((volume, file))
}

/// glibc updwtmpx's shape — 384-byte appends — plus writes into holes
/// that force more than the root's four extents (`ext4_ext_grow_indepth`),
/// on a metadata_csum volume; everything reads back after a remount.
fn smoke_ext4_extent_file_grows_and_survives_remount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    let payload = b"wtmp-seed";
    let mut image = build_ext4_extent_image(payload);
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("could not sign the metadata_csum fixture");
    }
    let device = RamBlockDevice::from_image(512, image);
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let mut expected: Vec<u8> = payload.to_vec();
    // Twenty 384-byte records appended, like updwtmpx.
    for i in 0..20u8 {
        let rec = [i.wrapping_add(1); 384];
        let off = expected.len() as u64;
        match poll_once(file.write(off, &rec)) {
            Some(Ok(384)) => {}
            _ => return TestResult::Fail("appending to an extent-mapped file failed"),
        }
        expected.extend_from_slice(&rec);
    }
    // Writes into holes far past EOF: five more discontiguous extents.
    for block in [14u64, 17, 20, 23, 26] {
        let off = block * 1024 + 7;
        match poll_once(file.write(off, b"hole")) {
            Some(Ok(4)) => {}
            _ => return TestResult::Fail("writing into an extent-file hole failed"),
        }
        if expected.len() < off as usize {
            expected.resize(off as usize, 0);
        }
        expected.truncate(off as usize);
        expected.extend_from_slice(b"hole");
    }
    // Unmount syncs (see the HTREE remount test): without it the
    // deferred inode and dirty pages are simply dropped.
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync before remount failed");
    }
    drop(file);
    drop(volume);
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("the grown extent volume did not remount"),
    };
    if file.stat().size != expected.len() as u64 {
        return TestResult::Fail("i_size after appends and hole writes is wrong");
    }
    let mut got = vec![0u8; expected.len()];
    let mut at = 0usize;
    while at < got.len() {
        match poll_once(file.read(at as u64, &mut got[at..])) {
            Some(Ok(0)) | None => break,
            Some(Ok(n)) => at += n,
            Some(Err(_)) => return TestResult::Fail("reading the grown extent file failed"),
        }
    }
    if got != expected {
        return TestResult::Fail("extent file contents differ after remount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_file_grows_and_survives_remount
);

/// `truncate(0)` frees the tree (then the file grows again), and unlink of
/// an extent-mapped file succeeds — both answered `Unsupported` before.
fn smoke_ext4_extent_truncate_and_unlink() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"truncate-me"));
    let (volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if !matches!(poll_once(file.truncate(0)), Some(Ok(()))) {
        return TestResult::Fail("truncate(0) of an extent-mapped file failed");
    }
    if file.stat().size != 0 {
        return TestResult::Fail("truncate(0) left a nonzero size");
    }
    if !matches!(poll_once(file.write(0, b"again")), Some(Ok(5))) {
        return TestResult::Fail("writing after truncate(0) failed");
    }
    let mut buf = [0u8; 8];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(5))) || &buf[..5] != b"again" {
        return TestResult::Fail("data written after truncate(0) did not read back");
    }
    use narf_filesystem::FsInstance;
    let root = volume.root();
    if !matches!(poll_once(root.unlink("data")), Some(Ok(()))) {
        return TestResult::Fail("unlink of an extent-mapped file failed");
    }
    match poll_once(root.lookup_async("data")) {
        Some(Err(FsError::NotFound)) => TestResult::Pass,
        _ => TestResult::Fail("an unlinked extent file is still visible"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_extent_truncate_and_unlink);

/// Fails every read of one filesystem block (1 KiB blocks on 512-byte
/// sectors) while `bad` names it.
#[derive(Debug)]
struct BadBlockRam {
    inner: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
    bad: core::sync::atomic::AtomicU64,
}

impl narf_block::BlockDevice for BadBlockRam {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, feature: narf_block::BlockFeature) -> bool {
        self.inner.supports(feature)
    }
    async fn submit(&self, request: narf_block::BlockRequest) -> narf_block::BlockCompletion {
        let bad = self.bad.load(core::sync::atomic::Ordering::Acquire) * 2;
        let (first, end) = (request.lba, request.lba + u64::from(request.blocks));
        if bad != 0 && request.op == narf_block::BlockOp::Read && first < bad + 2 && end > bad {
            return narf_block::BlockCompletion {
                tag: 0,
                user_tag: request.user_tag,
                result: Err(narf_block::BlockError::IOError),
            };
        }
        self.inner.submit(request).await
    }
    async fn flush(&self) {
        self.inner.flush().await
    }
    async fn discard(&self, range: narf_block::LbaRange) {
        self.inner.discard(range).await
    }
    async fn cancel(&self, tag: u64) -> narf_block::CancelResult {
        self.inner.cancel(tag).await
    }
}

/// The release of an unlinked inode that fails part-way is recorded as an
/// error and not started again from the block map it began with
/// (`ext4_evict_inode`): the blocks it did free belong to other files by then.
fn smoke_ext2_failed_release_is_not_retried() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    // `data` maps block 10 in group 0 and block 60 in group 1, whose bitmap
    // (block 35) stops reading once the file is unlinked.
    const INODE: usize = 5 * 1024 + 11 * 128;
    let mut image = build_ext2_image_2group();
    put_u32(&mut image, INODE + 4, 2 * 1024);
    put_u32(&mut image, INODE + 28, 4);
    put_u32(&mut image, INODE + 44, 60);
    image[3 * 1024 + 1..3 * 1024 + 4].copy_from_slice(&[0x03, 0, 0]);
    let device = alloc::sync::Arc::new(BadBlockRam {
        inner: RamBlockDevice::from_image(512, image),
        bad: core::sync::atomic::AtomicU64::new(0),
    });
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device.clone(),
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let victim = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    if !matches!(poll_once(root.unlink("data")), Some(Ok(()))) {
        return TestResult::Fail("unlink of the open file failed");
    }
    device.bad.store(35, core::sync::atomic::Ordering::Release);
    drop(victim);
    // The next change runs the release: block 10 goes, block 60 cannot.
    let block_10_used = || device.inner.snapshot()[3 * 1024 + 1] & 0x02 != 0;
    let keep = match poll_once(root.create("keep")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create after the failed release failed"),
    };
    if block_10_used() || volume.orphans_queued() {
        return TestResult::Fail("the release must run once, up to the unreadable bitmap");
    }
    if device.inner.snapshot()[1024 + 58] & 0x02 == 0 {
        return TestResult::Fail("a failed release must be recorded as an error");
    }
    // `keep` is given block 10, and every later change leaves it alone.
    if !matches!(poll_once(keep.write(0, &[b'k'; 1024])), Some(Ok(1024)))
        || !matches!(poll_once(keep.fsync(false)), Some(Ok(())))
        || !block_10_used()
    {
        return TestResult::Fail("the freed block was not allocated again");
    }
    if !matches!(poll_once(root.create("other")), Some(Ok(_))) {
        return TestResult::Fail("a later create failed");
    }
    if !block_10_used() {
        return TestResult::Fail("a retried release freed a block another file owns");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_failed_release_is_not_retried);

/// A write into an UNWRITTEN (fallocated) extent converts just that block:
/// the rest of the extent still reads as zeros, and the written block holds
/// the new bytes with zeros around them (`ext4_split_convert_extents`).
fn smoke_ext4_extent_write_converts_unwritten() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    let mut image = build_ext4_extent_image(b"x");
    let file_ib = 5 * 1024 + 11 * 128 + 40;
    // One 3-block unwritten extent over blocks 10..=12 (ee_len > 32768).
    put_u16(&mut image, file_ib + 16, 3 + 0x8000);
    put_u32(&mut image, 5 * 1024 + 11 * 128 + 4, 3 * 1024); // i_size
    image[3 * 1024 + 1] = 0x1F; // blocks 8..=12 in use
    set_free_counts(&mut image, 64, 32);
    // Garbage on disk under the unwritten extent must never surface.
    for b in &mut image[10 * 1024..13 * 1024] {
        *b = 0xAA;
    }
    let device = RamBlockDevice::from_image(512, image);
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if !matches!(poll_once(file.write(1024 + 5, b"XY")), Some(Ok(2))) {
        return TestResult::Fail("writing into an unwritten extent failed");
    }
    let mut got = vec![0u8; 3 * 1024];
    let mut at = 0usize;
    while at < got.len() {
        match poll_once(file.read(at as u64, &mut got[at..])) {
            Some(Ok(0)) | None => break,
            Some(Ok(n)) => at += n,
            Some(Err(_)) => return TestResult::Fail("reading the converted extent failed"),
        }
    }
    let mut want = vec![0u8; 3 * 1024];
    want[1024 + 5] = b'X';
    want[1024 + 6] = b'Y';
    if got != want {
        return TestResult::Fail("unwritten blocks leaked stale data or lost the write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_write_converts_unwritten
);

/// Deleting a file whose block map or `i_file_acl` is damaged frees nothing
/// through the damage: an extent node must pass `__ext4_ext_check`, a block
/// an indirect map names must lie in the data zone, and an xattr block must
/// be one. Each is recorded as a filesystem error instead.
fn smoke_ext4_delete_of_damaged_file_frees_nothing() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    const INODE: usize = 5 * 1024 + 11 * 128;
    const NODE: usize = 20 * 1024;
    // An extent node header, then one entry: the logical key and the block.
    fn node(image: &mut [u8], at: usize, max: u16, depth: u16, key: u32, block: u32) {
        put_u16(image, at, 0xF30A);
        put_u16(image, at + 2, 1);
        put_u16(image, at + 4, max);
        put_u16(image, at + 6, depth);
        put_u32(image, at + 12, key);
        let len_or_block = if depth == 0 { 1 } else { block };
        put_u32(image, at + 16, len_or_block);
        put_u32(image, at + 20, if depth == 0 { block } else { 0 });
    }
    type Damage = fn(&mut [u8]);
    let cases: [(&str, bool, Damage); 7] = [
        ("a leaf that runs into its sibling's range", true, |i| {
            node(i, INODE + 40, 4, 1, 0, 20);
            put_u16(i, INODE + 42, 2);
            put_u32(i, INODE + 64, 1);
            put_u32(i, INODE + 68, 21);
            put_u32(i, INODE + 72, 0);
            node(i, NODE, 84, 0, 0, 30);
            put_u32(i, NODE + 16, 2);
            node(i, NODE + 1024, 84, 0, 1, 33);
        }),
        ("a leaf that does not start at its index key", true, |i| {
            node(i, INODE + 40, 4, 1, 0, 20);
            node(i, NODE, 84, 0, 5, 30);
        }),
        ("a leaf with an extent in the inode table", true, |i| {
            node(i, INODE + 40, 4, 1, 0, 20);
            node(i, NODE, 84, 0, 0, 6);
        }),
        ("an index node that names itself", true, |i| {
            node(i, INODE + 40, 4, 2, 0, 20);
            node(i, NODE, 84, 1, 0, 20);
        }),
        ("a direct pointer to the inode table", false, |i| {
            put_u32(i, INODE + 40, 6);
        }),
        (
            "an indirect block with a pointer to the bitmap",
            false,
            |i| {
                put_u32(i, INODE + 40, 0);
                put_u32(i, INODE + 40 + 12 * 4, 20);
                put_u32(i, NODE, 30);
                put_u32(i, NODE + 4, 3);
            },
        ),
        ("an i_file_acl naming a data block", false, |i| {
            put_u32(i, INODE + 104, 30);
        }),
    ];
    // Each deleted with nothing holding it, and with its release left to the
    // last user, which later changes must not run again.
    for ((what, extents, damage), held) in cases.into_iter().flat_map(|c| [(c, false), (c, true)]) {
        let mut image = if extents {
            build_ext4_extent_image(b"x")
        } else {
            build_ext2_image(b"x")
        };
        damage(&mut image);
        // Blocks 20 and 21 (nodes) and 30 to 33 (another file's) are in use.
        image[3 * 1024 + 2] |= 0x18;
        image[3 * 1024 + 3] |= 0xE0;
        image[3 * 1024 + 4] |= 0x01;
        set_free_counts(&mut image, 64, 32);
        let device = RamBlockDevice::from_image(512, image);
        let volume = match poll_once(crate::volume::Ext2Volume::mount(
            device.clone(),
            narf_lib::id::DomainId::DRIVER_0,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail(what),
        };
        let before = device.snapshot();
        let root = volume.root();
        let node = match poll_once(root.lookup_async("data")) {
            Some(Ok(node)) => held.then_some(node),
            _ => return TestResult::Fail(what),
        };
        if !matches!(poll_once(root.unlink("data")), Some(Ok(()))) {
            return TestResult::Fail(what);
        }
        drop(node);
        for _ in 0..2 {
            if !matches!(poll_once(root.syncfs()), Some(Ok(()))) {
                return TestResult::Fail("a damaged file must not fail later syncs");
            }
        }
        let after = device.snapshot();
        // The xattr case still frees the file's own block 10.
        let own = if what.contains("acl") { 0x02 } else { 0 };
        let kept = |at: usize, but: u8| before[at] & !but == after[at] & !but;
        if !(0..8).all(|i| kept(3 * 1024 + i, if i == 1 { own } else { 0 })) {
            return TestResult::Fail(what);
        }
        if after[1024 + 58] & 0x02 == 0 || volume.orphans_queued() {
            return TestResult::Fail("damage found by a delete must be recorded as an error");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_delete_of_damaged_file_frees_nothing
);

/// Moving extents checks every node it will change before it writes one: a
/// damaged later leaf leaves the leaves before it as they were.
fn smoke_ext4_shift_checks_all_nodes_first() -> TestResult {
    const INODE: usize = 5 * 1024 + 11 * 128;
    fn header(image: &mut [u8], at: usize, entries: u16, max: u16, depth: u16) {
        for (i, v) in [0xF30A, entries, max, depth].into_iter().enumerate() {
            put_u16(image, at + i * 2, v);
        }
    }
    let mut image = build_ext4_extent_image(b"x");
    put_u32(&mut image, INODE + 4, 4 * 1024); // i_size
    put_u32(&mut image, INODE + 28, 12); // i_blocks: four data, two nodes
    header(&mut image, INODE + 40, 2, 4, 1);
    for (i, (key, block)) in [(0u32, 20u32), (2, 21)].into_iter().enumerate() {
        put_u32(&mut image, INODE + 52 + i * 12, key);
        put_u32(&mut image, INODE + 56 + i * 12, block);
        put_u32(&mut image, INODE + 60 + i * 12, 0);
    }
    // Leaf 20 maps blocks 0 and 1 apart; leaf 21 says 3, not 2.
    header(&mut image, 20 * 1024, 2, 84, 0);
    for (i, block) in [30u32, 32].into_iter().enumerate() {
        put_u32(&mut image, 20 * 1024 + 12 + i * 12, i as u32);
        put_u32(&mut image, 20 * 1024 + 16 + i * 12, 1);
        put_u32(&mut image, 20 * 1024 + 20 + i * 12, block);
    }
    header(&mut image, 21 * 1024, 1, 84, 0);
    put_u32(&mut image, 21 * 1024 + 12, 3);
    put_u32(&mut image, 21 * 1024 + 16, 1);
    put_u32(&mut image, 21 * 1024 + 20, 34);
    image[3 * 1024 + 2] |= 0x18;
    image[3 * 1024 + 3] |= 0xA0;
    image[3 * 1024 + 4] |= 0x02;
    set_free_counts(&mut image, 64, 32);
    let device = narf_block::ram::RamBlockDevice::from_image(512, image);
    let (_volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let before = device.snapshot();
    const INSERT_RANGE: u32 = 0x20;
    if !matches!(
        poll_once(file.fallocate(INSERT_RANGE, 1024, 1024)),
        Some(Err(narf_filesystem::FsError::Corrupted))
    ) {
        return TestResult::Fail("a shift over a damaged leaf must be EFSCORRUPTED");
    }
    if device.snapshot()[20 * 1024..22 * 1024] != before[20 * 1024..22 * 1024] {
        return TestResult::Fail("a refused shift left part of the tree moved");
    }
    // The same with the last leaf sound, but mapping the last logical block:
    // the shift has nowhere to move it.
    let mut image = before;
    let last = u32::MAX - 1;
    put_u32(&mut image, INODE + 64, last);
    put_u32(&mut image, 21 * 1024 + 12, last);
    let device = narf_block::ram::RamBlockDevice::from_image(512, image);
    let (_volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let before = device.snapshot();
    if !matches!(
        poll_once(file.fallocate(INSERT_RANGE, 1024, 1024)),
        Some(Err(narf_filesystem::FsError::InvalidData))
    ) || device.snapshot()[20 * 1024..22 * 1024] != before[20 * 1024..22 * 1024]
    {
        return TestResult::Fail("a shift past the last logical block must be EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_shift_checks_all_nodes_first);

/// `data=ordered` for an unwritten-extent conversion in an external
/// leaf block: converting it changes neither `i_blocks` nor the inode
/// root, so an allocation-only ordered queue missed it and a journal
/// commit (here the root directory's `fsync`, as a timer commit would)
/// made the converted block file data while the written bytes were
/// still only in the page cache — after a power cut the file would
/// read back the zero-fill instead of the write. The commit must
/// write the inode's dirty data first.
fn smoke_ext4_ordered_conversion_in_external_leaf() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    // The journal fixture (empty log), turned into an ext4 volume whose
    // file (inode 12, named "ondisk" by the fixture's root) has a
    // depth-1 extent tree: leaf block 40 holds a written extent over
    // block 41 and a 3-block unwritten extent over blocks 42..=44.
    let mut image = crate::journal_tests::ext3_image(false, 1, 0x8000 | 0o600);
    crate::journal_tests::empty_log(&mut image);
    put_u32(&mut image, 1024 + 96, 0x2 | 0x40); // filetype | EXTENTS
    let file_off = 5 * 1024 + 11 * 128;
    put_u16(&mut image, file_off, 0x8000 | 0o644);
    put_u32(&mut image, file_off + 4, 4 * 1024); // i_size
    put_u16(&mut image, file_off + 26, 1); // i_links_count
    put_u32(&mut image, file_off + 28, 10); // i_blocks: leaf + 4 data
    put_u32(&mut image, file_off + 32, 0x0008_0000); // EXT4_EXTENTS_FL
    let ib = file_off + 40;
    put_u16(&mut image, ib, 0xF30A); // eh_magic
    put_u16(&mut image, ib + 2, 1); // eh_entries
    put_u16(&mut image, ib + 4, 4); // eh_max
    put_u16(&mut image, ib + 6, 1); // eh_depth
    put_u32(&mut image, ib + 12, 0); // ei_block
    put_u32(&mut image, ib + 16, 40); // ei_leaf_lo
    let leaf = 40 * 1024;
    put_u16(&mut image, leaf, 0xF30A);
    put_u16(&mut image, leaf + 2, 2);
    put_u16(&mut image, leaf + 4, 84);
    put_u16(&mut image, leaf + 6, 0);
    put_u32(&mut image, leaf + 12, 0); // ee_block
    put_u16(&mut image, leaf + 16, 1); // ee_len
    put_u32(&mut image, leaf + 20, 41); // ee_start_lo
    put_u32(&mut image, leaf + 24, 1);
    put_u16(&mut image, leaf + 28, 3 + 0x8000); // unwritten
    put_u32(&mut image, leaf + 32, 42);
    for b in &mut image[42 * 1024..43 * 1024] {
        *b = 0xAA;
    }
    let device = RamBlockDevice::from_image(512, image);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("journaled extent fixture did not mount"),
    };
    if !volume.journaling() {
        return TestResult::Fail("the fixture mount is not journaling");
    }
    let root = volume.root();
    let file = match poll_once(root.lookup_async("ondisk")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup of the extent file failed"),
    };
    if !matches!(poll_once(file.write(1024 + 5, b"XY")), Some(Ok(2))) {
        return TestResult::Fail("writing into the unwritten extent failed");
    }
    // Commit the transaction without syncing the file itself: the
    // ordered queue is what must put the data on the device first.
    if !matches!(poll_once(root.fsync(false)), Some(Ok(()))) {
        return TestResult::Fail("root fsync (the commit) failed");
    }
    let img = device.snapshot();
    if &img[42 * 1024 + 5..42 * 1024 + 7] != b"XY" {
        return TestResult::Fail(
            "the commit exposed the converted block before its data reached the device",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_ordered_conversion_in_external_leaf
);

/// A full volume answers `NoSpace` (-ENOSPC), the answer `ext4_mb_new_blocks`
/// gives — not the `Unsupported` (-EINVAL) the driver gave for every grow.
fn smoke_ext4_extent_grow_on_full_volume_is_enospc() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    let mut image = build_ext4_extent_image(b"full");
    for b in &mut image[3 * 1024..3 * 1024 + 8] {
        *b = 0xFF;
    }
    let device = RamBlockDevice::from_image(512, image);
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    match poll_once(file.write(4096, b"more")) {
        Some(Err(FsError::NoSpace)) => TestResult::Pass,
        _ => TestResult::Fail("growing an extent file on a full volume must be NoSpace"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_grow_on_full_volume_is_enospc
);

/// `ext4_mknod` and `ext4_mkdir` after `inode_init_owner`: a FIFO, a socket and
/// a directory have their owner and mode from the beginning, and a FIFO is one
/// buffer for all who open it.
fn smoke_ext2_new_nodes_are_born_with_owner_and_mode() -> TestResult {
    use narf_filesystem::{FileType, FsError, NewDirAttrs};

    let Some(root) = mount_root(build_ext2_image(b"data")) else {
        return TestResult::Fail("mount failed");
    };
    for (name, kind) in [("fifo", FileType::Fifo), ("sock", FileType::Socket)] {
        match poll_once(root.mknod_with_attrs(name, kind, 0, 0o620, 70_000, 80_000)) {
            Some(Ok(node))
                if node.stat().mode.file_type == kind
                    && node.stat().mode.perms == 0o620
                    && node.owners() == (70_000, 80_000)
                    && node.fifo_shared().is_some() == (kind == FileType::Fifo) => {}
            _ => return TestResult::Fail("the new node has another type, owner or mode"),
        }
    }
    let attrs = NewDirAttrs {
        perms: 0o2700,
        uid: 70_000,
        gid: 80_000,
    };
    match poll_once(root.mkdir_with_attrs("own", attrs)) {
        Some(Ok(dir)) if dir.dir_owners() == (70_000, 80_000) && dir.dir_mode() == 0o2700 => {}
        _ => return TestResult::Fail("the new directory has another owner or mode"),
    }
    match poll_once(root.symlink_with_owner("link", "own", 70_000, 80_000)) {
        Some(Ok(link)) if link.owners() == (70_000, 80_000) => {}
        _ => return TestResult::Fail("the new symlink has another owner"),
    }
    // Device nodes are not made here.
    let device = root.mknod("null", FileType::Special, 0x103);
    if !matches!(poll_once(device), Some(Err(FsError::Unsupported))) {
        return TestResult::Fail("a device node was made");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_new_nodes_are_born_with_owner_and_mode
);

// ── ext4 extended attributes and POSIX ACLs ─────────────────────────
//
// The driver had no xattr store: every set answered `Unsupported`, so the
// syscall layer returned -EOPNOTSUPP for `system.posix_acl_*`,
// systemd-tmpfiles concluded the root filesystem has no ACLs, and
// /var/log/journal never got its group:adm / group:wheel entries.

/// uapi `system.posix_acl_*` bytes (version 2): user::rwx group::r-x
/// group:<gid>:r-x mask::r-x other::---.
fn uapi_group_acl(gid: u32) -> Vec<u8> {
    use narf_filesystem::{
        AclEntry, PosixAcl, ACL_GROUP, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_USER_OBJ,
    };
    PosixAcl::from_entries(vec![
        AclEntry::tagged(ACL_USER_OBJ, 7),
        AclEntry::tagged(ACL_GROUP_OBJ, 5),
        AclEntry::with_id(ACL_GROUP, gid, 5),
        AclEntry::tagged(ACL_MASK, 5),
        AclEntry::tagged(ACL_OTHER, 0),
    ])
    .to_xattr()
}

fn count_used_blocks(image: &[u8]) -> u32 {
    image[3 * 1024..3 * 1024 + 8]
        .iter()
        .map(|b| b.count_ones())
        .sum()
}

/// tmpfiles' `a+ /var/log/journal ... d:group:adm:r-x,group:adm:r-x`: an
/// access and a default ACL on a directory and a user xattr on a file land
/// in the in-inode region and an xattr block, survive a remount, update the
/// mode (`posix_acl_update_mode`), feed the VFS's `default_acl()` hook and
/// DAC check, and list.
fn smoke_ext4_xattr_acl_roundtrip_survives_remount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::XATTR_NAME_POSIX_ACL_DEFAULT as DEFAULT;
    use narf_filesystem::{AclType, FsInstance, XATTR_NAME_POSIX_ACL_ACCESS as ACCESS};
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"j", 256));
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let adm = uapi_group_acl(4);
    let wheel = uapi_group_acl(998);
    let root = volume.root();
    if root.access_acl_present() != Some(false) {
        return TestResult::Fail("an xattr-free directory must say so cheaply");
    }
    if !matches!(poll_once(root.set_xattr(ACCESS, &adm, 0)), Some(Ok(()))) {
        return TestResult::Fail("setting an access ACL on an ext4 directory failed");
    }
    if !matches!(poll_once(root.set_xattr(DEFAULT, &wheel, 0)), Some(Ok(()))) {
        return TestResult::Fail("setting a default ACL on an ext4 directory failed");
    }
    if !matches!(poll_once(file.set_xattr(ACCESS, &adm, 0)), Some(Ok(()))) {
        return TestResult::Fail("setting an access ACL on an ext4 file failed");
    }
    // A value too big for the inode body forces the external block.
    let big = vec![0x5a; 300];
    if !matches!(poll_once(file.set_xattr("user.big", &big, 0)), Some(Ok(()))) {
        return TestResult::Fail("setting a 300-byte user xattr failed");
    }
    drop((file, root, volume));
    let (volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("volume with xattrs did not remount"),
    };
    let root = volume.root();
    if poll_once(root.get_xattr(ACCESS)).and_then(Result::ok) != Some(adm.clone())
        || poll_once(root.get_xattr(DEFAULT)).and_then(Result::ok) != Some(wheel.clone())
    {
        return TestResult::Fail("directory ACLs did not survive the remount");
    }
    if root.access_acl_present() == Some(false) {
        return TestResult::Fail("a directory with an ACL must not claim to have none");
    }
    if root.default_acl() != Some(wheel) {
        return TestResult::Fail("DirOps::default_acl must hand the VFS the default ACL");
    }
    if poll_once(file.get_xattr(ACCESS)).and_then(Result::ok) != Some(adm)
        || poll_once(file.get_xattr("user.big")).and_then(Result::ok) != Some(big)
    {
        return TestResult::Fail("file xattrs did not survive the remount");
    }
    // posix_acl_update_mode: the mode becomes user::rwx, mask r-x, other --- = 0750.
    if root.dir_mode() & 0o777 != 0o750 || file.stat().mode.perms & 0o777 != 0o750 {
        return TestResult::Fail("setting an access ACL did not rewrite the mode");
    }
    let names = poll_once(file.list_xattr())
        .and_then(Result::ok)
        .unwrap_or_default();
    if names != b"system.posix_acl_access\0user.big\0" {
        return TestResult::Fail("listxattr did not report both attributes");
    }
    // The VFS DAC check sees the ACL: gid 4 may read, gid 5 may not.
    let acl = match poll_once(narf_filesystem::acl_of_file(file.as_ref(), AclType::Access)) {
        Some(Ok(Some(acl))) => acl,
        _ => return TestResult::Fail("acl_of_file did not decode the stored ACL"),
    };
    let owner = narf_filesystem::FileOwner {
        uid: 0,
        gid: 0,
        perms: 0o750,
        is_dir: false,
    };
    let read = narf_filesystem::AccessRequest {
        read: true,
        write: false,
        exec: false,
    };
    let member = narf_filesystem::Accessor {
        uid: 1000,
        gid: 4,
        ..Default::default()
    };
    let stranger = narf_filesystem::Accessor {
        uid: 1000,
        gid: 5,
        ..Default::default()
    };
    if !narf_filesystem::posix_access_ok_with_acl(owner, &member, read, Some(&acl))
        || narf_filesystem::posix_access_ok_with_acl(owner, &stranger, read, Some(&acl))
    {
        return TestResult::Fail("the stored ACL did not decide the DAC check");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_xattr_acl_roundtrip_survives_remount
);

/// 128-byte inodes (no in-inode region) on a metadata_csum volume: the ACL
/// goes to a checksummed xattr block, which the remount verifies.
fn smoke_ext4_xattr_block_metadata_csum_survives_remount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::XATTR_NAME_POSIX_ACL_ACCESS as ACCESS;
    let mut image = build_ext4_extent_image(b"csum");
    if sign_ext4_metadata_csum_fixture(&mut image).is_err() {
        return TestResult::Fail("could not sign the metadata_csum fixture");
    }
    let device = RamBlockDevice::from_image(512, image);
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let acl = uapi_group_acl(4);
    if !matches!(poll_once(file.set_xattr(ACCESS, &acl, 0)), Some(Ok(()))) {
        return TestResult::Fail("setting an ACL on a 128-byte inode failed");
    }
    drop((file, volume));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(_) => {
            return TestResult::Fail("metadata_csum volume with an xattr block did not remount")
        }
    };
    match poll_once(file.get_xattr(ACCESS)) {
        Some(Ok(v)) if v == acl => TestResult::Pass,
        _ => TestResult::Fail("the checksummed xattr block did not read back"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_xattr_block_metadata_csum_survives_remount
);

/// `posix_acl_chmod` keeps the mask in step with chmod, and unlinking the
/// file releases its xattr block (`ext4_xattr_delete_inode`).
fn smoke_ext4_acl_chmod_masks_and_unlink_frees_block() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{AclType, FsInstance, ACL_MASK, XATTR_NAME_POSIX_ACL_ACCESS as ACCESS};
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"chmod"));
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let before = count_used_blocks(&device.snapshot());
    if !matches!(
        poll_once(file.set_xattr(ACCESS, &uapi_group_acl(4), 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("setting an ACL failed");
    }
    if count_used_blocks(&device.snapshot()) != before + 1 {
        return TestResult::Fail("a 128-byte inode's ACL must take one xattr block");
    }
    if !matches!(poll_once(file.set_perms(0o600)), Some(Ok(()))) {
        return TestResult::Fail("chmod 0600 failed");
    }
    let acl = match poll_once(narf_filesystem::acl_of_file(file.as_ref(), AclType::Access)) {
        Some(Ok(Some(acl))) => acl,
        _ => return TestResult::Fail("the ACL vanished on chmod"),
    };
    if acl
        .entries
        .iter()
        .find(|e| e.tag == ACL_MASK)
        .map(|e| e.perm)
        != Some(0)
    {
        return TestResult::Fail("chmod 0600 must set the ACL mask to ---");
    }
    drop(file);
    if !matches!(poll_once(volume.root().unlink("data")), Some(Ok(()))) {
        return TestResult::Fail("unlink of the ACL-carrying file failed");
    }
    // The data block and the xattr block both come back.
    if count_used_blocks(&device.snapshot()) != before - 1 {
        return TestResult::Fail("unlink must free the file's xattr block");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_acl_chmod_masks_and_unlink_frees_block
);

/// Linux's refusals: a default ACL on a file (`acl ? -EACCES : 0`), an
/// ACL whose entries are not a valid sequence (-EINVAL), an unknown
/// `a_version` (`Unsupported`, which the syscall layer reports as
/// -EOPNOTSUPP for an ACL name), XATTR_CREATE/XATTR_REPLACE (-EEXIST /
/// -ENODATA), a missing attribute (-ENODATA), and a value no single block
/// can hold (-ENOSPC without ea_inode). Then hand-built corrupt on-disk
/// entries (`check_xattrs`): a value overlapping the names area, an
/// `e_value_inum` on a volume without the `ea_inode` feature, an oversize
/// `e_value_size`, and a NUL in a name must each be rejected cleanly.
fn smoke_ext4_xattr_rejects_like_linux() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::XATTR_NAME_POSIX_ACL_DEFAULT as DEFAULT;
    use narf_filesystem::{FsError, XATTR_NAME_POSIX_ACL_ACCESS as ACCESS};
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"neg", 256));
    let (_volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let set = |name: &str, value: &[u8], flags: u32| poll_once(file.set_xattr(name, value, flags));
    if !matches!(
        set(DEFAULT, &uapi_group_acl(4), 0),
        Some(Err(FsError::PermissionDenied))
    ) {
        return TestResult::Fail("a default ACL on a regular file must be PermissionDenied");
    }
    // Removing a default ACL that cannot exist is a successful no-op.
    if !matches!(poll_once(file.remove_xattr(DEFAULT)), Some(Ok(()))) {
        return TestResult::Fail("removing a file's (absent) default ACL must succeed");
    }
    let mut bad_tag = uapi_group_acl(4);
    bad_tag[4] = 0x40;
    if !matches!(set(ACCESS, &bad_tag, 0), Some(Err(FsError::InvalidData))) {
        return TestResult::Fail("an ACL with an unknown tag must be InvalidData");
    }
    let mut v1 = uapi_group_acl(4);
    v1[0] = 1;
    if !matches!(set(ACCESS, &v1, 0), Some(Err(FsError::Unsupported))) {
        return TestResult::Fail("an ACL with a_version 1 must be Unsupported (EOPNOTSUPP)");
    }
    if !matches!(set("user.a", b"1", 1), Some(Ok(())))
        || !matches!(set("user.a", b"2", 1), Some(Err(FsError::Busy)))
    {
        return TestResult::Fail("XATTR_CREATE on an existing name must be Busy (EEXIST)");
    }
    if !matches!(set("user.missing", b"x", 2), Some(Err(FsError::NotFound))) {
        return TestResult::Fail("XATTR_REPLACE on a missing name must be NotFound (ENODATA)");
    }
    if !matches!(
        poll_once(file.get_xattr("user.missing")),
        Some(Err(FsError::NotFound))
    ) || !matches!(
        poll_once(file.remove_xattr("user.missing")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("get/remove of a missing xattr must be NotFound (ENODATA)");
    }
    if !matches!(
        set("user.huge", &vec![1u8; 2048], 0),
        Some(Err(FsError::NoSpace))
    ) {
        return TestResult::Fail("a value larger than a block must be NoSpace (ENOSPC)");
    }
    match poll_once(file.get_xattr("user.a")) {
        Some(Ok(v)) if v == b"1" => {}
        _ => return TestResult::Fail("a refused XATTR_CREATE clobbered the stored value"),
    }
    // Corrupt-entry fixtures: `user.a` sits in file inode 12's in-inode
    // region (inode table at block 5, 256-byte inodes, `i_extra_isize`
    // 32, so the magic is at +160 and the first entry at +164). Each
    // mutation is applied to a fresh copy of the stored image and must
    // make the read fail with InvalidData, never return forged bytes.
    let stored = device.snapshot();
    let entry = 5 * 1024 + 11 * 256 + 164;
    if stored[entry] != 1 || stored[entry + 16] != b'a' {
        return TestResult::Fail("user.a is not the first in-inode xattr entry");
    }
    for case in 0..4 {
        let mut img = stored.clone();
        match case {
            // e_value_offs pointing into the entry/name area.
            0 => put_u16(&mut img, entry + 2, 0),
            // e_value_inum without the ea_inode feature.
            1 => put_u32(&mut img, entry + 4, 12),
            // e_value_size over EXT4_XATTR_SIZE_MAX (1 << 24).
            2 => put_u32(&mut img, entry + 8, (1 << 24) + 1),
            // NUL inside the name.
            _ => img[entry + 16] = 0,
        }
        let corrupt_device = RamBlockDevice::from_image(512, img);
        let (_volume, file) = match mount_ext4_data(corrupt_device) {
            Ok(v) => v,
            Err(e) => return TestResult::Fail(e),
        };
        if !matches!(
            poll_once(file.get_xattr("user.a")),
            Some(Err(FsError::InvalidData))
        ) {
            return TestResult::Fail("a corrupt xattr entry was not rejected");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_xattr_rejects_like_linux);

/// An allocating write defers its inode to writeback, so the cached inode
/// is ahead of the disk copy. Directory mutations on that file must start
/// from the cached inode: rename/link/unlink used to mutate the stale
/// disk copy and write it back, rolling size and block map back to before
/// the write (the #3293 sibling in `dir_mut.rs`).
fn smoke_ext4_dir_mut_after_deferred_write_keeps_size_and_data() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"seed", 256));
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // Allocating write past the first block: size and extents exist only
    // in the cached inode until writeback.
    if !matches!(poll_once(file.write(1024, &[0xa5; 2048])), Some(Ok(2048))) {
        return TestResult::Fail("allocating write failed");
    }
    let root = volume.root();
    if !matches!(poll_once(root.rename("data", "moved")), Some(Ok(()))) {
        return TestResult::Fail("rename after a deferred write failed");
    }
    if !matches!(poll_once(root.link("moved", "alias")), Some(Ok(()))) {
        return TestResult::Fail("link after a deferred write failed");
    }
    if !matches!(poll_once(root.unlink("moved")), Some(Ok(()))) {
        return TestResult::Fail("unlink after a deferred write failed");
    }
    if file.stat().size != 3072 {
        return TestResult::Fail("a directory mutation rolled the cached size back");
    }
    if !matches!(poll_once(root.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("syncfs failed");
    }
    drop((file, root, volume));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("volume did not remount"),
    };
    let file = match poll_once(volume.root().lookup_async("alias")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("the surviving link did not resolve after remount"),
    };
    if file.stat().size != 3072 {
        return TestResult::Fail("size after rename/link/unlink and remount is wrong");
    }
    let mut got = vec![0u8; 3072];
    let mut at = 0usize;
    while at < got.len() {
        match poll_once(file.read(at as u64, &mut got[at..])) {
            Some(Ok(0)) | None => break,
            Some(Ok(n)) => at += n,
            Some(Err(_)) => return TestResult::Fail("reading after remount failed"),
        }
    }
    let mut want = vec![0u8; 3072];
    want[..4].copy_from_slice(b"seed");
    want[1024..].fill(0xa5);
    if got != want {
        return TestResult::Fail("contents after rename/link/unlink and remount differ");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_dir_mut_after_deferred_write_keeps_size_and_data
);

/// `setxattr`/`removexattr` after an allocating (deferred-inode) write:
/// `xattr_store` used to write the raw disk slot back over the deferred
/// size/extent root, and the cache was then refreshed from that stale
/// slot. The external-block set, a second deferred write, the block's
/// removal and an in-inode set must all keep size, data and `i_blocks`
/// accounting exact.
fn smoke_ext4_xattr_after_deferred_write_keeps_size_and_data() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"seed", 256));
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let before = count_used_blocks(&device.snapshot());
    if !matches!(poll_once(file.write(1024, &[0xa5; 2048])), Some(Ok(2048))) {
        return TestResult::Fail("allocating write failed");
    }
    // 300 bytes does not fit the 256-byte inode body: external block.
    let big = vec![0x5a; 300];
    if !matches!(poll_once(file.set_xattr("user.big", &big, 0)), Some(Ok(()))) {
        return TestResult::Fail("setxattr after a deferred write failed");
    }
    if file.stat().size != 3072 {
        return TestResult::Fail("setxattr rolled the cached size back");
    }
    if poll_once(file.get_xattr("user.big")).and_then(Result::ok) != Some(big) {
        return TestResult::Fail("the stored xattr did not read back");
    }
    if !matches!(poll_once(file.write(3072, &[0x3c; 1024])), Some(Ok(1024))) {
        return TestResult::Fail("second allocating write failed");
    }
    if !matches!(poll_once(file.remove_xattr("user.big")), Some(Ok(()))) {
        return TestResult::Fail("removexattr after a deferred write failed");
    }
    if !matches!(
        poll_once(file.set_xattr("user.small", b"v", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("in-inode setxattr failed");
    }
    if file.stat().size != 4096 {
        return TestResult::Fail("xattr removal rolled the cached size back");
    }
    let root = volume.root();
    if !matches!(poll_once(root.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("syncfs failed");
    }
    drop((file, root, volume));
    // Three data blocks were allocated; the xattr block came back.
    if count_used_blocks(&device.snapshot()) != before + 3 {
        return TestResult::Fail("block accounting after deferred writes and xattr churn is wrong");
    }
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("volume with xattrs did not remount"),
    };
    if file.stat().size != 4096 {
        return TestResult::Fail("size after xattr churn and remount is wrong");
    }
    let mut got = vec![0u8; 4096];
    let mut at = 0usize;
    while at < got.len() {
        match poll_once(file.read(at as u64, &mut got[at..])) {
            Some(Ok(0)) | None => break,
            Some(Ok(n)) => at += n,
            Some(Err(_)) => return TestResult::Fail("reading after remount failed"),
        }
    }
    let mut want = vec![0u8; 4096];
    want[..4].copy_from_slice(b"seed");
    want[1024..3072].fill(0xa5);
    want[3072..].fill(0x3c);
    if got != want {
        return TestResult::Fail("contents after xattr churn and remount differ");
    }
    if poll_once(file.get_xattr("user.small")).and_then(Result::ok) != Some(b"v".to_vec())
        || !matches!(
            poll_once(file.get_xattr("user.big")),
            Some(Err(FsError::NotFound))
        )
    {
        return TestResult::Fail("xattr set after remount is wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_xattr_after_deferred_write_keeps_size_and_data
);

/// A write after unlink defers its inode again; when the last reference
/// drops, eviction must free the block map that write allocated, not the
/// stale disk copy the orphan release used to re-read.
fn smoke_ext4_write_after_unlink_frees_deferred_blocks() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"seed"));
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let before = count_used_blocks(&device.snapshot());
    let root = volume.root();
    if !matches!(poll_once(root.unlink("data")), Some(Ok(()))) {
        return TestResult::Fail("unlink of the open file failed");
    }
    if !matches!(poll_once(file.write(1024, &[0xa5; 2048])), Some(Ok(2048))) {
        return TestResult::Fail("allocating write after unlink failed");
    }
    drop(file);
    // A fresh create drains the orphan queue under the update lock, ahead
    // of any writeback of the deferred inode; syncfs settles the rest.
    let fresh = match poll_once(root.create("fresh")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create after the last reference failed"),
    };
    drop(fresh);
    if !matches!(poll_once(root.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("syncfs failed");
    }
    // The seed block and both deferred blocks are back; `fresh` is empty.
    if count_used_blocks(&device.snapshot()) != before - 1 {
        return TestResult::Fail("eviction leaked the deferred allocation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_write_after_unlink_frees_deferred_blocks
);

fn smoke_ext2_read_partial_offset() -> TestResult {
    // Read from a non-zero offset in the middle of the data block to
    // exercise the (logical block, in-block byte) split inside
    // `read_inode_at`.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let payload = b"abcdefghij0123456789";
    let img = build_ext2_image(payload);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut buf = [0u8; 5];
    let n = match poll_once(file.read(10, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read failed"),
    };
    if n != 5 || &buf[..] != b"01234" {
        return TestResult::Fail("partial read content mismatch");
    }
    // Read past EOF returns 0
    let n2 = match poll_once(file.read(payload.len() as u64, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("EOF read failed"),
    };
    if n2 != 0 {
        return TestResult::Fail("EOF read should return 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_read_partial_offset);

fn smoke_ext2_ino_is_real_inode_number() -> TestResult {
    // Regression guard for the musl DSO-dedup bug. ld-musl dedups shared
    // libraries by (st_dev, st_ino); when ext2 reported no inode and the
    // syscall layer synthesised st_ino from the file SIZE, the 8 same-size
    // `libxcb-*.so` (all 18136 bytes) aliased to one inode, so the linker
    // loaded only the first and every later lib's symbols (e.g.
    // `xcb_dri2_query_version_reply`) vanished with "symbol not found".
    // The fix: `FileOps::ino()` returns the real on-disk inode number, so
    // distinct files always carry distinct inodes regardless of size.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let payload = b"narf-ext2\n";
    let img = build_ext2_image(payload);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup data failed"),
    };
    // `data` is inode 12 in build_ext2_image. Pre-fix, ino() defaulted to
    // 0 for every node — a universal collision.
    if file.ino() != 12 {
        return TestResult::Fail("ext2 ino() is not the real on-disk inode (12)");
    }
    // And it must NOT be the size-derived hash that aliased same-size libs:
    // payload is 10 bytes, so a size<<1 value would be 20, never 12.
    if file.ino() == (file.stat().size << 1) {
        return TestResult::Fail("ino() looks size-derived — same-size files would alias");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_ino_is_real_inode_number);

// Ensure the helper is exercised even when some local closures are
// inlined by the optimizer.
#[allow(dead_code)]
fn _force_referenced() -> Vec<String> {
    Vec::new()
}

// ── ext3/4 feature detection + flavour ─────────────────────────────

fn smoke_ext_flavour_classifies_ext2_ext3_ext4() -> TestResult {
    use crate::superblock::{compat, incompat, ExtFlavour, Superblock};
    // Build a minimal superblock buffer (rev-1, with feature fields).
    let mut buf = alloc::vec![0u8; 512];
    // s_magic at offset 56.
    buf[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
    // s_rev_level = 1 (dynamic).
    buf[76..80].copy_from_slice(&1u32.to_le_bytes());
    // s_inode_size = 128.
    buf[88..90].copy_from_slice(&128u16.to_le_bytes());

    // Plain ext2: all feature flags zero.
    let sb = Superblock::parse(&buf).expect("parse");
    if sb.flavour() != ExtFlavour::Ext2 {
        return TestResult::Fail("zero features must classify as Ext2");
    }
    // ext3: HAS_JOURNAL compat bit set.
    buf[92..96].copy_from_slice(&compat::HAS_JOURNAL.to_le_bytes());
    let sb = Superblock::parse(&buf).expect("parse");
    if sb.flavour() != ExtFlavour::Ext3 {
        return TestResult::Fail("HAS_JOURNAL must classify as Ext3");
    }
    // ext4: EXTENTS incompat bit set.
    buf[96..100].copy_from_slice(&incompat::EXTENTS.to_le_bytes());
    let sb = Superblock::parse(&buf).expect("parse");
    if sb.flavour() != ExtFlavour::Ext4 {
        return TestResult::Fail("EXTENTS must classify as Ext4");
    }
    // ext4 path is sticky even with HAS_JOURNAL.
    buf[92..96].copy_from_slice(&compat::HAS_JOURNAL.to_le_bytes());
    let sb = Superblock::parse(&buf).expect("parse");
    if sb.flavour() != ExtFlavour::Ext4 {
        return TestResult::Fail("EXTENTS+HAS_JOURNAL must still be Ext4");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext_flavour_classifies_ext2_ext3_ext4
);

fn smoke_ext_check_incompat_rejects_unknown_features() -> TestResult {
    use crate::superblock::{incompat, FeatureError, Superblock};
    let mut buf = alloc::vec![0u8; 512];
    buf[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
    buf[76..80].copy_from_slice(&1u32.to_le_bytes());
    // CASEFOLD bit (0x20000): the driver does not support it, so the
    // mount must be refused.
    buf[96..100].copy_from_slice(&incompat::CASEFOLD.to_le_bytes());
    let sb = Superblock::parse(&buf).expect("parse");
    match sb.check_incompat_features() {
        Err(FeatureError::UnsupportedIncompat(bits)) if bits & incompat::CASEFOLD != 0 => {}
        _ => return TestResult::Fail("CASEFOLD incompat must trigger rejection"),
    }
    // ENCRYPT (fscrypt) is supported, so it alone must not be refused.
    buf[96..100].copy_from_slice(&incompat::ENCRYPT.to_le_bytes());
    let sb = Superblock::parse(&buf).expect("parse");
    if sb.check_incompat_features().is_err() {
        return TestResult::Fail("ENCRYPT incompat must be accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext_check_incompat_rejects_unknown_features
);

fn smoke_ext_64bit_block_count_combines_lo_and_hi() -> TestResult {
    use crate::superblock::{incompat, Superblock};
    let mut buf = alloc::vec![0u8; 1024];
    buf[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
    buf[76..80].copy_from_slice(&1u32.to_le_bytes());
    // s_blocks_count = 0x1000_0000
    buf[4..8].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    // s_feature_incompat = 64BIT
    buf[96..100].copy_from_slice(&incompat::SIXTYFOURBIT.to_le_bytes());
    // s_blocks_count_hi = 0x0000_0042 at byte 336.
    buf[336..340].copy_from_slice(&0x0000_0042u32.to_le_bytes());
    let sb = Superblock::parse(&buf).expect("parse");
    let expected = (0x0000_0042u64 << 32) | 0x1000_0000u64;
    if sb.total_blocks() != expected {
        return TestResult::Fail("64-bit block count not assembled correctly");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext_64bit_block_count_combines_lo_and_hi
);

// ── ext4 extent parser ─────────────────────────────────────────────

fn smoke_ext4_extent_header_parse_and_leaf_translate() -> TestResult {
    use crate::extent::{
        lookup_in_node, ExtentHeader, ExtentLeaf, LookupOutcome, EXT4_EXTENT_MAGIC,
    };
    // Build a leaf node: 1 extent mapping logical [100..120) →
    // physical [5_000..5_020).
    let mut buf = alloc::vec![0u8; 12 + 12];
    // Header.
    buf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes()); // entries=1
    buf[4..6].copy_from_slice(&4u16.to_le_bytes()); // max=4
    buf[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth=0 leaf
                                                    // Leaf entry.
    buf[12..16].copy_from_slice(&100u32.to_le_bytes()); // logical=100
    buf[16..18].copy_from_slice(&20u16.to_le_bytes()); // len=20
    buf[18..20].copy_from_slice(&0u16.to_le_bytes()); // start_hi=0
    buf[20..24].copy_from_slice(&5_000u32.to_le_bytes()); // start_lo=5000

    let h = ExtentHeader::parse(&buf).expect("header");
    if h.entries != 1 || h.depth != 0 {
        return TestResult::Fail("header decode wrong");
    }
    let leaf = ExtentLeaf::parse(&buf[12..24]).expect("leaf");
    if leaf.translate(110) != Some(5_010) {
        return TestResult::Fail("translate(110) must yield 5010");
    }
    // Lookup-in-node: 110 → Mapped { physical: 5010 }.
    match lookup_in_node(&buf, 110) {
        LookupOutcome::Mapped {
            physical: 5_010,
            is_uninitialized: false,
        } => {}
        other => {
            let _ = other;
            return TestResult::Fail("lookup_in_node didn't yield Mapped(5010)");
        }
    }
    // Logical 200 falls past the only extent → Hole.
    match lookup_in_node(&buf, 200) {
        LookupOutcome::Hole => {}
        _ => return TestResult::Fail("past-EOF must yield Hole"),
    }
    // Logical 50 falls before the first extent → Hole.
    match lookup_in_node(&buf, 50) {
        LookupOutcome::Hole => {}
        _ => return TestResult::Fail("pre-first-extent must yield Hole"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_header_parse_and_leaf_translate
);

fn smoke_ext4_extent_uninitialized_marker_propagates() -> TestResult {
    use crate::extent::{lookup_in_node, LookupOutcome, EXT4_EXTENT_MAGIC};
    let mut buf = alloc::vec![0u8; 24];
    buf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[4..6].copy_from_slice(&4u16.to_le_bytes());
    // Leaf with high bit of len set → uninitialized.
    buf[12..16].copy_from_slice(&0u32.to_le_bytes());
    buf[16..18].copy_from_slice(&(0x8000u16 | 10u16).to_le_bytes()); // uninit, len=10
    buf[20..24].copy_from_slice(&7_000u32.to_le_bytes());
    match lookup_in_node(&buf, 5) {
        LookupOutcome::Mapped {
            physical: 7_005,
            is_uninitialized: true,
        } => TestResult::Pass,
        _ => TestResult::Fail("uninit bit must propagate through Mapped"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_uninitialized_marker_propagates
);

fn smoke_ext4_extent_index_returns_deeper_lookup() -> TestResult {
    use crate::extent::{lookup_in_node, LookupOutcome, EXT4_EXTENT_MAGIC};
    // Build an INDEX node with one index pointing at child block 99.
    let mut buf = alloc::vec![0u8; 24];
    buf[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[4..6].copy_from_slice(&4u16.to_le_bytes());
    buf[6..8].copy_from_slice(&1u16.to_le_bytes()); // depth=1 → index
                                                    // Index: logical=0, leaf=99.
    buf[12..16].copy_from_slice(&0u32.to_le_bytes());
    buf[16..20].copy_from_slice(&99u32.to_le_bytes());
    match lookup_in_node(&buf, 50) {
        LookupOutcome::DeeperLookupRequired {
            child_block: 99, ..
        } => TestResult::Pass,
        _ => TestResult::Fail("index node must yield DeeperLookupRequired"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_index_returns_deeper_lookup
);

fn smoke_ext4_extent_corrupt_header_yields_error() -> TestResult {
    use crate::extent::{lookup_in_node, LookupOutcome};
    let buf = alloc::vec![0u8; 24]; // magic == 0 — invalid
    match lookup_in_node(&buf, 0) {
        LookupOutcome::Corrupt => TestResult::Pass,
        _ => TestResult::Fail("zero magic must yield Corrupt"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_corrupt_header_yields_error
);

// ── 64-bit group descriptors ───────────────────────────────────────

fn smoke_ext4_group_desc_64byte_assembles_hi_lo_fields() -> TestResult {
    use crate::group_desc::{GroupDesc, GROUP_DESC_SIZE_64BIT};
    let mut buf = alloc::vec![0u8; GROUP_DESC_SIZE_64BIT];
    // Low 32 of block_bitmap.
    buf[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    // Low 32 of inode_bitmap.
    buf[4..8].copy_from_slice(&0xABCD_EF01u32.to_le_bytes());
    // Low 32 of inode_table.
    buf[8..12].copy_from_slice(&0x0F0F_0F0Fu32.to_le_bytes());
    // _hi fields.
    buf[32..36].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // block_bitmap_hi
    buf[36..40].copy_from_slice(&0x0000_0002u32.to_le_bytes()); // inode_bitmap_hi
    buf[40..44].copy_from_slice(&0x0000_0003u32.to_le_bytes()); // inode_table_hi
    let gd = GroupDesc::parse_sized(&buf, GROUP_DESC_SIZE_64BIT).expect("parse");
    if gd.block_bitmap != (1u64 << 32) | 0x1234_5678 {
        return TestResult::Fail("block_bitmap hi/lo not assembled");
    }
    if gd.inode_bitmap != (2u64 << 32) | 0xABCD_EF01 {
        return TestResult::Fail("inode_bitmap hi/lo not assembled");
    }
    if gd.inode_table != (3u64 << 32) | 0x0F0F_0F0F {
        return TestResult::Fail("inode_table hi/lo not assembled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_group_desc_64byte_assembles_hi_lo_fields
);

fn smoke_ext4_group_desc_32byte_legacy_path_unchanged() -> TestResult {
    use crate::group_desc::GroupDesc;
    // Same ext2-shape descriptor: 32 bytes, no _hi fields. Should
    // decode the low 32 bits as u32 ext2 always did.
    let mut buf = alloc::vec![0u8; 32];
    buf[0..4].copy_from_slice(&100u32.to_le_bytes());
    buf[4..8].copy_from_slice(&101u32.to_le_bytes());
    buf[8..12].copy_from_slice(&102u32.to_le_bytes());
    buf[12..14].copy_from_slice(&50u16.to_le_bytes());
    buf[14..16].copy_from_slice(&60u16.to_le_bytes());
    buf[16..18].copy_from_slice(&3u16.to_le_bytes());
    let gd = GroupDesc::parse(&buf).expect("parse");
    if gd.block_bitmap != 100 || gd.inode_bitmap != 101 || gd.inode_table != 102 {
        return TestResult::Fail("ext2-shape block addresses lost");
    }
    if gd.free_blocks_count != 50 || gd.free_inodes_count != 60 {
        return TestResult::Fail("counts lost");
    }
    if gd.used_dirs_count != 3 {
        return TestResult::Fail("used_dirs_count lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_group_desc_32byte_legacy_path_unchanged
);

// ── ext4 map_block dispatch ────────────────────────────────────────
//
// Builds an Inode whose i_block[60] region carries an extent root
// and verifies that the extent-aware dispatch path picks the right
// physical block. The async-mount path needs a live BlockDevice
// which is out of scope here — the smoke exercises the pure
// serialise → lookup_in_node loop via a tiny stub instead.

fn smoke_ext4_inode_block_array_serialises_as_extent_root() -> TestResult {
    use crate::extent::{lookup_in_node, LookupOutcome, EXT4_EXTENT_MAGIC};
    use crate::inode::I_BLOCK_LEN;
    // Pack an extent root (header + 1 leaf, 60 bytes total) into a
    // [u32; 15] array as the inode loader would store i_block.
    let mut bytes = [0u8; 60];
    bytes[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes()); // entries
    bytes[4..6].copy_from_slice(&4u16.to_le_bytes()); // max
    bytes[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth = 0 (leaf)
                                                      // Leaf @ offset 12: logical=0, len=5, phys=300.
    bytes[12..16].copy_from_slice(&0u32.to_le_bytes());
    bytes[16..18].copy_from_slice(&5u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&300u32.to_le_bytes());

    // Now stuff bytes into a [u32; 15] like the inode parser does.
    let mut block_array = [0u32; I_BLOCK_LEN];
    for (i, slot) in block_array.iter_mut().enumerate() {
        let off = i * 4;
        *slot = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
    }
    // Re-serialise back to bytes — what map_block_extents does.
    let mut node_buf = alloc::vec![0u8; 60];
    for (i, &b) in block_array.iter().enumerate() {
        node_buf[i * 4..i * 4 + 4].copy_from_slice(&b.to_le_bytes());
    }
    // Verify the round-trip + lookup against logical block 2.
    match lookup_in_node(&node_buf, 2) {
        LookupOutcome::Mapped {
            physical: 302,
            is_uninitialized: false,
        } => TestResult::Pass,
        other => {
            let _ = other;
            TestResult::Fail("inode → extent-root round-trip + lookup failed")
        }
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_inode_block_array_serialises_as_extent_root
);

// The JBD2 recovery and journal-at-mount tests are in `journal_tests.rs`.

// ── Write smoke tests ───────────────────────────────────────────────

fn smoke_ext2_write_then_read_back() -> TestResult {
    // Open the existing file, overwrite its contents, read back.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let initial = b"original";
    let img = build_ext2_image(initial);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let payload = b"freshly written exact-content";
    let n = match poll_once(file.write(0, payload)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("write failed"),
    };
    if n != payload.len() {
        return TestResult::Fail("short write");
    }
    let mut buf = [0u8; 64];
    let m = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read failed"),
    };
    if m != payload.len() || &buf[..m] != payload {
        return TestResult::Fail("read-back mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_write_then_read_back);

fn smoke_ext2_truncate_to_zero_then_extend() -> TestResult {
    // Truncate to zero, then grow via write, verify final state.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let initial = b"abcd";
    let img = build_ext2_image(initial);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    if poll_once(file.truncate(0)).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("truncate(0) failed");
    }
    if file.stat().size != 0 {
        return TestResult::Fail("size != 0 after truncate");
    }
    let new_payload = b"after-truncate-grow";
    let n = match poll_once(file.write(0, new_payload)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("post-truncate write failed"),
    };
    if n != new_payload.len() {
        return TestResult::Fail("short write");
    }
    let mut buf = [0u8; 64];
    let m = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read failed"),
    };
    if m != new_payload.len() || &buf[..m] != new_payload {
        return TestResult::Fail("read-back mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_truncate_to_zero_then_extend);

fn smoke_ext2_alloc_inode_then_free_round_trip() -> TestResult {
    // Allocator round-trip: claim an inode, free it, verify
    // alloc returns the same slot again.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let _ = volume.root(); // touch FsInstance
    let ino_a = match poll_once(volume.alloc_inode()) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("alloc_inode failed"),
    };
    if ino_a == 0 || ino_a < volume.superblock.first_ino() {
        return TestResult::Fail("alloc_inode returned reserved ordinal");
    }
    if poll_once(volume.free_inode(ino_a))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("free_inode failed");
    }
    let ino_b = match poll_once(volume.alloc_inode()) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("alloc_inode second time failed"),
    };
    if ino_b != ino_a {
        return TestResult::Fail("second alloc should reclaim the freed slot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_alloc_inode_then_free_round_trip
);

// ── Directory mutator smokes (Stage-1: create/unlink, mkdir/rmdir,
//     rename, hardlink, symlink fast+slow, HTREE root+leaf, full-dir
//     invariant). Each builds a fresh ext2 image, mounts via
//     RamBlockDevice, drives the mutator surface, and asserts the
//     observable state matches POSIX semantics.

fn smoke_ext2_create_then_unlink_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    // Create a new file "newfile".
    let new_file = match poll_once(root.create("newfile")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    let _ = new_file;
    // It should appear in enumeration.
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate after create failed"),
    };
    if !entries
        .iter()
        .any(|(n, t)| n == "newfile" && *t == FileType::File)
    {
        return TestResult::Fail("created file not visible in enumeration");
    }
    // Look up should succeed.
    if poll_once(root.lookup_async("newfile")).is_none() {
        return TestResult::Fail("lookup of created file failed");
    }
    // Unlink it.
    if poll_once(root.unlink("newfile"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("unlink failed");
    }
    // Re-enumerate — should be gone.
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate after unlink failed"),
    };
    if entries.iter().any(|(n, _)| n == "newfile") {
        return TestResult::Fail("unlinked file still visible");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_create_then_unlink_round_trip);

fn smoke_ext2_mkdir_then_rmdir_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    // Make a fresh subdirectory.
    let _subdir = match poll_once(root.mkdir("subdir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    // Should appear in parent's enumeration as a Dir.
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate after mkdir failed"),
    };
    if !entries
        .iter()
        .any(|(n, t)| n == "subdir" && *t == FileType::Dir)
    {
        return TestResult::Fail("mkdir target not a Dir in enumeration");
    }
    // Subdir should contain "." and ".." entries.
    let subdir = match poll_once(root.lookup_dir_async("subdir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir_async of subdir failed"),
    };
    let sub_entries = match poll_once(subdir.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate subdir failed"),
    };
    if !sub_entries.iter().any(|(n, _)| n == ".") {
        return TestResult::Fail("subdir missing '.'");
    }
    if !sub_entries.iter().any(|(n, _)| n == "..") {
        return TestResult::Fail("subdir missing '..'");
    }
    // Drop the subdir handle before rmdir.
    drop(subdir);
    // rmdir should succeed (empty).
    if poll_once(root.rmdir("subdir"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("rmdir of empty dir failed");
    }
    // Should be gone.
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate after rmdir failed"),
    };
    if entries.iter().any(|(n, _)| n == "subdir") {
        return TestResult::Fail("rmdir'd directory still visible");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_mkdir_then_rmdir_round_trip);

fn smoke_ext2_created_metadata_persists() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let file = match poll_once(root.create("owned-file")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    // Cache the original inode in two independent handles before metadata is
    // changed. A later chmod or data write through either handle must merge
    // with the current inode, not restore its stale uid/gid snapshot.
    let stale_mode = match poll_once(root.lookup_async("owned-file")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("stale chmod handle lookup failed"),
    };
    let stale_writer = match poll_once(root.lookup_async("owned-file")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("stale writer handle lookup failed"),
    };
    if poll_once(file.set_owners(0x1234_5678, 0x9abc_def0))
        .and_then(Result::ok)
        .is_none()
        || poll_once(stale_mode.set_perms(0o4640))
            .and_then(Result::ok)
            .is_none()
        || !matches!(poll_once(stale_writer.write(0, b"x")), Some(Ok(1)))
    {
        return TestResult::Fail("file metadata update failed");
    }
    drop(file);
    let file = match poll_once(root.lookup_async("owned-file")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("file relookup failed"),
    };
    if file.owners() != (0x1234_5678, 0x9abc_def0) || file.stat().mode.perms != 0o4640 {
        return TestResult::Fail("file metadata did not persist");
    }
    // A demand fault is deliberately data-only: it is allowed to populate a
    // page-cache folio, but must not replace the inode metadata cached by this
    // handle (or by another handle).  This is the ext2/ext4 half of the VFS
    // contract used by file-backed `mmap`.
    if !matches!(poll_once(file.mmap_fault_async(0)), Some(Ok(_))) {
        return TestResult::Fail("file-backed demand fault failed");
    }
    if file.owners() != (0x1234_5678, 0x9abc_def0) || file.stat().mode.perms != 0o4640 {
        return TestResult::Fail("file-backed demand fault changed inode metadata");
    }
    if poll_once(file.set_owners(1000, 1001))
        .and_then(Result::ok)
        .is_none()
    {
        return TestResult::Fail("second file ownership update failed");
    }
    let file = match poll_once(root.lookup_async("owned-file")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("file relookup after chown failed"),
    };
    if file.owners() != (1000, 1001) || file.stat().mode.perms != 0o640 {
        return TestResult::Fail("chown did not clear file privilege bits");
    }

    let dir = match poll_once(root.mkdir("owned-dir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let stale_dir = match poll_once(root.lookup_dir_async("owned-dir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("stale directory handle lookup failed"),
    };
    if poll_once(dir.set_dir_owners_async(2000, 2001))
        .and_then(Result::ok)
        .is_none()
        || poll_once(stale_dir.set_dir_mode_async(0o2750))
            .and_then(Result::ok)
            .is_none()
    {
        return TestResult::Fail("directory metadata update failed");
    }
    drop(dir);
    let dir = match poll_once(root.lookup_dir_async("owned-dir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("directory relookup failed"),
    };
    if dir.dir_owners() != (2000, 2001) || dir.dir_mode() != 0o2750 {
        return TestResult::Fail("directory metadata did not persist");
    }

    // `FsInstance::root()` creates a fresh handle each time. Metadata must
    // come from inode 2, not from a synthetic 0555/root-owned sentinel.
    let root_owner_handle = volume.root();
    let root_mode_handle = volume.root();
    if poll_once(root_owner_handle.set_dir_owners_async(3000, 3001))
        .and_then(Result::ok)
        .is_none()
        || poll_once(root_mode_handle.set_dir_mode_async(0o1770))
            .and_then(Result::ok)
            .is_none()
    {
        return TestResult::Fail("root inode metadata update failed");
    }
    let fresh_root = volume.root();
    if fresh_root.dir_owners() != (3000, 3001) || fresh_root.dir_mode() != 0o1770 {
        return TestResult::Fail("fresh root handle did not observe inode 2 metadata");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_created_metadata_persists);

fn smoke_ext2_rename_within_same_dir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"sentinel");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    // Rename "data" → "renamed".
    if poll_once(root.rename("data", "renamed"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("rename failed");
    }
    // Old name gone, new name present.
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate after rename failed"),
    };
    if entries.iter().any(|(n, _)| n == "data") {
        return TestResult::Fail("old name still present after rename");
    }
    if !entries.iter().any(|(n, _)| n == "renamed") {
        return TestResult::Fail("new name not present after rename");
    }
    // Content survives rename.
    let f = match poll_once(root.lookup_async("renamed")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup after rename failed"),
    };
    let mut buf = [0u8; 16];
    let n = match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read after rename failed"),
    };
    if n != b"sentinel".len() || &buf[..n] != b"sentinel" {
        return TestResult::Fail("payload changed after rename");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_rename_within_same_dir);

fn smoke_ext2_rename_across_dirs() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    // Build target directory.
    let _ = match poll_once(root.mkdir("destdir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir destdir failed"),
    };
    // Drive the cross-directory volume API directly. The DirOps
    // rename() trait method only handles same-directory renames; the
    // volume helper exercises the full cross-dir path with the ".."
    // back-link rewrite for directory moves.
    let dest_dir = match poll_once(root.lookup_dir_async("destdir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup destdir failed"),
    };
    let _ = dest_dir;
    // Look up inode numbers via the volume's internal API.
    // The data file should move from root to destdir.
    let root_ino = crate::EXT2_ROOT_INO;
    let dest_ino = match poll_once(volume.dir_lookup(
        root_ino,
        &poll_once(volume.read_inode(root_ino)).unwrap().unwrap(),
        b"destdir",
    )) {
        Some(Ok((i, _))) => i,
        _ => return TestResult::Fail("dir_lookup destdir failed"),
    };
    if poll_once(volume.dir_rename(root_ino, b"data", dest_ino, b"data", false))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("cross-dir dir_rename failed");
    }
    // After: root should NOT have "data"; destdir SHOULD.
    let root_entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("root enumerate failed"),
    };
    if root_entries.iter().any(|(n, _)| n == "data") {
        return TestResult::Fail("data still in root after cross-dir move");
    }
    let dest_dir = match poll_once(root.lookup_dir_async("destdir")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("re-lookup destdir failed"),
    };
    let dest_entries = match poll_once(dest_dir.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("destdir enumerate failed"),
    };
    if !dest_entries.iter().any(|(n, _)| n == "data") {
        return TestResult::Fail("data not in destdir after cross-dir move");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_rename_across_dirs);

/// `DirOps::rename_to` — the cross-directory rename the VFS calls — must move
/// names on ext2/ext4 like `ext4_rename`. ext2 never implemented it, so every
/// cross-directory move fell back to `-EXDEV` for a directory (and a
/// link+unlink emulation for a file); Firefox's cache and profile writes hit
/// that on the CachyOS root. Covers, through the trait:
/// - a directory moved between directories: both parents' link counts and
///   the moved directory's `..` follow it;
/// - an existing EMPTY directory victim is replaced and released (its parent
///   loses the ".." back-link);
/// - a NON-EMPTY directory victim is refused with `Busy` (-ENOTEMPTY) and
///   nothing moves.
fn smoke_ext2_rename_to_moves_directories_across_dirs() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{DirOps, FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let mkdir =
        |dir: &dyn DirOps, name: &str| poll_once(dir.mkdir(name)).is_some_and(|r| r.is_ok());
    if !mkdir(&*root, "a") || !mkdir(&*root, "b") {
        return TestResult::Fail("mkdir a/b failed");
    }
    let (a, b) = match (
        poll_once(root.lookup_dir_async("a")),
        poll_once(root.lookup_dir_async("b")),
    ) {
        (Some(Ok(a)), Some(Ok(b))) => (a, b),
        _ => return TestResult::Fail("lookup a/b failed"),
    };
    if !mkdir(&*a, "sub")
        || !mkdir(&*a, "x")
        || !mkdir(&*b, "x")
        || !mkdir(&*a, "y")
        || !mkdir(&*b, "z")
    {
        return TestResult::Fail("mkdir children failed");
    }
    let z = match poll_once(b.lookup_dir_async("z")) {
        Some(Ok(z)) => z,
        _ => return TestResult::Fail("lookup b/z failed"),
    };
    if !mkdir(&*z, "keep") {
        return TestResult::Fail("mkdir b/z/keep failed");
    }
    let ino = |parent: u32, name: &[u8]| -> Option<u32> {
        let dir = poll_once(volume.read_inode(parent))?.ok()?;
        poll_once(volume.dir_lookup(parent, &dir, name))?
            .ok()
            .map(|(i, _)| i)
    };
    let links = |i: u32| {
        poll_once(volume.read_inode(i))
            .and_then(|r| r.ok())
            .map(|n| n.links_count)
    };
    let root_ino = crate::EXT2_ROOT_INO;
    let (Some(a_ino), Some(b_ino)) = (ino(root_ino, b"a"), ino(root_ino, b"b")) else {
        return TestResult::Fail("inode lookup of a/b failed");
    };

    // 1. Move directory a/sub → b/sub.
    match poll_once(a.rename_to("sub", &*b, "sub", 0)) {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => {
            return TestResult::Fail("ext2 rename_to is Unsupported (the VFS reports -EXDEV)")
        }
        _ => return TestResult::Fail("rename_to of a directory across dirs failed"),
    }
    let Some(sub_ino) = ino(b_ino, b"sub") else {
        return TestResult::Fail("b/sub missing after the move");
    };
    if ino(a_ino, b"sub").is_some() {
        return TestResult::Fail("a/sub still present after the move");
    }
    if ino(sub_ino, b"..") != Some(b_ino) {
        return TestResult::Fail("moved directory's .. does not name its new parent");
    }

    // 2. Replace the EMPTY directory b/x with a/x.
    let Some(old_bx) = ino(b_ino, b"x") else {
        return TestResult::Fail("b/x missing");
    };
    match poll_once(a.rename_to("x", &*b, "x", 0)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("replacing an empty directory failed"),
    }
    if ino(b_ino, b"x") == Some(old_bx) || ino(a_ino, b"x").is_some() {
        return TestResult::Fail("empty-directory replacement did not move the name");
    }
    // a keeps only y (2 + 1); b holds sub, x, z (2 + 3).
    if links(a_ino) != Some(3) || links(b_ino) != Some(5) {
        return TestResult::Fail("parent link counts are wrong after the directory moves");
    }

    // 3. A NON-EMPTY victim (b/z holds keep) is refused, nothing changes.
    match poll_once(a.rename_to("y", &*b, "z", 0)) {
        Some(Err(FsError::Busy)) => {}
        _ => return TestResult::Fail("replacing a non-empty directory was not Busy (-ENOTEMPTY)"),
    }
    if ino(a_ino, b"y").is_none() || ino(b_ino, b"z").is_none() {
        return TestResult::Fail("a refused rename changed a directory");
    }

    // 4. A directory does not move below itself, straight or further down,
    // also when it is not the root's child.
    let Some(Ok(keep)) = poll_once(z.lookup_dir_async("keep")) else {
        return TestResult::Fail("lookup b/z/keep failed");
    };
    for (from, name, into) in [(&root, "b", &b), (&root, "b", &keep), (&b, "z", &keep)] {
        if poll_once(from.rename_to(name, &**into, "loop", 0)) != Some(Err(FsError::InvalidPath)) {
            return TestResult::Fail("a directory moved below itself");
        }
    }
    if ino(root_ino, b"b") != Some(b_ino) || links(b_ino) != Some(5) {
        return TestResult::Fail("a refused rename below itself changed the tree");
    }
    // Beside itself it does.
    if poll_once(z.rename_to("keep", &*a, "keep", 0)) != Some(Ok(())) {
        return TestResult::Fail("moving b/z/keep to a/keep failed");
    }

    // 5. A removed directory takes no name.
    if !matches!(poll_once(b.rmdir("z")), Some(Ok(()))) {
        return TestResult::Fail("rmdir b/z failed");
    }
    if !matches!(poll_once(a.rename_to("y", &*z, "y", 0)), Some(Err(_))) {
        return TestResult::Fail("a directory moved into a removed one");
    }
    if ino(a_ino, b"y").is_none() {
        return TestResult::Fail("a refused rename removed a name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_rename_to_moves_directories_across_dirs
);

/// `RENAME_WHITEOUT` (`ext4_rename`): in one directory and between two, onto a
/// new name and an old one, the old name becomes the character device 0/0 of the
/// caller, with the link counts and the dirent type to match. A name that is
/// there refuses `RENAME_NOREPLACE`, and then no inode is left behind.
fn smoke_ext2_rename_whiteout() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, build_ext2_image(b"data"));
    let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    if poll_once(root.mkdir("sub")).is_none_or(|made| made.is_err()) {
        return TestResult::Fail("mkdir failed");
    }
    let Some(Ok(sub)) = poll_once(root.lookup_dir_async("sub")) else {
        return TestResult::Fail("lookup of the other directory failed");
    };
    for name in ["one", "two", "three"] {
        if poll_once(root.create(name)).is_none_or(|made| made.is_err()) {
            return TestResult::Fail("create failed");
        }
    }
    let owner = (70_000, 80_000);
    if poll_once(root.rename_whiteout("one", &*root, "two", true, owner))
        != Some(Err(FsError::AlreadyExists))
    {
        return TestResult::Fail("RENAME_NOREPLACE replaced a name");
    }
    match poll_once(root.lookup_async("one")) {
        Some(Ok(file)) if file.stat().mode.file_type == FileType::File => {}
        _ => return TestResult::Fail("a refused rename left a whiteout"),
    }
    // Over a name, to a new name, and to another directory.
    if poll_once(root.rename_whiteout("one", &*root, "two", false, owner)) != Some(Ok(()))
        || poll_once(root.rename_whiteout("two", &*root, "four", true, owner)) != Some(Ok(()))
        || poll_once(root.rename_whiteout("three", &*sub, "five", true, owner)) != Some(Ok(()))
    {
        return TestResult::Fail("a rename with a whiteout failed");
    }
    let Some(Ok(entries)) = poll_once(root.enumerate_async(0, 32)) else {
        return TestResult::Fail("enumerate failed");
    };
    for name in ["one", "two", "three"] {
        match poll_once(root.lookup_async(name)) {
            Some(Ok(node))
                if node.stat().mode.file_type == FileType::Special
                    && node.stat().mode.perms == 0
                    && node.rdev() == 0
                    && node.owners() == owner
                    && node.inode_attrs().nlink == 1 => {}
            _ => return TestResult::Fail("an old name is no whiteout"),
        }
        let listed = entries.iter().filter(|(have, _)| have == name);
        if !listed.map(|(_, kind)| *kind).eq([FileType::Special]) {
            return TestResult::Fail("the directory does not list the whiteout once");
        }
    }
    for (dir, name) in [(&root, "four"), (&sub, "five")] {
        match poll_once(dir.lookup_async(name)) {
            Some(Ok(file))
                if file.stat().mode.file_type == FileType::File
                    && file.inode_attrs().nlink == 1 => {}
            _ => return TestResult::Fail("the file has not its new name, or another link count"),
        }
    }
    // A new file takes the place of a whiteout that is removed.
    if poll_once(root.unlink("one")) != Some(Ok(()))
        || poll_once(root.create("one")).is_none_or(|made| made.is_err())
    {
        return TestResult::Fail("a whiteout could not be removed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_rename_whiteout);

fn smoke_ext2_hardlink_bumps_link_count() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"shared-payload");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let _ = volume.root();
    // Find the target inode (existing "data" inode = 12) and its link count.
    let target_ino: u32 = 12;
    let pre = match poll_once(volume.read_inode(target_ino)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read_inode failed"),
    };
    if poll_once(volume.dir_hardlink(crate::EXT2_ROOT_INO, b"link", target_ino))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("dir_hardlink failed");
    }
    let post = match poll_once(volume.read_inode(target_ino)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read_inode post-link failed"),
    };
    if post.links_count != pre.links_count + 1 {
        return TestResult::Fail("links_count did not bump on hardlink");
    }
    // The original "data" + new "link" should map to the same inode.
    let root = volume.root();
    let f1 = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup data failed"),
    };
    let f2 = match poll_once(root.lookup_async("link")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup link failed"),
    };
    if f1.stat().size != f2.stat().size {
        return TestResult::Fail("hardlinked sizes differ");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_hardlink_bumps_link_count);

fn smoke_ext2_symlink_fast_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let target_path = b"data"; // 4 bytes ≤ 60 — fast symlink.
                               // Create the symlink via the volume API (DirOps::symlink also wired).
    let sym_ino =
        match poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"sym", target_path)) {
            Some(Ok(i)) => i,
            _ => return TestResult::Fail("symlink create failed"),
        };
    // Read it back via the volume helper.
    let inode = match poll_once(volume.read_inode(sym_ino)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read sym inode failed"),
    };
    if !inode.is_symlink() {
        return TestResult::Fail("created inode not a symlink");
    }
    if inode.blocks != 0 {
        return TestResult::Fail("fast symlink must not allocate data blocks");
    }
    let target = match poll_once(volume.read_symlink_target(&inode)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("read symlink target failed"),
    };
    if target != target_path {
        return TestResult::Fail("fast symlink target mismatch");
    }
    let _ = root;
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_symlink_fast_round_trip);

fn smoke_ext2_symlink_inline_limit_counts_the_nul() -> TestResult {
    // `ext4_symlink`: a target goes inline only when it and its NUL fit
    // in the 60-byte i_block, so 59 bytes is the longest fast symlink and
    // 60 bytes gets a data block (e2fsck rejects a 60-byte fast symlink).
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    for (name, len, fast) in [(&b"s59"[..], 59usize, true), (&b"s60"[..], 60, false)] {
        let target = alloc::vec![b't'; len];
        let ino = match poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, name, &target)) {
            Some(Ok(i)) => i,
            _ => return TestResult::Fail("symlink create failed"),
        };
        let inode = match poll_once(volume.read_inode(ino)) {
            Some(Ok(i)) => i,
            _ => return TestResult::Fail("read symlink inode failed"),
        };
        if (inode.blocks == 0) != fast {
            return TestResult::Fail("the inline limit is 59 bytes (60 with the NUL)");
        }
        match poll_once(volume.read_symlink_target(&inode)) {
            Some(Ok(v)) if v == target => {}
            _ => return TestResult::Fail("symlink target does not read back"),
        }
    }
    // `fscrypt_prepare_symlink`: the target and its NUL must fit in one
    // block, so bs - 1 bytes is the longest, and bs bytes is ENAMETOOLONG.
    let bs = volume.block_size();
    let longest = alloc::vec![b'u'; bs - 1];
    if !matches!(
        poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"sbs1", &longest)),
        Some(Ok(_))
    ) {
        return TestResult::Fail("a target of block size - 1 bytes must fit");
    }
    let too_long = alloc::vec![b'u'; bs];
    if !matches!(
        poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"sbs", &too_long)),
        Some(Err(narf_filesystem::FsError::NameTooLong))
    ) {
        return TestResult::Fail("a target of a whole block must be ENAMETOOLONG");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_symlink_inline_limit_counts_the_nul
);

fn smoke_ext2_symlink_slow_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let _ = volume.root();
    // 61+-byte target → slow symlink path (block allocated).
    let target_path = b"this-target-is-deliberately-longer-than-sixty-bytes-to-trigger-slow-path";
    let sym_ino =
        match poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"slowsym", target_path)) {
            Some(Ok(i)) => i,
            _ => return TestResult::Fail("slow symlink create failed"),
        };
    let inode = match poll_once(volume.read_inode(sym_ino)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    if !inode.is_symlink() {
        return TestResult::Fail("slow symlink not a symlink");
    }
    if inode.blocks == 0 {
        return TestResult::Fail("slow symlink must have allocated a data block");
    }
    if inode.block[0] == 0 {
        return TestResult::Fail("slow symlink block[0] missing");
    }
    let target = match poll_once(volume.read_symlink_target(&inode)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("read slow symlink target failed"),
    };
    if target != target_path {
        return TestResult::Fail("slow symlink target mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_symlink_slow_round_trip);

/// Unlinking the last link of a fast symlink must not walk `i_block` as block
/// pointers: it holds the link text. Firefox's profile `lock -> IP:+PID`
/// symlink decoded to an out-of-range block number and `unlink` failed with
/// EIO, wedging every later launch on "profile in use". Linux never truncates
/// a fast symlink (`fs/ext4/inode.c::ext4_can_truncate`).
fn smoke_ext2_unlink_fast_symlink_skips_block_walk() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"x");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let target = b"10.0.2.15:+772";
    let sym_ino = match poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"lock", target))
    {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("fast symlink create failed"),
    };
    let inode = match poll_once(volume.read_inode(sym_ino)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read symlink inode failed"),
    };
    if !inode.is_fast_symlink(volume.block_size() as u32) {
        return TestResult::Fail("short symlink was not classified as fast");
    }
    if !matches!(
        poll_once(volume.dir_unlink(crate::EXT2_ROOT_INO, b"lock")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("unlink of a fast symlink failed");
    }
    let root_inode = match poll_once(volume.read_inode(crate::EXT2_ROOT_INO)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("root inode read failed"),
    };
    if !matches!(
        poll_once(volume.dir_lookup(crate::EXT2_ROOT_INO, &root_inode, b"lock")),
        Some(Err(_))
    ) {
        return TestResult::Fail("unlinked fast symlink still resolves");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_unlink_fast_symlink_skips_block_walk
);

/// A device node's `i_block` is its device number, a FIFO's is unused: the
/// node reports its type and `st_rdev`, refuses data operations, and its last
/// unlink releases the inode and no block (`ext4_can_truncate`).
fn smoke_ext2_special_inodes_own_no_blocks() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    const INODE: usize = 5 * 1024 + 11 * 128;
    // The device number 0:10 reads as a pointer to block 10, in use here;
    // 259:300 is past 8 + 8 bits, so it sits in the second word.
    let wide = 0x0010_0000 | (259 << 8) | (300 & 0xFF);
    let cases = [
        (
            0x2000u16,
            [10u32, 0],
            ftype::CHRDEV,
            FileType::Special,
            10u64,
        ),
        (0x6000, [10, 0], ftype::BLKDEV, FileType::Block, 10),
        (
            0x6000,
            [0, wide],
            ftype::BLKDEV,
            FileType::Block,
            u64::from(wide),
        ),
        (0x1000, [10, 0], ftype::FIFO, FileType::Fifo, 0),
        (0xC000, [10, 0], ftype::SOCK, FileType::Socket, 0),
    ];
    for (mode, words, dirent, kind, rdev) in cases {
        let mut image = build_ext2_image(b"");
        put_u32(&mut image, 1024 + 96, 0x2); // INCOMPAT_FILETYPE
        put_u16(&mut image, INODE, mode | 0o644);
        put_u32(&mut image, INODE + 40, words[0]);
        put_u32(&mut image, INODE + 44, words[1]);
        image[9 * 1024 + 24 + 7] = dirent;
        set_free_counts(&mut image, 64, 32);
        let device = RamBlockDevice::from_image(512, image);
        let used = count_used_blocks(&device.snapshot());
        let (volume, node) = match mount_ext4_data(device.clone()) {
            Ok(v) => v,
            Err(e) => return TestResult::Fail(e),
        };
        if node.stat().mode.file_type != kind || node.rdev() != rdev {
            return TestResult::Fail("a special inode reports the wrong type or st_rdev");
        }
        let root = volume.root();
        let linked = poll_once(root.link("data", "alias"));
        let listed = poll_once(root.readdir_async(0, 16));
        let types: Vec<_> = match (linked, listed) {
            (Some(Ok(())), Some(Ok(entries))) => entries
                .iter()
                .filter(|e| e.name == "data" || e.name == "alias")
                .map(|e| e.file_type)
                .collect(),
            _ => return TestResult::Fail("linking or listing a special inode failed"),
        };
        if types != [kind, kind] {
            return TestResult::Fail("readdir reports the wrong type for a special inode");
        }
        let mut buf = [0u8; 16];
        // A FIFO opens on the one buffer its openers share, the rest not.
        let opens = match (node.fifo_shared(), node.fifo_shared()) {
            (Some(a), Some(b)) => kind == FileType::Fifo && alloc::sync::Arc::ptr_eq(&a, &b),
            _ => {
                kind != FileType::Fifo
                    && matches!(
                        node.open_instance_checked(false),
                        Err(narf_filesystem::FsError::NoDeviceAddress)
                    )
            }
        };
        if !opens {
            return TestResult::Fail("a special inode opens as if it were a file");
        }
        if !matches!(poll_once(node.read(0, &mut buf)), Some(Err(_)))
            || !matches!(poll_once(node.write(0, b"not data")), Some(Err(_)))
            || !matches!(poll_once(node.truncate(4096)), Some(Err(_)))
            || !matches!(poll_once(node.bmap(0, 1024)), Some(Err(_)))
            || node.swap_device().is_some()
        {
            return TestResult::Fail("a special inode accepted a data operation");
        }
        drop(node);
        for name in ["data", "alias"] {
            if !matches!(poll_once(root.unlink(name)), Some(Ok(()))) {
                return TestResult::Fail("unlink of a special inode failed");
            }
        }
        if !matches!(poll_once(root.syncfs()), Some(Ok(()))) {
            return TestResult::Fail("syncfs failed");
        }
        let after = device.snapshot();
        if count_used_blocks(&after) != used {
            return TestResult::Fail("unlinking a special inode freed the block its rdev names");
        }
        if after[4 * 1024 + 1] & 0b1000 != 0 {
            return TestResult::Fail("unlinking a special inode kept its inode");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_special_inodes_own_no_blocks);

// ── VFS-layer symlink hardening ────────────────────────────────────────
// The fast/slow round-trip tests above call `read_symlink_target` directly on
// the volume. These exercise the FileOps/VFS surface every real path walk and
// `readlink(2)` actually use — resolve_async{,_nofollow} → FileOps::read /
// symlink-follow — plus the exact 60/61-byte fast↔slow boundary. A regression
// where the VFS layer returns an empty target here is what turns a downstream
// consumer's fd→path resolution into an empty string.

// NOFOLLOW resolve of a FAST (inline) ext symlink returns the symlink node,
// and reading it through FileOps yields the inline target — the readlink(2) path.
fn smoke_ext2_symlink_vfs_readlink_fast() -> TestResult {
    use crate::volume::Ext2Volume;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"x"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    if !matches!(
        poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"sym", b"data")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("fast symlink create failed");
    }
    let node = match poll_once(narf_filesystem::resolve_async_nofollow(
        volume.root(),
        "sym",
    )) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("resolve_async_nofollow of ext symlink failed"),
    };
    if node.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("resolved ext node is not a symlink");
    }
    let mut buf = [0u8; 64];
    let n = match poll_once(node.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("FileOps::read of ext symlink target failed"),
    };
    if &buf[..n] != b"data" {
        return TestResult::Fail("VFS readlink of fast ext symlink returned wrong/empty target");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_symlink_vfs_readlink_fast);

// FOLLOW resolve THROUGH a fast ext symlink reaches the target file, not the
// symlink node — the path-walk case (open("/via-symlink/...")).
fn smoke_ext2_symlink_vfs_follow_fast() -> TestResult {
    use crate::volume::Ext2Volume;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"x"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    // `build_ext2_image` seeds a regular file "data" (content "x"); symlink to it.
    if !matches!(
        poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, b"lnk", b"data")),
        Some(Ok(_))
    ) {
        return TestResult::Fail("symlink create failed");
    }
    // FOLLOW resolve of "lnk" must land on the "data" FILE, not the symlink node.
    let node = match poll_once(narf_filesystem::resolve_async(volume.root(), "lnk")) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("resolve_async (follow) through ext symlink failed"),
    };
    if node.stat().mode.file_type == FileType::Symlink {
        return TestResult::Fail("follow-resolve returned the symlink, not the target file");
    }
    // The followed node is the seeded "data" file — reading it yields "x",
    // proving the symlink resolved to the correct target end-to-end.
    let mut buf = [0u8; 8];
    let n = match poll_once(node.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read of followed symlink target failed"),
    };
    if &buf[..n] != b"x" {
        return TestResult::Fail("follow-resolve reached the wrong file (content mismatch)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_symlink_vfs_follow_fast);

// The 60/61-byte fast↔slow boundary, read back through the VFS: a 60-byte
// target is inline (fast, blocks==0), 61 bytes spills to a data block (slow),
// and both must read back byte-identical.
fn smoke_ext2_symlink_boundary_60_61() -> TestResult {
    use crate::volume::Ext2Volume;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"x"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let t60 = [b'a'; 60];
    let t61 = [b'b'; 61];
    for (name, expect) in [
        (b"s60".as_slice(), t60.as_slice()),
        (b"s61".as_slice(), t61.as_slice()),
    ] {
        if !matches!(
            poll_once(volume.dir_create_symlink(crate::EXT2_ROOT_INO, name, expect)),
            Some(Ok(_))
        ) {
            return TestResult::Fail("boundary symlink create failed");
        }
        let leaf = core::str::from_utf8(name).unwrap();
        let node = match poll_once(narf_filesystem::resolve_async_nofollow(volume.root(), leaf)) {
            Some(Ok(n)) => n,
            _ => return TestResult::Fail("resolve of boundary symlink failed"),
        };
        let mut buf = [0u8; 128];
        let n = match poll_once(node.read(0, &mut buf)) {
            Some(Ok(n)) => n,
            _ => return TestResult::Fail("read of boundary symlink target failed"),
        };
        if &buf[..n] != expect {
            return TestResult::Fail("boundary symlink target mismatch (fast/slow off-by-one?)");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_symlink_boundary_60_61);

fn smoke_ext2_dir_full_block_invariant_holds() -> TestResult {
    // Verify the "last entry's rec_len extends to end-of-block"
    // invariant survives an insert into a full directory block at
    // the splice layer. We synthesise a fresh 1 KiB block, call
    // make_empty_dir, splice a third entry, and assert the new
    // last entry's tail still hits exactly byte 1024.
    use crate::dir::{ftype, splice};
    let bs = 1024;
    let mut block = alloc::vec![0u8; bs];
    splice::make_empty_dir(&mut block, 5, 2);
    // Splice in a regular entry — should succeed in the ".." slack.
    let off = match splice::insert_entry(&mut block, 7, b"extra", ftype::REGULAR) {
        splice::InsertResult::Ok { offset } => offset,
        _ => return TestResult::Fail("splice into make_empty_dir tail must succeed"),
    };
    // Walk forward from `off`: rec_len must take us to byte 1024.
    let rec_len = u16::from_le_bytes([block[off + 4], block[off + 5]]) as usize;
    if off + rec_len != bs {
        return TestResult::Fail("last entry's rec_len must extend exactly to end-of-block");
    }
    // Walking from byte 0 the cumulative rec_lens must also sum to bs.
    let dot_rec_len = u16::from_le_bytes([block[4], block[5]]) as usize;
    let dotdot_rec_len =
        u16::from_le_bytes([block[dot_rec_len + 4], block[dot_rec_len + 5]]) as usize;
    let extra_rec_len = u16::from_le_bytes([
        block[dot_rec_len + dotdot_rec_len + 4],
        block[dot_rec_len + dotdot_rec_len + 5],
    ]) as usize;
    if dot_rec_len + dotdot_rec_len + extra_rec_len != bs {
        return TestResult::Fail("cumulative rec_lens must equal block size");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_dir_full_block_invariant_holds);

// ── HTREE read-path smokes (pure-logic — no volume needed) ──────────

fn smoke_ext2_htree_root_decode() -> TestResult {
    use crate::dir::ftype;
    use crate::htree::{
        hash_version, DxRoot, DX_ROOT_ENTRIES_OFF, DX_ROOT_HEAD_OFF, DX_ROOT_INFO_OFF,
    };
    // Build a 1 KiB HTREE root directory block. Bytes 0..12 = fake
    // "." dirent, bytes 12..24 = fake ".." dirent, then info, head,
    // entries.
    let mut block = alloc::vec![0u8; 1024];
    // "." entry — 12 bytes.
    block[0..4].copy_from_slice(&2u32.to_le_bytes()); // self ino
    block[4..6].copy_from_slice(&12u16.to_le_bytes()); // rec_len = 12
    block[6] = 1;
    block[7] = ftype::DIR;
    block[8] = b'.';
    // ".." entry spans the remainder of the block; HTREE metadata is hidden
    // inside its otherwise-unused body from legacy directory walkers.
    block[12..16].copy_from_slice(&2u32.to_le_bytes());
    block[16..18].copy_from_slice(&(1024u16 - 12).to_le_bytes());
    block[18] = 2;
    block[19] = ftype::DIR;
    block[20] = b'.';
    block[21] = b'.';
    // dx_root_info: reserved_zero, hash_version=TEA, info_length=8,
    // indirect_levels=0, unused_flags=0.
    block[DX_ROOT_INFO_OFF + 4] = hash_version::TEA;
    block[DX_ROOT_INFO_OFF + 5] = 8;
    // dx_head: limit, count.
    block[DX_ROOT_HEAD_OFF..DX_ROOT_HEAD_OFF + 2].copy_from_slice(&124u16.to_le_bytes());
    block[DX_ROOT_HEAD_OFF + 2..DX_ROOT_HEAD_OFF + 4].copy_from_slice(&3u16.to_le_bytes());
    // 3 entries: (0, 5), (0xA000_0000, 6), (0xC000_0000, 7).
    block[DX_ROOT_ENTRIES_OFF + 4..DX_ROOT_ENTRIES_OFF + 8].copy_from_slice(&5u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 8..DX_ROOT_ENTRIES_OFF + 12]
        .copy_from_slice(&0xA000_0000u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 12..DX_ROOT_ENTRIES_OFF + 16].copy_from_slice(&6u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 16..DX_ROOT_ENTRIES_OFF + 20]
        .copy_from_slice(&0xC000_0000u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 20..DX_ROOT_ENTRIES_OFF + 24].copy_from_slice(&7u32.to_le_bytes());

    let root = match DxRoot::parse(&block, 124) {
        Some(r) => r,
        None => return TestResult::Fail("DxRoot::parse failed"),
    };
    if root.hash_version != hash_version::TEA {
        return TestResult::Fail("hash_version mismatch");
    }
    if root.count != 3 || root.limit != 124 {
        return TestResult::Fail("count/limit mismatch");
    }
    if root.indirect_levels != 0 {
        return TestResult::Fail("indirect_levels mismatch");
    }
    let e0 = DxRoot::entry(&block, 0).unwrap();
    if e0.block != 5 {
        return TestResult::Fail("entry 0 block mismatch");
    }
    let e2 = DxRoot::entry(&block, 2).unwrap();
    if e2.hash != 0xC000_0000 || e2.block != 7 {
        return TestResult::Fail("entry 2 fields mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_htree_root_decode);

fn smoke_ext2_htree_lookup_chooses_correct_bucket() -> TestResult {
    use crate::dir::ftype;
    use crate::htree::{
        dx_find_entry_root, hash_version, DX_ROOT_ENTRIES_OFF, DX_ROOT_HEAD_OFF, DX_ROOT_INFO_OFF,
    };
    let mut block = alloc::vec![0u8; 1024];
    // Bare-minimum dirent prefix so DxRoot::parse accepts the block.
    block[0..4].copy_from_slice(&2u32.to_le_bytes());
    block[4..6].copy_from_slice(&12u16.to_le_bytes());
    block[6] = 1;
    block[7] = ftype::DIR;
    block[8] = b'.';
    block[12..16].copy_from_slice(&2u32.to_le_bytes());
    block[16..18].copy_from_slice(&(1024u16 - 12).to_le_bytes());
    block[18] = 2;
    block[19] = ftype::DIR;
    block[20] = b'.';
    block[21] = b'.';
    block[DX_ROOT_INFO_OFF + 4] = hash_version::TEA;
    block[DX_ROOT_INFO_OFF + 5] = 8;
    block[DX_ROOT_HEAD_OFF..DX_ROOT_HEAD_OFF + 2].copy_from_slice(&124u16.to_le_bytes());
    block[DX_ROOT_HEAD_OFF + 2..DX_ROOT_HEAD_OFF + 4].copy_from_slice(&3u16.to_le_bytes());
    // Sorted entries: (0, 5), (0x4000_0000, 6), (0x8000_0000, 7).
    block[DX_ROOT_ENTRIES_OFF + 4..DX_ROOT_ENTRIES_OFF + 8].copy_from_slice(&5u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 8..DX_ROOT_ENTRIES_OFF + 12]
        .copy_from_slice(&0x4000_0000u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 12..DX_ROOT_ENTRIES_OFF + 16].copy_from_slice(&6u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 16..DX_ROOT_ENTRIES_OFF + 20]
        .copy_from_slice(&0x8000_0000u32.to_le_bytes());
    block[DX_ROOT_ENTRIES_OFF + 20..DX_ROOT_ENTRIES_OFF + 24].copy_from_slice(&7u32.to_le_bytes());

    // Target hash 0x3000_0000 → falls in bucket 0 (below 0x4000_0000) → block 5.
    let e = dx_find_entry_root(&block, 124, 0x3000_0000).unwrap();
    if e.block != 5 {
        return TestResult::Fail("hash 0x3 should land in bucket 0 (block 5)");
    }
    // Target hash 0x4000_0000 — exact match → bucket 1 (block 6).
    let e = dx_find_entry_root(&block, 124, 0x4000_0000).unwrap();
    if e.block != 6 {
        return TestResult::Fail("hash 0x4 exact should land in bucket 1 (block 6)");
    }
    // Target hash 0x9000_0000 → bucket 2 (block 7).
    let e = dx_find_entry_root(&block, 124, 0x9000_0000).unwrap();
    if e.block != 7 {
        return TestResult::Fail("hash 0x9 should land in bucket 2 (block 7)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_htree_lookup_chooses_correct_bucket
);

fn smoke_ext4_dirhash_matches_e2fsprogs() -> TestResult {
    // Every hash family, signed and unsigned, against e2fsprogs: name
    // lengths around the 16-byte (TEA) and 32-byte (half-MD4) chunk
    // edges, a 255-byte name, bytes >= 0x80 (where signedness matters),
    // the default seed (`-s` with the nil UUID: an all-zero `s_hash_seed`
    // selects the built-in seed) and an explicit one.
    use crate::htree::{ext4fs_dirhash, hash_version as V};
    let long: alloc::vec::Vec<u8> = b"long_name_".iter().cycle().take(255).copied().collect();
    // Names: each is `debugfs dx_hash`'s input; see the table below.
    let names: [&[u8]; 11] = [
        b"a",
        b"hello",
        b"fifteen_chars__",
        b"sixteen_chars___",
        b"seventeen_chars__",
        b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        b"yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy",
        b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        &long,
        b"\x63\x61\x66\xe9",
        b"\xff\x80\x78",
    ];
    // (seed, version, name, hash, minor) from e2fsprogs 1.47.4:
    // `debugfs -R "dx_hash -h <0-5> -s <seed> <name>" <img>`. The version is
    // given by number: debugfs maps an unknown name (`tea_unsigned`) to 0.
    let table: [(usize, u8, usize, u32, u32); 132] = [
        (0, V::LEGACY, 0, 0xe74b53e2, 0x0),
        (0, V::LEGACY, 1, 0x32252546, 0x0),
        (0, V::LEGACY, 2, 0x8d4eb054, 0x0),
        (0, V::LEGACY, 3, 0x89fab9c2, 0x0),
        (0, V::LEGACY, 4, 0xa8c2175e, 0x0),
        (0, V::LEGACY, 5, 0xa365191c, 0x0),
        (0, V::LEGACY, 6, 0x71586034, 0x0),
        (0, V::LEGACY, 7, 0x7851e27c, 0x0),
        (0, V::LEGACY, 8, 0xef6de4fa, 0x0),
        (0, V::LEGACY, 9, 0x65f23bce, 0x0),
        (0, V::LEGACY, 10, 0xb0b9e266, 0x0),
        (0, V::HALF_MD4, 0, 0xd5fa7d7a, 0xacb48187),
        (0, V::HALF_MD4, 1, 0x1746da32, 0x420013b5),
        (0, V::HALF_MD4, 2, 0x22f941fc, 0xafe5ffd1),
        (0, V::HALF_MD4, 3, 0xef105ba4, 0xffc12b8a),
        (0, V::HALF_MD4, 4, 0xd8960ae, 0x41e48908),
        (0, V::HALF_MD4, 5, 0x415798c2, 0xe25911d8),
        (0, V::HALF_MD4, 6, 0x8036bd46, 0x9d765e5a),
        (0, V::HALF_MD4, 7, 0xb8a27f84, 0x11ec56cf),
        (0, V::HALF_MD4, 8, 0xb647b390, 0xe1d34df9),
        (0, V::HALF_MD4, 9, 0x9be4a372, 0xc33d4f19),
        (0, V::HALF_MD4, 10, 0x4261bd34, 0x4d364f39),
        (0, V::TEA, 0, 0x6d0ea4c0, 0xc18922df),
        (0, V::TEA, 1, 0x6f5bb1a8, 0x231917c2),
        (0, V::TEA, 2, 0xb808ecc6, 0xc30dc579),
        (0, V::TEA, 3, 0xd8f8040, 0x72379af6),
        (0, V::TEA, 4, 0x3f9d267c, 0x205d372b),
        (0, V::TEA, 5, 0x85384aa4, 0x3bd016f2),
        (0, V::TEA, 6, 0xc4e94f42, 0x7d25c4a8),
        (0, V::TEA, 7, 0x54d31c78, 0x5c5b1ba2),
        (0, V::TEA, 8, 0xf9482fec, 0x968f8d66),
        (0, V::TEA, 9, 0x84b3a194, 0x1cf71779),
        (0, V::TEA, 10, 0xb5b9326c, 0xd92ce391),
        (0, V::LEGACY_UNSIGNED, 0, 0xe74b53e2, 0x0),
        (0, V::LEGACY_UNSIGNED, 1, 0x32252546, 0x0),
        (0, V::LEGACY_UNSIGNED, 2, 0x8d4eb054, 0x0),
        (0, V::LEGACY_UNSIGNED, 3, 0x89fab9c2, 0x0),
        (0, V::LEGACY_UNSIGNED, 4, 0xa8c2175e, 0x0),
        (0, V::LEGACY_UNSIGNED, 5, 0xa365191c, 0x0),
        (0, V::LEGACY_UNSIGNED, 6, 0x71586034, 0x0),
        (0, V::LEGACY_UNSIGNED, 7, 0x7851e27c, 0x0),
        (0, V::LEGACY_UNSIGNED, 8, 0xef6de4fa, 0x0),
        (0, V::LEGACY_UNSIGNED, 9, 0x7c3849d0, 0x0),
        (0, V::LEGACY_UNSIGNED, 10, 0xb942486a, 0x0),
        (0, V::HALF_MD4_UNSIGNED, 0, 0xd5fa7d7a, 0xacb48187),
        (0, V::HALF_MD4_UNSIGNED, 1, 0x1746da32, 0x420013b5),
        (0, V::HALF_MD4_UNSIGNED, 2, 0x22f941fc, 0xafe5ffd1),
        (0, V::HALF_MD4_UNSIGNED, 3, 0xef105ba4, 0xffc12b8a),
        (0, V::HALF_MD4_UNSIGNED, 4, 0xd8960ae, 0x41e48908),
        (0, V::HALF_MD4_UNSIGNED, 5, 0x415798c2, 0xe25911d8),
        (0, V::HALF_MD4_UNSIGNED, 6, 0x8036bd46, 0x9d765e5a),
        (0, V::HALF_MD4_UNSIGNED, 7, 0xb8a27f84, 0x11ec56cf),
        (0, V::HALF_MD4_UNSIGNED, 8, 0xb647b390, 0xe1d34df9),
        (0, V::HALF_MD4_UNSIGNED, 9, 0xab408964, 0x7893b5c),
        (0, V::HALF_MD4_UNSIGNED, 10, 0xcfdb2d3c, 0x8f4961fa),
        (0, V::TEA_UNSIGNED, 0, 0x6d0ea4c0, 0xc18922df),
        (0, V::TEA_UNSIGNED, 1, 0x6f5bb1a8, 0x231917c2),
        (0, V::TEA_UNSIGNED, 2, 0xb808ecc6, 0xc30dc579),
        (0, V::TEA_UNSIGNED, 3, 0xd8f8040, 0x72379af6),
        (0, V::TEA_UNSIGNED, 4, 0x3f9d267c, 0x205d372b),
        (0, V::TEA_UNSIGNED, 5, 0x85384aa4, 0x3bd016f2),
        (0, V::TEA_UNSIGNED, 6, 0xc4e94f42, 0x7d25c4a8),
        (0, V::TEA_UNSIGNED, 7, 0x54d31c78, 0x5c5b1ba2),
        (0, V::TEA_UNSIGNED, 8, 0xf9482fec, 0x968f8d66),
        (0, V::TEA_UNSIGNED, 9, 0xe665cc26, 0x417d943d),
        (0, V::TEA_UNSIGNED, 10, 0x9df2c526, 0xceda22fd),
        (1, V::LEGACY, 0, 0xe74b53e2, 0x0),
        (1, V::LEGACY, 1, 0x32252546, 0x0),
        (1, V::LEGACY, 2, 0x8d4eb054, 0x0),
        (1, V::LEGACY, 3, 0x89fab9c2, 0x0),
        (1, V::LEGACY, 4, 0xa8c2175e, 0x0),
        (1, V::LEGACY, 5, 0xa365191c, 0x0),
        (1, V::LEGACY, 6, 0x71586034, 0x0),
        (1, V::LEGACY, 7, 0x7851e27c, 0x0),
        (1, V::LEGACY, 8, 0xef6de4fa, 0x0),
        (1, V::LEGACY, 9, 0x65f23bce, 0x0),
        (1, V::LEGACY, 10, 0xb0b9e266, 0x0),
        (1, V::HALF_MD4, 0, 0x73bfb0a, 0x7446406e),
        (1, V::HALF_MD4, 1, 0xb230da8a, 0xd96b22d0),
        (1, V::HALF_MD4, 2, 0x1c64957e, 0x251e9b3b),
        (1, V::HALF_MD4, 3, 0xb2588710, 0x8cdaabf4),
        (1, V::HALF_MD4, 4, 0x44008922, 0xc05a1fca),
        (1, V::HALF_MD4, 5, 0xf492e7a, 0xcfda0b72),
        (1, V::HALF_MD4, 6, 0x9060aea8, 0x34b4f35d),
        (1, V::HALF_MD4, 7, 0x7acfd538, 0x4af46b50),
        (1, V::HALF_MD4, 8, 0x25de8128, 0x9f0c555d),
        (1, V::HALF_MD4, 9, 0xd731c0e4, 0x95aa1aeb),
        (1, V::HALF_MD4, 10, 0x30d1d43e, 0xc7933a62),
        (1, V::TEA, 0, 0xc3d656bc, 0x334f477f),
        (1, V::TEA, 1, 0xbdcaa196, 0xf19746ea),
        (1, V::TEA, 2, 0xa9bfe0a4, 0xd283e4bb),
        (1, V::TEA, 3, 0x18b2f18c, 0x84219cd5),
        (1, V::TEA, 4, 0xee1a1130, 0x6bc74a61),
        (1, V::TEA, 5, 0x65c8e67e, 0x16490c6),
        (1, V::TEA, 6, 0x211c9a8c, 0xda6664de),
        (1, V::TEA, 7, 0xc2a7f142, 0x1a6c8154),
        (1, V::TEA, 8, 0xe6c70bf6, 0x31e23d52),
        (1, V::TEA, 9, 0xa784043e, 0x1a8157dc),
        (1, V::TEA, 10, 0x5028644e, 0xd8e56ce2),
        (1, V::LEGACY_UNSIGNED, 0, 0xe74b53e2, 0x0),
        (1, V::LEGACY_UNSIGNED, 1, 0x32252546, 0x0),
        (1, V::LEGACY_UNSIGNED, 2, 0x8d4eb054, 0x0),
        (1, V::LEGACY_UNSIGNED, 3, 0x89fab9c2, 0x0),
        (1, V::LEGACY_UNSIGNED, 4, 0xa8c2175e, 0x0),
        (1, V::LEGACY_UNSIGNED, 5, 0xa365191c, 0x0),
        (1, V::LEGACY_UNSIGNED, 6, 0x71586034, 0x0),
        (1, V::LEGACY_UNSIGNED, 7, 0x7851e27c, 0x0),
        (1, V::LEGACY_UNSIGNED, 8, 0xef6de4fa, 0x0),
        (1, V::LEGACY_UNSIGNED, 9, 0x7c3849d0, 0x0),
        (1, V::LEGACY_UNSIGNED, 10, 0xb942486a, 0x0),
        (1, V::HALF_MD4_UNSIGNED, 0, 0x73bfb0a, 0x7446406e),
        (1, V::HALF_MD4_UNSIGNED, 1, 0xb230da8a, 0xd96b22d0),
        (1, V::HALF_MD4_UNSIGNED, 2, 0x1c64957e, 0x251e9b3b),
        (1, V::HALF_MD4_UNSIGNED, 3, 0xb2588710, 0x8cdaabf4),
        (1, V::HALF_MD4_UNSIGNED, 4, 0x44008922, 0xc05a1fca),
        (1, V::HALF_MD4_UNSIGNED, 5, 0xf492e7a, 0xcfda0b72),
        (1, V::HALF_MD4_UNSIGNED, 6, 0x9060aea8, 0x34b4f35d),
        (1, V::HALF_MD4_UNSIGNED, 7, 0x7acfd538, 0x4af46b50),
        (1, V::HALF_MD4_UNSIGNED, 8, 0x25de8128, 0x9f0c555d),
        (1, V::HALF_MD4_UNSIGNED, 9, 0xc9eec110, 0x1143e9d9),
        (1, V::HALF_MD4_UNSIGNED, 10, 0xf06f1324, 0x332596c9),
        (1, V::TEA_UNSIGNED, 0, 0xc3d656bc, 0x334f477f),
        (1, V::TEA_UNSIGNED, 1, 0xbdcaa196, 0xf19746ea),
        (1, V::TEA_UNSIGNED, 2, 0xa9bfe0a4, 0xd283e4bb),
        (1, V::TEA_UNSIGNED, 3, 0x18b2f18c, 0x84219cd5),
        (1, V::TEA_UNSIGNED, 4, 0xee1a1130, 0x6bc74a61),
        (1, V::TEA_UNSIGNED, 5, 0x65c8e67e, 0x16490c6),
        (1, V::TEA_UNSIGNED, 6, 0x211c9a8c, 0xda6664de),
        (1, V::TEA_UNSIGNED, 7, 0xc2a7f142, 0x1a6c8154),
        (1, V::TEA_UNSIGNED, 8, 0xe6c70bf6, 0x31e23d52),
        (1, V::TEA_UNSIGNED, 9, 0x96265bd4, 0xa2850e92),
        (1, V::TEA_UNSIGNED, 10, 0xfff21ac, 0xb4d9d7f4),
    ];
    // `-s a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90`: the UUID's bytes read as
    // little-endian words, as `s_hash_seed` is.
    let seeds = [
        [0u32; 4],
        [0xd4c3_b2a1, 0x1807_f6e5, 0x5c4b_3a29, 0x908f_7e6d],
    ];
    for &(seed, version, name, hash, minor) in &table {
        match ext4fs_dirhash(names[name], version, &seeds[seed]) {
            Some(got) if got.hash == hash && got.minor == minor => {}
            _ => return TestResult::Fail("directory hash differs from e2fsprogs dx_hash"),
        }
    }
    // SipHash (6) and unknown versions are refused, as Linux's -EINVAL.
    if ext4fs_dirhash(b"a", 6, &seeds[0]).is_some() || ext4fs_dirhash(b"a", 7, &seeds[0]).is_some()
    {
        return TestResult::Fail("an unsupported hash version must be refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_dirhash_matches_e2fsprogs);

fn smoke_ext4_dirhash_never_returns_the_eof_cookie() -> TestResult {
    // The hash readdir reserves (EXT4_HTREE_EOF_32BIT << 1) is folded to
    // the one below it, and the low bit is always clear.
    use crate::htree::{ext4fs_dirhash, hash_version as V, HTREE_EOF_32BIT};
    let mut name = [0u8; 4];
    for i in 0..20_000u32 {
        name.copy_from_slice(&i.to_le_bytes());
        for v in [V::LEGACY, V::HALF_MD4, V::TEA] {
            let h = match ext4fs_dirhash(&name, v, &[0; 4]) {
                Some(h) => h.hash,
                None => return TestResult::Fail("base hash versions must hash"),
            };
            if h & 1 != 0 || h == HTREE_EOF_32BIT << 1 {
                return TestResult::Fail("a name hashed to the EOF cookie or an odd value");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_dirhash_never_returns_the_eof_cookie
);

fn smoke_ext4_hash_signedness_follows_s_flags() -> TestResult {
    use crate::htree::{hash_version as V, lookup_hash_version};
    use crate::superblock::{Superblock, EXT2_FLAGS_SIGNED_HASH, EXT2_FLAGS_UNSIGNED_HASH};
    let mut buf = alloc::vec![0u8; 1024];
    buf[56..58].copy_from_slice(&crate::EXT2_SUPER_MAGIC.to_le_bytes());
    let parse_with = |buf: &mut alloc::vec::Vec<u8>, flags: u32| {
        buf[352..356].copy_from_slice(&flags.to_le_bytes());
        Superblock::parse(buf).map(|sb| sb.hash_unsigned())
    };
    if parse_with(&mut buf, EXT2_FLAGS_UNSIGNED_HASH) != Some(3)
        || parse_with(&mut buf, EXT2_FLAGS_SIGNED_HASH) != Some(0)
    {
        return TestResult::Fail("s_flags signedness must select the hash variant");
    }
    // Neither bit: the platform's char signedness (signed on x86_64).
    let platform = if core::ffi::c_char::MIN == 0 { 3 } else { 0 };
    if parse_with(&mut buf, 0) != Some(platform) {
        return TestResult::Fail("no s_flags bit must fall back to the platform char");
    }
    if lookup_hash_version(V::HALF_MD4, 3) != V::HALF_MD4_UNSIGNED
        || lookup_hash_version(V::TEA, 0) != V::TEA
        || lookup_hash_version(V::LEGACY, 3) != V::LEGACY_UNSIGNED
    {
        return TestResult::Fail("dx_probe adds s_hash_unsigned to the base versions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_hash_signedness_follows_s_flags
);

fn smoke_ext4_dx_root_refuses_what_dx_probe_refuses() -> TestResult {
    use crate::htree::{hash_version as V, DxRoot, DX_ROOT_HEAD_OFF, DX_ROOT_INFO_OFF};
    let root = |version: u8, levels: u8, flags: u8| {
        let mut b = alloc::vec![0u8; 1024];
        b[DX_ROOT_INFO_OFF + 4] = version;
        b[DX_ROOT_INFO_OFF + 5] = 8;
        b[DX_ROOT_INFO_OFF + 6] = levels;
        b[DX_ROOT_INFO_OFF + 7] = flags;
        b[DX_ROOT_HEAD_OFF..DX_ROOT_HEAD_OFF + 2].copy_from_slice(&124u16.to_le_bytes());
        b[DX_ROOT_HEAD_OFF + 2..DX_ROOT_HEAD_OFF + 4].copy_from_slice(&1u16.to_le_bytes());
        DxRoot::parse(&b, 124).is_some()
    };
    for v in [V::LEGACY, V::HALF_MD4, V::TEA] {
        if !root(v, 0, 0) || !root(v, 1, 0) {
            return TestResult::Fail("a base-version root with 0 or 1 levels must parse");
        }
    }
    // The _UNSIGNED variants are never stored; SipHash needs casefold.
    for v in [V::LEGACY_UNSIGNED, V::HALF_MD4_UNSIGNED, V::TEA_UNSIGNED, 6] {
        if root(v, 0, 0) {
            return TestResult::Fail("dx_probe refuses this on-disk hash version");
        }
    }
    if root(V::TEA, 2, 0) {
        return TestResult::Fail("two dx-node levels need largedir");
    }
    if root(V::TEA, 0, 1) {
        return TestResult::Fail("unused_flags bit 0 is unimplemented in Linux");
    }
    // Issue #2554 row H2: the parser itself refuses a `limit` other than
    // `dx_root_limit` ((1024 - 32) / 8 = 124, or 123 with the dx_tail).
    if crate::htree::dx_root_limit(1024, false) != 124
        || crate::htree::dx_root_limit(1024, true) != 123
    {
        return TestResult::Fail("dx_root_limit must match Linux");
    }
    let mut b = alloc::vec![0u8; 1024];
    b[DX_ROOT_INFO_OFF + 4] = V::TEA;
    b[DX_ROOT_INFO_OFF + 5] = 8;
    b[DX_ROOT_HEAD_OFF..DX_ROOT_HEAD_OFF + 2].copy_from_slice(&123u16.to_le_bytes());
    b[DX_ROOT_HEAD_OFF + 2..DX_ROOT_HEAD_OFF + 4].copy_from_slice(&1u16.to_le_bytes());
    if DxRoot::parse(&b, 124).is_some() {
        return TestResult::Fail("a root limit other than dx_root_limit must be refused");
    }
    if DxRoot::parse(&b, 123).is_none() {
        return TestResult::Fail("a root limit equal to dx_root_limit must parse");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_dx_root_refuses_what_dx_probe_refuses
);

fn smoke_ext2_dir_splice_insert_and_delete() -> TestResult {
    use crate::dir::{ftype, rec_len_for, splice};
    // 1 KiB block with one initial "." entry consuming the whole
    // block (rec_len = 1024).
    let mut block = alloc::vec![0u8; 1024];
    block[0..4].copy_from_slice(&2u32.to_le_bytes());
    block[4..6].copy_from_slice(&1024u16.to_le_bytes());
    block[6] = 1;
    block[7] = ftype::DIR;
    block[8] = b'.';
    // Splice in "abc" → inode 5.
    match splice::insert_entry(&mut block, 5, b"abc", ftype::REGULAR) {
        splice::InsertResult::Ok { offset } => {
            if offset != rec_len_for(1) as usize {
                return TestResult::Fail("expected new entry at dot-tail");
            }
        }
        _ => return TestResult::Fail("expected Ok on splice into empty tail"),
    }
    // Duplicate → Exists.
    match splice::insert_entry(&mut block, 6, b"abc", ftype::REGULAR) {
        splice::InsertResult::Exists => {}
        _ => return TestResult::Fail("duplicate insert must yield Exists"),
    }
    // Delete the inserted "abc". The predecessor's rec_len should
    // grow back to the end of the block.
    let abc_off = rec_len_for(1) as usize;
    splice::delete_entry(&mut block, abc_off).unwrap();
    let dot_rec_len = u16::from_le_bytes([block[4], block[5]]);
    if dot_rec_len != 1024 {
        return TestResult::Fail("delete must coalesce predecessor to end-of-block");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_dir_splice_insert_and_delete);

fn smoke_ext2_dir_empty_check_recognises_dot_dotdot_only() -> TestResult {
    use crate::dir::{ftype, rec_len_for, splice};
    let mut block = alloc::vec![0u8; 1024];
    // Seed with "." and ".." per make_empty_dir.
    splice::make_empty_dir(&mut block, 5, 2);
    if splice::is_dir_empty(&block, u32::MAX) != Ok(true) {
        return TestResult::Fail(". + .. only must be is_dir_empty");
    }
    // Splice an "extra" entry — no longer empty.
    let _ = splice::insert_entry(&mut block, 7, b"extra", ftype::REGULAR);
    if splice::is_dir_empty(&block, u32::MAX) != Ok(false) {
        return TestResult::Fail("non-trivial entry must break is_dir_empty");
    }
    // Sanity — the "." rec_len in a fresh empty-dir should be exactly
    // rec_len_for(1) = 12.
    let mut fresh = alloc::vec![0u8; 1024];
    splice::make_empty_dir(&mut fresh, 5, 2);
    let dot_rec_len = u16::from_le_bytes([fresh[4], fresh[5]]);
    if dot_rec_len != rec_len_for(1) {
        return TestResult::Fail(". rec_len must equal rec_len_for(1) = 12");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_dir_empty_check_recognises_dot_dotdot_only
);

/// Corrupt dirents, hand-built from the on-disk format, must fail the
/// shared read-side checks (`__ext4_check_dir_entry`) cleanly: no
/// panic in the splice or emptiness paths, no mis-walk in the
/// readers. Each fixture is one row of the directory-hardening audit.
fn smoke_ext4_corrupt_dirent_fixtures_reject_cleanly() -> TestResult {
    use crate::dir::{check_dir_entry, for_each_entry_checked, ftype, splice};

    fn put(buf: &mut [u8], off: usize, inode: u32, rec_len: u16, name: &[u8]) {
        buf[off..off + 4].copy_from_slice(&inode.to_le_bytes());
        buf[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
        buf[off + 6] = name.len() as u8;
        buf[off + 7] = ftype::REGULAR;
        let end = core::cmp::min(off + 8 + name.len(), buf.len());
        buf[off + 8..end].copy_from_slice(&name[..end - (off + 8)]);
    }

    // rec_len % 4 != 0: accepted by the old readers, which then
    // landed mid-record. The walker reports the valid "." first and
    // then errors instead of inventing the next entry.
    let mut buf = vec![0u8; 64];
    put(&mut buf, 0, 2, 12, b".");
    put(&mut buf, 12, 5, 13, b"abcde");
    if check_dir_entry(&buf, 12, 32).is_some() {
        return TestResult::Fail("rec_len % 4 != 0 must reject");
    }
    let mut seen = 0usize;
    let walked = for_each_entry_checked(&buf, 32, |_| {
        seen += 1;
        true
    });
    if walked.is_ok() || seen != 1 {
        return TestResult::Fail("walker must error on a misaligned rec_len after the valid entry");
    }

    // rec_len = 8 (below EXT4_DIR_REC_LEN(1)) and a live entry with
    // no name: both nameless-live shapes Linux rejects.
    let mut buf = vec![0u8; 64];
    put(&mut buf, 0, 5, 8, b"");
    if check_dir_entry(&buf, 0, 32).is_some() {
        return TestResult::Fail("rec_len = 8 with a live inode must reject");
    }
    put(&mut buf, 0, 5, 12, b"");
    if check_dir_entry(&buf, 0, 32).is_some() {
        return TestResult::Fail("live entry with name_len = 0 must reject");
    }

    // Inode past s_inodes_count: the boundary itself is valid.
    let mut buf = vec![0u8; 64];
    put(&mut buf, 0, 32, 12, b"x");
    if check_dir_entry(&buf, 0, 32).is_none() {
        return TestResult::Fail("inode == s_inodes_count must accept");
    }
    put(&mut buf, 0, 33, 12, b"x");
    if check_dir_entry(&buf, 0, 32).is_some() {
        return TestResult::Fail("inode past s_inodes_count must reject");
    }

    // The metadata_csum checksum tail is a valid deleted slot.
    let mut buf = vec![0u8; 64];
    put(&mut buf, 0, 2, 52, b".");
    put(&mut buf, 52, 0, 12, b"");
    buf[52 + 7] = 0xde;
    let mut seen = 0usize;
    if for_each_entry_checked(&buf, 32, |_| {
        seen += 1;
        true
    })
    .is_err()
        || seen != 1
    {
        return TestResult::Fail("checksum tail must walk as a deleted slot");
    }

    // Splice insert on rec_len = 12, name_len = 110 in a 128-byte
    // block: the duplicate check used to slice 110 name bytes past
    // the block end, and the slack arithmetic underflowed
    // (12 - rec_len_for(110)).
    let mut block = vec![0u8; 128];
    put(&mut block, 0, 2, 12, b".");
    put(&mut block, 12, 5, 12, b"");
    block[12 + 6] = 110;
    let long_name = [b'x'; 110];
    if splice::insert_entry(&mut block, 6, &long_name, ftype::REGULAR)
        != splice::InsertResult::Corrupt
    {
        return TestResult::Fail("splice must report Corrupt for name_len past rec_len");
    }
    let mut block = vec![0u8; 1024];
    put(&mut block, 0, 5, 12, b"");
    block[6] = 200;
    if splice::insert_entry(&mut block, 6, b"new", ftype::REGULAR) != splice::InsertResult::Corrupt
    {
        return TestResult::Fail("splice slack must not underflow on a corrupt record");
    }

    // Delete on a misaligned record is corruption, block untouched.
    let mut block = vec![0u8; 64];
    put(&mut block, 0, 2, 12, b".");
    put(&mut block, 12, 5, 13, b"abcde");
    if splice::delete_entry(&mut block, 12).is_ok()
        || u16::from_le_bytes([block[4], block[5]]) != 12
    {
        return TestResult::Fail("delete must refuse a corrupt record without coalescing");
    }

    // is_dir_empty: a trailing header exactly at the end of the
    // region used to read the name byte past the buffer; an
    // over-long rec_len used to report a non-empty directory empty.
    let mut buf = vec![0u8; 32];
    put(&mut buf, 0, 5, 12, b".");
    put(&mut buf, 12, 2, 12, b"..");
    put(&mut buf, 24, 7, 8, b"x");
    if splice::is_dir_empty(&buf, 32).is_ok() {
        return TestResult::Fail("trailing entry header at the region end must error");
    }
    let mut buf = vec![0u8; 64];
    put(&mut buf, 0, 5, 12, b".");
    put(&mut buf, 12, 7, 1024, b"foo");
    if splice::is_dir_empty(&buf, 32).is_ok() {
        return TestResult::Fail("rec_len overrunning the block must error, not read empty");
    }
    // A live non-dot entry is simply non-empty, and "." / ".." with
    // an inode past the count is damage.
    let mut buf = vec![0u8; 64];
    put(&mut buf, 0, 5, 12, b".");
    put(&mut buf, 12, 7, 52, b"foo");
    if splice::is_dir_empty(&buf, 32) != Ok(false) {
        return TestResult::Fail("a live entry must make the directory non-empty");
    }
    put(&mut buf, 12, 99, 52, b"..");
    if splice::is_dir_empty(&buf, 32).is_ok() {
        return TestResult::Fail(".. with an inode past s_inodes_count must error");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_corrupt_dirent_fixtures_reject_cleanly
);

// ── Item 3: timestamp fields ──────────────────────────────────────

fn smoke_ext2_inode_timestamps_parse_and_encode() -> TestResult {
    // Build a 128-byte inode buffer with known atime/ctime/mtime values.
    // Verify parse() decodes them, then encode_into() writes them back.
    let mut buf = vec![0u8; 128];
    // i_mode = S_IFREG | 0o644
    buf[0..2].copy_from_slice(&(0x8000u16 | 0o644).to_le_bytes());
    // i_size = 512
    buf[4..8].copy_from_slice(&512u32.to_le_bytes());
    // i_atime = 1_700_000_000
    buf[8..12].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    // i_ctime = 1_700_000_001
    buf[12..16].copy_from_slice(&1_700_000_001u32.to_le_bytes());
    // i_mtime = 1_700_000_002
    buf[16..20].copy_from_slice(&1_700_000_002u32.to_le_bytes());
    // i_links_count = 1
    buf[26..28].copy_from_slice(&1u16.to_le_bytes());
    // i_blocks = 1
    buf[28..32].copy_from_slice(&1u32.to_le_bytes());

    let inode = match Inode::parse(&buf) {
        Some(i) => i,
        None => return TestResult::Fail("parse returned None"),
    };
    if inode.atime != 1_700_000_000 {
        return TestResult::Fail("atime mismatch after parse");
    }
    if inode.ctime != 1_700_000_001 {
        return TestResult::Fail("ctime mismatch after parse");
    }
    if inode.mtime != 1_700_000_002 {
        return TestResult::Fail("mtime mismatch after parse");
    }

    // Roundtrip through encode_into.
    let mut out = vec![0u8; 128];
    inode.encode_into(&mut out);
    let at = u32::from_le_bytes([out[8], out[9], out[10], out[11]]);
    let ct = u32::from_le_bytes([out[12], out[13], out[14], out[15]]);
    let mt = u32::from_le_bytes([out[16], out[17], out[18], out[19]]);
    if at != 1_700_000_000 || ct != 1_700_000_001 || mt != 1_700_000_002 {
        return TestResult::Fail("timestamps corrupted by encode_into roundtrip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_inode_timestamps_parse_and_encode
);

fn smoke_ext2_inode_touch_ctime_only() -> TestResult {
    // touch_ctime must not change mtime.
    let mut inode = Inode::new_regular(0o644);
    inode.mtime = 1_000;
    inode.touch_ctime(crate::inode::InodeTime::new(
        narf_filesystem::wall_ns(9_999, 0),
        256,
    ));
    if inode.ctime != 9_999 {
        return TestResult::Fail("touch_ctime did not update ctime");
    }
    if inode.mtime != 1_000 {
        return TestResult::Fail("touch_ctime must not change mtime");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_inode_touch_ctime_only);

fn smoke_ext2_inode_flags_htree_roundtrip() -> TestResult {
    use crate::inode::I_FLAGS_INDEX;
    // Build a buffer with i_flags = I_FLAGS_INDEX.
    let mut buf = vec![0u8; 128];
    buf[0..2].copy_from_slice(&(0x4000u16 | 0o755).to_le_bytes()); // S_IFDIR
    buf[26..28].copy_from_slice(&2u16.to_le_bytes());
    buf[32..36].copy_from_slice(&I_FLAGS_INDEX.to_le_bytes());
    let inode = match Inode::parse(&buf) {
        Some(i) => i,
        None => return TestResult::Fail("parse returned None"),
    };
    if !inode.is_htree() {
        return TestResult::Fail("I_FLAGS_INDEX not recognised by is_htree()");
    }
    // Roundtrip through encode_into.
    let mut out = vec![0u8; 128];
    inode.encode_into(&mut out);
    let f = u32::from_le_bytes([out[32], out[33], out[34], out[35]]);
    if f & I_FLAGS_INDEX == 0 {
        return TestResult::Fail("I_FLAGS_INDEX lost through encode_into");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_inode_flags_htree_roundtrip);

// ── Item 2: RENAME_NOREPLACE ──────────────────────────────────────

fn smoke_ext2_rename_noreplace_dest_exists_rejected() -> TestResult {
    // The block-level collision check: inserting the same name twice in a
    // directory block returns InsertResult::Exists, which `dir_insert`
    // reports as EEXIST (`Busy`, `ext4_find_dest_de`).
    use crate::dir::ftype;
    use crate::dir::splice;

    let mut block = vec![0u8; 1024];
    // Seed with a "." entry.
    splice::make_empty_dir(&mut block, 2, 2);
    // Insert "foo".
    match splice::insert_entry(&mut block, 5, b"foo", ftype::REGULAR) {
        splice::InsertResult::Ok { .. } => {}
        _ => return TestResult::Fail("first insert of 'foo' should succeed"),
    }
    // Attempt to insert "foo" again — must return Exists.
    match splice::insert_entry(&mut block, 6, b"foo", ftype::REGULAR) {
        splice::InsertResult::Exists => {}
        splice::InsertResult::Ok { .. } => {
            return TestResult::Fail("duplicate 'foo' insert must return Exists")
        }
        splice::InsertResult::NoRoom => {
            return TestResult::Fail("duplicate 'foo' insert must return Exists, not NoRoom")
        }
        splice::InsertResult::Corrupt => {
            return TestResult::Fail("duplicate 'foo' insert must return Exists, not Corrupt")
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_rename_noreplace_dest_exists_rejected
);

// ── Item 1: HTREE split ───────────────────────────────────────────

fn smoke_ext2_htree_split_leaf_halves_entries() -> TestResult {
    use crate::htree::{
        collect_sorted_leaf_entries, hash_version, htree_split_leaf, repack_leaf_block,
    };

    let bs = 1024usize;
    let seed = [0u32; 4];
    let hv = hash_version::TEA;

    // Build a leaf block packed with short dirents.
    // Use rec_len_for(name_len) = (name_len + 8 + 3) & !3.
    // name "ab" → (2 + 8 + 3) & !3 = 12
    // We'll pack 40 entries of 12 bytes each = 480 bytes used.
    let mut block = vec![0u8; bs];
    let mut pos = 0usize;
    let entry_count = 40usize;
    for i in 0..entry_count {
        let name = alloc::format!("{:02}", i);
        let name_bytes = name.as_bytes();
        let rec = 12u16;
        block[pos..pos + 4].copy_from_slice(&((i as u32) + 10).to_le_bytes());
        block[pos + 4..pos + 6].copy_from_slice(&rec.to_le_bytes());
        block[pos + 6] = name_bytes.len() as u8;
        block[pos + 7] = 1u8; // REGULAR
        block[pos + 8..pos + 8 + name_bytes.len()].copy_from_slice(name_bytes);
        pos += rec as usize;
    }
    // Set last entry's rec_len to fill the block.
    let last = pos - 12;
    let fill = (bs - last) as u16;
    block[last + 4..last + 6].copy_from_slice(&fill.to_le_bytes());

    // Verify we can collect them.
    let entries = match collect_sorted_leaf_entries(&block, hv, &seed) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("collect_sorted_leaf_entries failed"),
    };
    if entries.len() != entry_count {
        return TestResult::Fail("wrong entry count from collect");
    }

    // Split.
    let split = match htree_split_leaf(&block, hv, &seed) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("htree_split_leaf failed"),
    };

    // Each half must be non-empty and re-parseable.
    let old_entries = match collect_sorted_leaf_entries(&split.old_block_data, hv, &seed) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("collect from old half failed"),
    };
    let new_entries = match collect_sorted_leaf_entries(&split.new_block_data, hv, &seed) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("collect from new half failed"),
    };
    if old_entries.is_empty() {
        return TestResult::Fail("old half is empty after split");
    }
    if new_entries.is_empty() {
        return TestResult::Fail("new half is empty after split");
    }
    if old_entries.len() + new_entries.len() != entry_count {
        return TestResult::Fail("entry count mismatch after split");
    }
    // All entries in old half must have hash < split_hash (or equal for ties).
    // All entries in new half must have hash >= split_hash.
    for e in &new_entries {
        if e.hash < split.split_hash {
            return TestResult::Fail("new half entry has hash below split_hash");
        }
    }
    let _ = repack_leaf_block; // silence unused warning
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_htree_split_leaf_halves_entries
);

fn smoke_ext2_htree_index_node_insert_sorted() -> TestResult {
    use crate::htree::{index_node_insert_entry, DX_NODE_ENTRIES_OFF, DX_NODE_HEAD_OFF};

    let bs = 1024usize;
    let mut node = vec![0u8; bs];

    // Initialise head: leave eight bytes for the dx checksum tail.
    let limit = ((bs - DX_NODE_ENTRIES_OFF - 8) / 8) as u16;
    node[DX_NODE_HEAD_OFF..DX_NODE_HEAD_OFF + 2].copy_from_slice(&limit.to_le_bytes());
    node[DX_NODE_HEAD_OFF + 2..DX_NODE_HEAD_OFF + 4].copy_from_slice(&1u16.to_le_bytes());
    // Entry 0: hash=0, block=1 (catch-all).
    node[DX_NODE_ENTRIES_OFF + 4..DX_NODE_ENTRIES_OFF + 8].copy_from_slice(&1u32.to_le_bytes());

    // Insert (hash=300, block=3), (hash=100, block=2), (hash=200, block=4).
    // After all inserts the order (by hash) should be: 0, 100, 200, 300.
    index_node_insert_entry(&mut node, DX_NODE_HEAD_OFF, DX_NODE_ENTRIES_OFF, 300, 3).unwrap();
    index_node_insert_entry(&mut node, DX_NODE_HEAD_OFF, DX_NODE_ENTRIES_OFF, 100, 2).unwrap();
    index_node_insert_entry(&mut node, DX_NODE_HEAD_OFF, DX_NODE_ENTRIES_OFF, 200, 4).unwrap();

    let count =
        u16::from_le_bytes([node[DX_NODE_HEAD_OFF + 2], node[DX_NODE_HEAD_OFF + 3]]) as usize;
    if count != 4 {
        return TestResult::Fail("count should be 4 after 3 inserts");
    }
    // Verify sorted order: entries at indices 0..4 should have
    // hashes 0, 100, 200, 300.
    let expected_hashes = [100u32, 200, 300];
    for (i, &eh) in expected_hashes.iter().enumerate() {
        let i = i + 1; // entry zero's hash word is the count/limit header
        let off = DX_NODE_ENTRIES_OFF + i * 8;
        let h = u32::from_le_bytes([node[off], node[off + 1], node[off + 2], node[off + 3]]);
        if h != eh {
            return TestResult::Fail("index entries not in sorted hash order");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_htree_index_node_insert_sorted);

fn smoke_ext2_htree_collect_sorted_entries() -> TestResult {
    use crate::htree::{collect_sorted_leaf_entries, hash_version};

    let bs = 1024usize;
    let seed = [0u32; 4];
    let hv = hash_version::TEA;

    // Build a block with 3 entries in reverse-alphabetical order
    // ("zzz", "mmm", "aaa") — collect must return them sorted by hash.
    let mut block = vec![0u8; bs];
    let names: &[&[u8]] = &[b"zzz", b"mmm", b"aaa"];
    let mut pos = 0usize;
    let inodes = [3u32, 2, 1];
    for (i, name) in names.iter().enumerate() {
        let rec = 12u16;
        block[pos..pos + 4].copy_from_slice(&inodes[i].to_le_bytes());
        block[pos + 4..pos + 6].copy_from_slice(&rec.to_le_bytes());
        block[pos + 6] = name.len() as u8;
        block[pos + 7] = 1u8;
        block[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
        pos += rec as usize;
    }
    // Last entry spans to end of block.
    let last = pos - 12;
    let fill = (bs - last) as u16;
    block[last + 4..last + 6].copy_from_slice(&fill.to_le_bytes());

    let entries = match collect_sorted_leaf_entries(&block, hv, &seed) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("collect failed"),
    };
    if entries.len() != 3 {
        return TestResult::Fail("expected 3 entries");
    }
    // Verify ascending hash order.
    for i in 0..entries.len() - 1 {
        if entries[i].hash > entries[i + 1].hash {
            return TestResult::Fail("entries not sorted ascending by hash");
        }
    }
    let _ = inodes; // silence warning
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_htree_collect_sorted_entries);

/// `dx_make_map` checks every live entry (`ext4_check_dir_entry`) before
/// hashing its name: a leaf whose last entry claims a 200-byte name in a
/// 12-byte record at the end of the block is corruption for the split,
/// never a slice past the block (#2554).
fn smoke_ext4_htree_split_refuses_name_past_record() -> TestResult {
    use crate::htree::{collect_sorted_leaf_entries, hash_version, SplitError};

    let bs = 1024usize;
    let mut block = vec![0u8; bs];
    // A live entry spanning all but the last 12 bytes.
    block[0..4].copy_from_slice(&11u32.to_le_bytes());
    block[4..6].copy_from_slice(&((bs - 12) as u16).to_le_bytes());
    block[6] = 3;
    block[7] = 1;
    block[8..11].copy_from_slice(b"abc");
    // The last record: rec_len 12, name_len 200.
    let off = bs - 12;
    block[off..off + 4].copy_from_slice(&12u32.to_le_bytes());
    block[off + 4..off + 6].copy_from_slice(&12u16.to_le_bytes());
    block[off + 6] = 200;
    block[off + 7] = 1;
    if !matches!(
        collect_sorted_leaf_entries(&block, hash_version::TEA, &[0; 4]),
        Err(SplitError::Corrupt)
    ) {
        return TestResult::Fail("a name longer than its record must be Corrupt");
    }
    // A misaligned record is the same corruption.
    block[off + 6] = 2;
    block[4..6].copy_from_slice(&((bs - 14) as u16).to_le_bytes());
    if !matches!(
        collect_sorted_leaf_entries(&block, hash_version::TEA, &[0; 4]),
        Err(SplitError::Corrupt)
    ) {
        return TestResult::Fail("a rec_len that is not a multiple of 4 must be Corrupt");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_htree_split_refuses_name_past_record
);

// ─────────────────── Synchronous DirOps::lookup / lookup_dir ───────────────
//
// ext2 lookups are fundamentally async (inode + directory-block reads), but the
// synchronous VFS API (`DirOps::lookup`, `DirOps::lookup_dir`) must still work:
// bind-mount source resolution (`build_bind_fs`) and mount-subtree cloning walk
// a path with the sync API and cannot await. The driver drives the async lookup
// to completion via the scheduler's spin bridge. These tests pin that contract.

/// A nested ext2 image: root → "sub" (dir) → "deep" (file). Extends the flat
/// `build_ext2_image` with inode 13 (sub dir, block 11) and inode 14 (deep file,
/// block 12), so a DEEP synchronous walk (the StateDirectory=/var/lib/... shape)
/// can be exercised end-to-end.
fn build_ext2_image_nested(deep_data: &[u8]) -> Vec<u8> {
    const BS: usize = 1024;
    let mut img = build_ext2_image(b"flat-file\n");

    let itab_off = 5 * BS;
    const INODE_SIZE: usize = 128;

    // ── inode 13: "sub" directory (table index 12), data block 11 ──
    let sub_off = itab_off + 12 * INODE_SIZE;
    put_u16(&mut img, sub_off, 0x4000 | 0o755); // S_IFDIR | 0755
    put_u16(&mut img, sub_off + 26, 2); // i_links_count
    put_u16(&mut img, itab_off + INODE_SIZE + 26, 3); // root: ., .. and sub's ..
    put_u32(&mut img, sub_off + 4, BS as u32); // size = 1 block
    put_u32(&mut img, sub_off + 28, (BS / 512) as u32); // i_blocks
    put_u32(&mut img, sub_off + 40, 11); // i_block[0] = 11

    // ── inode 14: "deep" regular file (table index 13), data block 12 ──
    let deep_off = itab_off + 13 * INODE_SIZE;
    put_u16(&mut img, deep_off, 0x8000 | 0o644); // S_IFREG | 0644
    put_u16(&mut img, deep_off + 26, 1); // i_links_count
    put_u32(&mut img, deep_off + 4, deep_data.len() as u32);
    put_u32(
        &mut img,
        deep_off + 28,
        deep_data.len().div_ceil(512) as u32,
    );
    if !deep_data.is_empty() {
        put_u32(&mut img, deep_off + 40, 12); // i_block[0] = 12
    }

    // ── inode bitmap (block 4): also mark inodes 13, 14 used ──
    let ibm_off = 4 * BS;
    img[ibm_off + 1] = 0b0011_1000; // inodes 12, 13, 14

    // ── block bitmap (block 3): also mark blocks 11, 12 used ──
    let bm_off = 3 * BS;
    img[bm_off + 1] = 0x1F; // blocks 8..=12

    // ── rewrite the root directory block (9): ".", "..", "data", "sub" ──
    let root_data = 9 * BS;
    for b in &mut img[root_data..root_data + BS] {
        *b = 0;
    }
    // Write one directory record at absolute byte offset `at`.
    fn put_dirent(img: &mut [u8], at: usize, ino: u32, name: &[u8], ftype_byte: u8, rec: u16) {
        put_u32(img, at, ino);
        put_u16(img, at + 4, rec);
        img[at + 6] = name.len() as u8;
        img[at + 7] = ftype_byte;
        img[at + 8..at + 8 + name.len()].copy_from_slice(name);
    }
    put_dirent(&mut img, root_data, 2, b".", ftype::DIR, 12);
    put_dirent(&mut img, root_data + 12, 2, b"..", ftype::DIR, 12);
    put_dirent(&mut img, root_data + 24, 12, b"data", ftype::REGULAR, 12);
    // "sub" is the last record — fills the rest of the block.
    put_dirent(
        &mut img,
        root_data + 36,
        13,
        b"sub",
        ftype::DIR,
        (BS - 36) as u16,
    );

    // ── sub directory data (block 11): ".", "..", "deep" ──
    let sub_data = 11 * BS;
    put_dirent(&mut img, sub_data, 13, b".", ftype::DIR, 12);
    put_dirent(&mut img, sub_data + 12, 2, b"..", ftype::DIR, 12);
    put_dirent(
        &mut img,
        sub_data + 24,
        14,
        b"deep",
        ftype::REGULAR,
        (BS - 24) as u16,
    );

    // ── deep file data (block 12) ──
    if !deep_data.is_empty() {
        let d = 12 * BS;
        img[d..d + deep_data.len()].copy_from_slice(deep_data);
    }

    img
}

fn mount_root(img: Vec<u8>) -> Option<TcbArc<dyn narf_filesystem::DirOps>> {
    use crate::volume::Ext2Volume;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return None,
    };
    Some(volume.root())
}

/// `DirOps::lookup` (SYNC) resolves a real file entry on ext2.
fn smoke_ext2_sync_lookup_resolves_file() -> TestResult {
    let root = match mount_root(build_ext2_image(b"payload!!\n")) {
        Some(r) => r,
        None => return TestResult::Fail("mount failed"),
    };
    match root.lookup("data") {
        Some(f) => {
            if f.stat().size != 10 {
                return TestResult::Fail("sync lookup returned wrong size");
            }
            TestResult::Pass
        }
        None => TestResult::Fail("sync lookup(\"data\") returned None on a real ext2 file"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_sync_lookup_resolves_file);

/// `DirOps::lookup` (SYNC) returns None for a missing name.
fn smoke_ext2_sync_lookup_missing_is_none() -> TestResult {
    let root = match mount_root(build_ext2_image(b"x\n")) {
        Some(r) => r,
        None => return TestResult::Fail("mount failed"),
    };
    match root.lookup("nope") {
        None => TestResult::Pass,
        Some(_) => TestResult::Fail("sync lookup of a missing name must be None"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_sync_lookup_missing_is_none);

/// `DirOps::lookup_dir` (SYNC) resolves a directory entry (".", which is the
/// root dir inode).
fn smoke_ext2_sync_lookup_dir_resolves() -> TestResult {
    let root = match mount_root(build_ext2_image(b"x\n")) {
        Some(r) => r,
        None => return TestResult::Fail("mount failed"),
    };
    match root.lookup_dir(".") {
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("sync lookup_dir(\".\") returned None on a real ext2 dir"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_sync_lookup_dir_resolves);

/// `DirOps::lookup_dir` (SYNC) returns None when the name is a FILE, not a dir.
fn smoke_ext2_sync_lookup_dir_on_file_is_none() -> TestResult {
    let root = match mount_root(build_ext2_image(b"x\n")) {
        Some(r) => r,
        None => return TestResult::Fail("mount failed"),
    };
    match root.lookup_dir("data") {
        None => TestResult::Pass,
        Some(_) => TestResult::Fail("sync lookup_dir on a FILE must be None"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_sync_lookup_dir_on_file_is_none
);

/// A DEEP synchronous walk — root → "sub" (dir) → "deep" (file) — via the sync
/// API only. This is the shape `build_bind_fs` walks for systemd's
/// StateDirectory= (e.g. binding /var/lib/systemd/linger); a sync-stubbed
/// lookup_dir failed it NotFound → ENOENT → 226/EXIT_NAMESPACE.
fn smoke_ext2_sync_deep_walk() -> TestResult {
    let root = match mount_root(build_ext2_image_nested(b"deepdata")) {
        Some(r) => r,
        None => return TestResult::Fail("mount failed"),
    };
    let sub = match root.lookup_dir("sub") {
        Some(d) => d,
        None => return TestResult::Fail("sync lookup_dir(\"sub\") failed"),
    };
    match sub.lookup("deep") {
        Some(f) => {
            if f.stat().size != 8 {
                return TestResult::Fail("deep file wrong size");
            }
            TestResult::Pass
        }
        None => TestResult::Fail("sync lookup(\"deep\") under sub/ failed"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_sync_deep_walk);

/// ext2 `rename` must ATOMICALLY REPLACE an existing destination.
///
/// `dir_rename` unconditionally applied RENAME_NOREPLACE semantics:
///
///     // RENAME_NOREPLACE: fail if the destination already exists.
///     if self.dir_lookup(new_parent_inode_no, &new_parent_probe, new_name).await.is_ok() {
///         return Err(FsError::InvalidPath);
///     }
///
/// POSIX and Linux require plain rename(2) to replace the destination.
/// Only renameat2(RENAME_NOREPLACE) refuses — and the syscall layer already
/// enforces that itself (returning the correct EEXIST), so this check was
/// both redundant and wrong, and it mapped to EINVAL rather than EEXIST.
///
/// Impact: this is the exact operation Qt's QSaveFile performs on every
/// write after the first — write a temp beside the target, rename it ONTO
/// the existing target. So every KConfig/KSycoca write on the ext2 rootfs
/// failed, surfacing as kwin logging
/// `Couldn't write ".../kwinrc" . Disk full?` (KConfig prints that for any
/// failed commit; the disk had 2.5 GB free).
///
/// Measured in-guest as uid 1000 before the fix:
///     rename(tmp -> target)   ok        [destination absent]
///     rename over EXISTING    errno=22  (EINVAL)
///
/// Note this could NOT be caught by the syscall-ABI suite: those tests run
/// on memfs, which replaces correctly, while the guest's /home is ext2.
/// The pass-1 assertion below (rename onto an ABSENT name) is kept because
/// it succeeds even on the broken code — the two together are what
/// distinguish "rename is broken" from "replacement is broken".
fn smoke_ext2_rename_replaces_existing_destination() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let img = build_ext2_image(b"sentinel");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    // Pass 1: destination ABSENT — works even on the broken implementation.
    if poll_once(root.rename("data", "target"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("rename onto an absent destination failed");
    }

    // Stage a second source alongside the now-existing destination.
    if poll_once(root.create("tmp")).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("could not create the replacement source");
    }

    // Pass 2: destination EXISTS. QSaveFile's every-write case.
    if poll_once(root.rename("tmp", "target"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail(
            "rename onto an EXISTING destination failed — POSIX requires atomic \
             replacement; this is Qt QSaveFile's path (KConfig 'Disk full?')",
        );
    }

    let entries = match poll_once(root.enumerate_async(0, 32)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate after replacing rename failed"),
    };
    if entries.iter().any(|(n, _)| n == "tmp") {
        return TestResult::Fail("source name still present after replacing rename");
    }
    if !entries.iter().any(|(n, _)| n == "target") {
        return TestResult::Fail("destination missing after replacing rename");
    }
    // Exactly one `target` entry — a replace must not leave a duplicate
    // directory entry behind, which a naive "insert then unlink" would.
    if entries.iter().filter(|(n, _)| n == "target").count() != 1 {
        return TestResult::Fail("duplicate directory entries for the replaced name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_rename_replaces_existing_destination
);

/// Linux keeps one in-memory inode per on-disk inode (`fs/inode.c`,
/// `iget_locked`): every lookup of every name of a file — including a hard
/// link — and every `root()` returns the same inode, which is what lets the
/// inode's page cache be shared. ext2 used to build a fresh node per
/// lookup, so two names of one file were two unrelated in-memory inodes.
fn smoke_ext2_icache_one_node_per_inode() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, testing::hard_link_image(b"one inode"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let (data, link) = match (
        poll_once(root.lookup_async("data")),
        poll_once(root.lookup_async("link")),
    ) {
        (Some(Ok(data)), Some(Ok(link))) => (data, link),
        _ => return TestResult::Fail("lookup of the two names failed"),
    };
    if !TcbArc::ptr_eq(&data, &link) {
        return TestResult::Fail("two names of one inode resolved to two in-memory inodes");
    }
    let again = match poll_once(root.lookup_async("data")) {
        Some(Ok(node)) => node,
        _ => return TestResult::Fail("second lookup failed"),
    };
    if !TcbArc::ptr_eq(&data, &again) {
        return TestResult::Fail("a repeated lookup built a second in-memory inode");
    }
    let root_again = volume.root();
    if !core::ptr::eq(
        TcbArc::as_ptr(&root) as *const (),
        TcbArc::as_ptr(&root_again) as *const (),
    ) {
        return TestResult::Fail("root() built a second in-memory root inode");
    }
    // A change made through one holder is the inode every holder sees.
    if poll_once(link.set_perms(0o600)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("chmod through the hard link failed");
    }
    if data.stat().mode.perms != 0o600 {
        return TestResult::Fail("chmod through one name is invisible through the other");
    }
    // Once nothing holds it, the inode leaves the cache (Linux evict).
    drop((data, link, again));
    if volume.icache_get(testing::FILE_INO).is_some() {
        return TestResult::Fail("an unreferenced inode stayed pinned in the inode cache");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_icache_one_node_per_inode);

/// Directory reads take no lock and check afterwards that no change to the
/// directory overlapped them (`volume/dir_seq.rs`; Linux keeps them apart
/// with the directory's `i_rwsem`). A read stamp is refused while a change
/// runs and goes stale once one ran; a change to another directory leaves
/// it alone. A lookup that finds a change running waits for it on
/// `inode_update_lock`, which the change holds, then finds the name. The
/// host harness's `dirrace` scenario races real leaf splits against
/// lookups and readdir.
fn smoke_ext4_dir_read_retries_overlapped_changes() -> TestResult {
    use core::task::{Context, Poll, Waker};
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, testing::hard_link_image(b"one inode"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let dir = crate::EXT2_ROOT_INO;
    let Some(stamp) = volume.dir_read_stamp(dir) else {
        return TestResult::Fail("an idle directory must give a read stamp");
    };
    if !volume.dir_read_unchanged(dir, stamp) {
        return TestResult::Fail("a read no change overlapped must pass its check");
    }
    {
        let _other = volume.dir_change(dir + 1);
        if volume.dir_read_stamp(dir).is_none() || !volume.dir_read_unchanged(dir, stamp) {
            return TestResult::Fail(
                "a change to another directory must not fail this one's reads",
            );
        }
    }
    {
        let _change = volume.dir_change(dir);
        if volume.dir_read_stamp(dir).is_some() {
            return TestResult::Fail("no read may be stamped while its directory is changing");
        }
        if volume.dir_read_unchanged(dir, stamp) {
            return TestResult::Fail("a read a running change overlapped must fail its check");
        }
    }
    if volume.dir_read_unchanged(dir, stamp) {
        return TestResult::Fail("a read a finished change overlapped must fail its check");
    }
    if volume.dir_read_stamp(dir).is_none() {
        return TestResult::Fail("a directory must be readable once its change has ended");
    }

    let root = volume.root();
    let Some(update) = poll_once(volume.inode_update_lock.lock()) else {
        return TestResult::Fail("the idle volume's update lock was held");
    };
    let change = volume.dir_change(dir);
    let mut cx = Context::from_waker(Waker::noop());
    let mut lookup = root.lookup_async("data");
    for _ in 0..4 {
        if lookup.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail(
                "a lookup must wait for a running change on inode_update_lock",
            );
        }
    }
    drop(change);
    drop(update);
    let mut found = None;
    for _ in 0..1000 {
        if let Poll::Ready(r) = lookup.as_mut().poll(&mut cx) {
            found = Some(r);
            break;
        }
    }
    match found {
        Some(Ok(node)) if node.ino() == u64::from(testing::FILE_INO) => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("the locked lookup found the wrong inode"),
        Some(Err(_)) => TestResult::Fail("the locked lookup failed"),
        None => TestResult::Fail("the lookup never finished once the change let go of the lock"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_dir_read_retries_overlapped_changes
);

/// Runs `hook` once, before the first read that covers filesystem block
/// `block` (1 KiB blocks on 512-byte sectors) once it is set.
struct HookedRam {
    inner: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
    block: u64,
    hook: narf_lib::sync::IrqSafeSpinLock<Option<alloc::boxed::Box<dyn FnOnce() + Send>>>,
}

impl core::fmt::Debug for HookedRam {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookedRam").finish_non_exhaustive()
    }
}

impl narf_block::BlockDevice for HookedRam {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, feature: narf_block::BlockFeature) -> bool {
        self.inner.supports(feature)
    }
    async fn submit(&self, request: narf_block::BlockRequest) -> narf_block::BlockCompletion {
        let (first, end) = (request.lba, request.lba + u64::from(request.blocks));
        if request.op == narf_block::BlockOp::Read
            && first < self.block * 2 + 2
            && end > self.block * 2
        {
            let hook = self.hook.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.inner.submit(request).await
    }
    async fn flush(&self) {
        self.inner.flush().await
    }
    async fn discard(&self, range: narf_block::LbaRange) {
        self.inner.discard(range).await
    }
    async fn cancel(&self, tag: u64) -> narf_block::CancelResult {
        self.inner.cancel(tag).await
    }
}

/// A lookup reads the name, then its inode. An unlink that runs in between
/// leaves it an inode with no links, which is the race and not damage: the
/// lookup is made again and finds the name gone (Linux keeps the two apart
/// with the directory's `i_rwsem`). The same inode under a name that stays
/// is EFSCORRUPTED and recorded.
fn smoke_ext2_lookup_racing_unlink_is_not_corruption() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    // `data` names inode 40, whose slot in group 1's table (block 37) is
    // already the freed inode the racing unlink leaves.
    for unlinked in [true, false] {
        let mut image = build_ext2_image_2group();
        put_u32(&mut image, 9 * 1024 + 24, 40);
        put_u16(&mut image, 37 * 1024 + 7 * 128, 0x8000 | 0o644);
        let device = alloc::sync::Arc::new(HookedRam {
            inner: RamBlockDevice::from_image(512, image),
            block: 37,
            hook: narf_lib::sync::IrqSafeSpinLock::new(None),
        });
        let volume = match poll_once(crate::volume::Ext2Volume::mount(
            device.clone(),
            narf_lib::id::DomainId::DRIVER_0,
        )) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let racing = volume.clone();
        *device.hook.lock() = Some(alloc::boxed::Box::new(move || {
            let _change = racing.dir_change(crate::EXT2_ROOT_INO);
            if unlinked {
                // The entry's inode number goes to 0: the name is unused.
                let _ = poll_once(racing.write_byte_range(9 * 1024 + 24, &[0; 4]));
            }
        }));
        let found = poll_once(volume.root().lookup_async("data"));
        if device.hook.lock().is_some() {
            return TestResult::Fail("the lookup never read the inode");
        }
        let recorded = device.inner.snapshot()[1024 + 58] & 0x02 != 0;
        match (unlinked, found) {
            (true, Some(Err(FsError::NotFound))) if !recorded => {}
            (false, Some(Err(FsError::Corrupted))) if recorded => {}
            (true, _) => {
                return TestResult::Fail("a lookup racing an unlink was taken for corruption")
            }
            (false, _) => {
                return TestResult::Fail("a name of a deleted inode must be EFSCORRUPTED")
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_lookup_racing_unlink_is_not_corruption
);

/// `link` of a file whose last name went while it was open is ENOENT
/// (`vfs_link`), not a new name for an inode about to be released.
fn smoke_ext2_link_of_an_unlinked_inode_is_enoent() -> TestResult {
    use narf_filesystem::{FsError, FsInstance};
    let device = narf_block::ram::RamBlockDevice::from_image(512, build_ext2_image(b"x"));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    if !matches!(poll_once(root.unlink("data")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }
    let linked = poll_once(volume.dir_hardlink(crate::EXT2_ROOT_INO, b"again", file.ino() as u32));
    if linked != Some(Err(FsError::NotFound)) {
        return TestResult::Fail("an inode with no links was given a new name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_link_of_an_unlinked_inode_is_enoent
);

/// `write(2)` updates the cached page in place (Linux
/// `generic_perform_write` copies into the page-cache folio) and dirties
/// it for writeback: a read after the write is served from the same
/// page with no device read, and a sync puts the new bytes on disk.
/// ext2 used to write the device and then drop the cached copy, so every write forced the
/// next read of that page back to the disk — and a mapping of the page could
/// never have seen the write.
fn smoke_ext2_write_updates_the_cached_page_in_place() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let content: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
    let device = GatedCountingBlock::new(testing::hard_link_image(&content));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut buf = [0u8; 16];
    if !matches!(poll_once(file.read(4096, &mut buf)), Some(Ok(16))) {
        return TestResult::Fail("first read failed");
    }
    if !matches!(poll_once(file.write(4100, b"NEW!")), Some(Ok(4))) {
        return TestResult::Fail("write failed");
    }
    let reads_before = device.reads.load(Ordering::Relaxed);
    if !matches!(poll_once(file.read(4096, &mut buf)), Some(Ok(16))) {
        return TestResult::Fail("read after write failed");
    }
    if device.reads.load(Ordering::Relaxed) != reads_before {
        return TestResult::Fail("the write dropped the cached page: the next read hit the device");
    }
    if &buf[4..8] != b"NEW!" || buf[..4] != content[4096..4100] || buf[8..] != content[4104..4112] {
        return TestResult::Fail("the cached page does not hold the written bytes");
    }
    if !matches!(poll_once(file.fsync(false)), Some(Ok(()))) {
        return TestResult::Fail("fsync after write failed");
    }
    // File offset 4100 is block FILE_FIRST_BLOCK + 4, byte 4.
    let mut disk = [0u8; testing::BLOCK_SIZE];
    let block = u64::from(testing::FILE_FIRST_BLOCK) + 4;
    if !matches!(poll_once(volume.read_block(block, &mut disk)), Some(Ok(())))
        || &disk[4..8] != b"NEW!"
    {
        return TestResult::Fail("write(2) did not reach the disk after fsync");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_write_updates_the_cached_page_in_place
);

/// Truncation zeroes the rest of the new last block (Linux `ext2_setsize`
/// -> `block_truncate_page`), so growing the file again reads zeros there,
/// never the bytes that were cut off. ext2's shrink only rewrote `i_size`, so
/// a shrink followed by a grow resurrected the old tail.
fn smoke_ext2_truncate_then_extend_reads_zeros() -> TestResult {
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let content = [0x5au8; 6000];
    let device = GatedCountingBlock::new(testing::hard_link_image(&content));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut buf = [0u8; 6000];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(6000))) {
        return TestResult::Fail("initial read failed");
    }
    if poll_once(file.truncate(5000)).is_none_or(|r| r.is_err())
        || poll_once(file.truncate(6000)).is_none_or(|r| r.is_err())
    {
        return TestResult::Fail("truncate failed");
    }
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(6000))) {
        return TestResult::Fail("read after re-extension failed");
    }
    if buf[..5000].iter().any(|&b| b != 0x5a) {
        return TestResult::Fail("truncate damaged the bytes before the new EOF");
    }
    if buf[5000..].iter().any(|&b| b != 0) {
        return TestResult::Fail("re-extending a truncated file resurrected the cut-off bytes");
    }
    // Not just the cache: the block on disk was zeroed past the cut too.
    let mut disk = [0u8; testing::BLOCK_SIZE];
    let block = u64::from(testing::FILE_FIRST_BLOCK) + 4; // bytes 4096..5120
    if !matches!(poll_once(volume.read_block(block, &mut disk)), Some(Ok(())))
        || disk[..5000 - 4096].iter().any(|&b| b != 0x5a)
        || disk[5000 - 4096..].iter().any(|&b| b != 0)
    {
        return TestResult::Fail("the cut-off tail of the last block survived on disk");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_truncate_then_extend_reads_zeros
);

/// A truncate has the page that holds the new end before it changes the file, so
/// that it cannot stop half-way for want of that page.
fn smoke_ext2_truncate_reads_the_last_page_first() -> TestResult {
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll, Waker};

    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let content = [0x5au8; 6000];
    let device = GatedCountingBlock::new(testing::hard_link_image(&content));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut cx = Context::from_waker(Waker::noop());
    device.held.store(true, Ordering::Release);
    let mut truncate = file.truncate(5000);
    if truncate.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("truncate finished without the last page");
    }
    if file.stat().size != 6000 {
        return TestResult::Fail("truncate changed the size before it had the last page");
    }
    device.held.store(false, Ordering::Release);
    let done = (0..16).find_map(|_| match truncate.as_mut().poll(&mut cx) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    });
    drop(truncate);
    if !matches!(done, Some(Ok(()))) || file.stat().size != 5000 {
        return TestResult::Fail("truncate failed once the last page could be read");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_truncate_reads_the_last_page_first
);

/// Removing the last link of an inode something still holds must not free it
/// (`ext2_evict_inode` runs from `iput_final`, at the LAST reference). The
/// unlinked inode keeps its size, data and inode number until then, so an
/// open descriptor still reads it and a `MAP_SHARED` mapping still faults it
/// in. KDE's KSharedDataCache depends on exactly this: it unlinks a corrupted
/// cache while other processes have it mapped. Freeing at unlink zeroed the
/// size under plasmashell's mapping (SIGBUS on its next write) and handed the
/// inode number and blocks to the replacement file.
fn smoke_ext2_unlink_keeps_an_open_inode_until_its_last_reference() -> TestResult {
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let content = [0x5au8; 6000];
    let device = GatedCountingBlock::new(testing::hard_link_image(&content));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    // The fixture names the inode twice; drop both names.
    if !matches!(poll_once(root.unlink("data")), Some(Ok(())))
        || !matches!(poll_once(root.unlink("link")), Some(Ok(())))
    {
        return TestResult::Fail("unlink failed");
    }
    if file.stat().size != 6000 {
        return TestResult::Fail("unlinking the last name zeroed an open inode's size");
    }
    let mut buf = [0u8; 6000];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(6000)))
        || buf.iter().any(|&b| b != 0x5a)
    {
        return TestResult::Fail("an open, unlinked inode no longer reads its data");
    }
    if !matches!(poll_once(file.mmap_fault_async(4096)), Some(Ok(_))) {
        return TestResult::Fail("a mapping of an open, unlinked inode was refused");
    }
    // The inode number is still in use: a new file must get another one.
    let fresh = match poll_once(root.create("fresh")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if fresh.ino() == u64::from(testing::FILE_INO) {
        return TestResult::Fail("an open, unlinked inode number was reused");
    }
    // The last reference goes: the inode is released, so the next
    // allocation can have its number again.
    drop(file);
    let again = match poll_once(root.create("again")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create after the last reference failed"),
    };
    if again.ino() != u64::from(testing::FILE_INO) {
        return TestResult::Fail("dropping the last reference did not release the inode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_unlink_keeps_an_open_inode_until_its_last_reference
);

/// Sync must retain an open unlinked inode, then release it after close
/// without waiting for another create/write to happen on this filesystem.
fn smoke_ext2_sync_reclaims_closed_unlinked_inode() -> TestResult {
    use crate::{testing, volume::Ext2Volume};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    for filesystem_wide in [false, true] {
        let device = GatedCountingBlock::new(testing::hard_link_image(&[0x5a; 6000]));
        let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let root = volume.root();
        let file = match poll_once(root.lookup_async("data")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        if !matches!(poll_once(root.unlink("data")), Some(Ok(())))
            || !matches!(poll_once(root.unlink("link")), Some(Ok(())))
        {
            return TestResult::Fail("unlink failed");
        }
        let sync = || {
            if filesystem_wide {
                root.syncfs()
            } else {
                root.fsync(false)
            }
        };
        if !matches!(poll_once(sync()), Some(Ok(()))) {
            return TestResult::Fail("sync while open failed");
        }
        let bit = testing::FILE_INO as usize - 1;
        let allocated =
            || device.inner.snapshot()[4 * testing::BLOCK_SIZE + bit / 8] & (1 << (bit % 8)) != 0;
        let mut data = [0; 6000];
        if !allocated()
            || !matches!(poll_once(file.read(0, &mut data)), Some(Ok(6000)))
            || data != [0x5a; 6000]
        {
            return TestResult::Fail("sync reclaimed an open unlinked inode");
        }
        drop(file);
        if !matches!(poll_once(sync()), Some(Ok(()))) || allocated() {
            return TestResult::Fail("sync left a closed unlinked inode allocated");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_sync_reclaims_closed_unlinked_inode
);

/// A directory or an unrelated regular file is a valid syncfs descriptor;
/// both must reach dirty mmap folios belonging to another live inode.
fn smoke_ext2_syncfs_writes_other_inode_dirty_pages() -> TestResult {
    use crate::{testing, volume::Ext2Volume};
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    for directory in [false, true] {
        let device = GatedCountingBlock::new(testing::hard_link_image(&[0x5a; 6000]));
        let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let root = volume.root();
        let other = match poll_once(root.create("other")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("create failed"),
        };
        let file = match poll_once(root.lookup_async("data")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        // Faulting the page in does not dirty it (Linux `filemap_fault`);
        // the first store through the mapping does (`page_mkwrite`).
        let phys = match poll_once(file.mmap_fault_async(0)) {
            Some(Ok(p)) => p,
            _ => return TestResult::Fail("could not fault a mapped page"),
        };
        if !narf_filesystem::page_cache::mapped_folio_write_fault(phys) {
            narf_filesystem::page_cache::release_mapped_folio(phys);
            return TestResult::Fail("could not dirty a mapped page");
        }
        let before = device.writes.load(Ordering::Relaxed);
        let sync = || {
            if directory {
                root.syncfs()
            } else {
                other.syncfs()
            }
        };
        if !matches!(poll_once(sync()), Some(Ok(())))
            || device.writes.load(Ordering::Relaxed) <= before
        {
            return TestResult::Fail("syncfs did not write another inode's dirty page");
        }
        let after = device.writes.load(Ordering::Relaxed);
        if !matches!(poll_once(sync()), Some(Ok(())))
            || device.writes.load(Ordering::Relaxed) != after
        {
            narf_filesystem::page_cache::release_mapped_folio(phys);
            return TestResult::Fail("successful writeback left the page dirty");
        }
        narf_filesystem::page_cache::release_mapped_folio(phys);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_syncfs_writes_other_inode_dirty_pages
);

fn smoke_ext2_sync_reports_device_flush_failure() -> TestResult {
    use crate::{testing, volume::Ext2Volume};
    use core::sync::atomic::Ordering;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    let device = GatedCountingBlock::new(testing::hard_link_image(b"flush me"));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    for failed in [true, false] {
        device.fail_flush.store(failed, Ordering::Relaxed);
        let before = device.flushes.load(Ordering::Relaxed);
        for result in [
            poll_once(file.fsync(false)),
            poll_once(file.syncfs()),
            poll_once(root.fsync(false)),
            poll_once(root.syncfs()),
        ] {
            let correct = if failed {
                matches!(
                    result,
                    Some(Err(FsError::Io(narf_block::BlockError::IOError)))
                )
            } else {
                matches!(result, Some(Ok(())))
            };
            if !correct {
                return TestResult::Fail("sync did not preserve device flush outcome");
            }
        }
        if device.flushes.load(Ordering::Relaxed) != before + 4 {
            return TestResult::Fail("sync skipped a device flush");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_sync_reports_device_flush_failure
);

fn smoke_ext2_read_only_syncfs_does_not_write_mapped_pages() -> TestResult {
    use crate::{testing, volume::Ext2Volume};
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    let device = GatedCountingBlock::new(testing::hard_link_image(&[0x5a; 6000]));
    let volume = match poll_once(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("read-only mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    if !matches!(poll_once(file.mmap_fault_async(0)), Some(Ok(_))) {
        return TestResult::Fail("read-only mmap fault failed");
    }
    for result in [
        poll_once(root.fsync(false)),
        poll_once(root.syncfs()),
        poll_once(file.syncfs()),
    ] {
        if !matches!(result, Some(Ok(()))) {
            return TestResult::Fail("syncfs tried to write a read-only volume");
        }
    }
    if device.writes.load(Ordering::Relaxed) != 0 || device.flushes.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("read-only sync issued write/flush I/O");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_read_only_syncfs_does_not_write_mapped_pages
);

/// Truncating DOWN releases every block wholly past the new EOF
/// (`ext4_truncate` -> `ext4_ind_truncate` / `ext4_ext_remove_space`). NARF
/// shrank only `i_size` and kept the blocks mapped, so the next extension —
/// a write past a hole, `ftruncate` up, an extending `fallocate` — read the
/// old bytes back where Linux guarantees zeros. fstests' fsx found it within
/// 60 operations, with and without mmap.
fn smoke_ext2_truncate_down_frees_blocks_past_eof() -> TestResult {
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    const BS: u64 = testing::BLOCK_SIZE as u64;
    // Six direct blocks of data, then one byte at block 14, which needs the
    // single-indirect block.
    let content = [0x5au8; 6000];
    let device = GatedCountingBlock::new(testing::hard_link_image(&content));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    if !matches!(poll_once(file.write(14 * BS, &[0xa5])), Some(Ok(1))) {
        return TestResult::Fail("write through the single-indirect block failed");
    }
    let before = file.stat().blocks;
    // Keep blocks 0 and 1 (1500 bytes ends inside block 1).
    if poll_once(file.truncate(1500)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("truncate down failed");
    }
    // Released: direct blocks 2..=5, block 14 and the indirect block.
    let sectors = BS / 512;
    if file.stat().blocks + 6 * sectors != before {
        return TestResult::Fail("truncate down did not release the blocks past EOF");
    }
    if poll_once(file.truncate(15 * BS)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("re-extending truncate failed");
    }
    let mut buf = alloc::vec![0u8; 15 * BS as usize];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == buf.len()) {
        return TestResult::Fail("read after re-extension failed");
    }
    if buf[..1500].iter().any(|&b| b != 0x5a) {
        return TestResult::Fail("truncate damaged the bytes before the new EOF");
    }
    if buf[1500..].iter().any(|&b| b != 0) {
        return TestResult::Fail("re-extension read back bytes from before the truncate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_truncate_down_frees_blocks_past_eof
);

/// The extent-tree half of [`smoke_ext2_truncate_down_frees_blocks_past_eof`]
/// (`ext4_ext_remove_space(inode, first, EXT_MAX_BLOCKS - 1)`): extents past
/// the cut are freed, one straddling it is trimmed, and a tree that grew a
/// leaf block keeps working after the cut.
fn smoke_ext4_extent_truncate_down_frees_blocks_past_eof() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    const BS: u64 = 1024;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // Blocks 0, 2, 4, ..., 14 written, the rest holes: eight one-block
    // extents, more than the in-inode root holds, so the tree gains a leaf.
    for i in 0..8u64 {
        if !matches!(
            poll_once(file.write(2 * i * BS, &[0xa0 + i as u8; 3])),
            Some(Ok(3))
        ) {
            return TestResult::Fail("seeding the extents failed");
        }
    }
    // A three-block extent at 16..=18 that the cut will split.
    if !matches!(
        poll_once(file.write(16 * BS, &[0xee; 3 * BS as usize])),
        Some(Ok(_))
    ) {
        return TestResult::Fail("seeding the straddling extent failed");
    }
    let before = file.stat().blocks;
    // Keep through block 16, into which the new EOF falls.
    let cut = 16 * BS + 10;
    if poll_once(file.truncate(cut)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("truncate down failed");
    }
    // Released: blocks 17 and 18 of the straddling extent.
    if file.stat().blocks + 2 * (BS / 512) != before {
        return TestResult::Fail("truncate down did not trim the straddling extent");
    }
    // Then cut into the middle of the one-block extents: 8, 10, 12, 14 and
    // what is left of the straddling extent (16) go — seven blocks in all.
    if poll_once(file.truncate(7 * BS)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("second truncate down failed");
    }
    if file.stat().blocks + 7 * (BS / 512) != before {
        return TestResult::Fail("truncate down did not free the extents past EOF");
    }
    if poll_once(file.truncate(20 * BS)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("re-extending truncate failed");
    }
    let mut buf = alloc::vec![0u8; 20 * BS as usize];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == buf.len()) {
        return TestResult::Fail("read after re-extension failed");
    }
    for i in 0..4u64 {
        let at = (2 * i * BS) as usize;
        if buf[at..at + 3] != [0xa0 + i as u8; 3] {
            return TestResult::Fail("truncate damaged an extent before the new EOF");
        }
    }
    if buf[7 * BS as usize..].iter().any(|&b| b != 0) {
        return TestResult::Fail("re-extension read back bytes from before the truncate");
    }
    // The trimmed tree still grows.
    if !matches!(poll_once(file.write(9 * BS, b"new")), Some(Ok(3))) {
        return TestResult::Fail("writing into the trimmed tree failed");
    }
    let mut back = [0u8; 3];
    if !matches!(poll_once(file.read(9 * BS, &mut back)), Some(Ok(3))) || &back != b"new" {
        return TestResult::Fail("data written into the trimmed tree did not read back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_truncate_down_frees_blocks_past_eof
);

/// `bmap` (FIBMAP) on a preallocated extent file: every block maps, to
/// distinct device blocks; a smaller unit maps inside the block; a larger
/// unit agrees with the blocks it spans when it maps at all; a block past
/// the allocation is a hole (0); a unit that does not tile the block size
/// is refused.
fn smoke_ext4_bmap_maps_preallocated_blocks() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    const BS: u64 = 1024;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if !matches!(poll_once(file.fallocate(0, 0, 8 * BS)), Some(Ok(()))) {
        return TestResult::Fail("fallocate failed");
    }
    let mut phys = alloc::vec::Vec::new();
    for block in 0..8 {
        match poll_once(file.bmap(block, BS as u32)) {
            Some(Ok(p)) if p != 0 => phys.push(p),
            _ => return TestResult::Fail("a preallocated block did not map"),
        }
    }
    let mut sorted = phys.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != phys.len() {
        return TestResult::Fail("two file blocks mapped to one device block");
    }
    if poll_once(file.bmap(3, 512)) != Some(Ok(phys[1] * 2 + 1)) {
        return TestResult::Fail("a sub-block unit did not map inside its block");
    }
    match poll_once(file.bmap(1, 4096)) {
        Some(Ok(0)) => {}
        Some(Ok(p)) if p * 4 == phys[4] && (1..4).all(|k| phys[4 + k] == phys[4] + k as u64) => {}
        _ => return TestResult::Fail("a multi-block unit disagreed with its blocks"),
    }
    if poll_once(file.bmap(64, BS as u32)) != Some(Ok(0)) {
        return TestResult::Fail("a block past the allocation was not a hole");
    }
    if poll_once(file.bmap(0, 1536)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("a unit that does not tile the block size was accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_bmap_maps_preallocated_blocks);

/// `fallocate` mode 0 and `FALLOC_FL_KEEP_SIZE` on an extent-mapped file
/// (`ext4_do_fallocate`): holes become unwritten extents — real blocks, so a
/// later write cannot hit ENOSPC, but reading back as zeros. Mode 0 moves
/// `i_size` to cover the range; KEEP_SIZE allocates past EOF and leaves it.
/// NARF had no ext4 `fallocate`: the syscall layer only raised the size,
/// so `posix_fallocate`'s promise of space was empty and KEEP_SIZE was
/// EOPNOTSUPP. A block-mapped file is EOPNOTSUPP on Linux too.
fn smoke_ext4_fallocate_preallocates_unwritten_extents() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    const BS: u64 = 1024;
    const KEEP_SIZE: u32 = 0x01;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let sectors = BS / 512;
    let before = file.stat().blocks;
    // Mode 0 over blocks 0..8: block 0 is mapped already, 1..=7 are holes.
    if !matches!(poll_once(file.fallocate(0, 0, 8 * BS)), Some(Ok(()))) {
        return TestResult::Fail("fallocate mode 0 failed");
    }
    if file.stat().size != 8 * BS {
        return TestResult::Fail("fallocate mode 0 did not extend i_size");
    }
    if file.stat().blocks != before + 7 * sectors {
        return TestResult::Fail("fallocate mode 0 did not allocate the holes");
    }
    let mut buf = alloc::vec![0xffu8; 8 * BS as usize];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == buf.len()) {
        return TestResult::Fail("read of the preallocated range failed");
    }
    if buf[0] != b'x' || buf[1..].iter().any(|&b| b != 0) {
        return TestResult::Fail("preallocated blocks did not read back as zeros");
    }
    // KEEP_SIZE past EOF: blocks 8..12 allocated, size unchanged.
    if !matches!(
        poll_once(file.fallocate(KEEP_SIZE, 8 * BS, 4 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("fallocate KEEP_SIZE failed");
    }
    if file.stat().size != 8 * BS {
        return TestResult::Fail("fallocate KEEP_SIZE moved i_size");
    }
    if file.stat().blocks != before + 11 * sectors {
        return TestResult::Fail("fallocate KEEP_SIZE did not allocate past EOF");
    }
    // A write into the preallocated range lands; its neighbours stay zero.
    if !matches!(poll_once(file.write(3 * BS + 5, b"mid")), Some(Ok(3))) {
        return TestResult::Fail("write into a preallocated block failed");
    }
    if file.stat().blocks != before + 11 * sectors {
        return TestResult::Fail("writing into preallocated space allocated again");
    }
    let mut blk = [0xffu8; BS as usize];
    if !matches!(poll_once(file.read(3 * BS, &mut blk)), Some(Ok(_)))
        || &blk[5..8] != b"mid"
        || blk[..5].iter().chain(&blk[8..]).any(|&b| b != 0)
    {
        return TestResult::Fail("a write into preallocated space read back wrong");
    }
    // Truncating down releases the preallocation past the new EOF as well.
    if poll_once(file.truncate(2 * BS)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("truncate down failed");
    }
    if file.stat().blocks != before + sectors {
        return TestResult::Fail("truncate down kept preallocated blocks past EOF");
    }
    // A block-mapped file: -EOPNOTSUPP (`ext4_do_fallocate`).
    let content = [0x5au8; 100];
    let device = GatedCountingBlock::new(crate::testing::hard_link_image(&content));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("block-map mount failed"),
    };
    use narf_filesystem::FsInstance;
    let mapped = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("block-map lookup failed"),
    };
    match poll_once(mapped.fallocate(0, 0, 4 * BS)) {
        Some(Err(FsError::Unsupported)) if mapped.stat().size == 100 => TestResult::Pass,
        _ => TestResult::Fail(
            "fallocate on a block-mapped file must be Unsupported and change nothing",
        ),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_fallocate_preallocates_unwritten_extents
);

/// `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` (`ext4_punch_hole`): the
/// range reads back as zeros, whole blocks inside it are released, the
/// partial blocks at its edges are zeroed in place, and `i_size` never
/// moves. A hole strictly inside one extent splits it — with the in-inode
/// root already full, that grows the tree. NARF answered EOPNOTSUPP.
fn smoke_ext4_punch_hole_releases_and_zeroes() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    const BS: u64 = 1024;
    const PUNCH: u32 = 0x02 | 0x01;
    let sectors = BS / 512;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // One ten-block extent of 0x77.
    if !matches!(
        poll_once(file.write(0, &[0x77; 10 * BS as usize])),
        Some(Ok(_))
    ) {
        return TestResult::Fail("seeding the file failed");
    }
    let before = file.stat().blocks;
    // Whole blocks 3, 4, 5 and 6 go; [2K+100, 3K) and [7K, 7K+50) are
    // zeroed in place.
    let (lo, hi) = (2 * BS + 100, 7 * BS + 50);
    if !matches!(poll_once(file.fallocate(PUNCH, lo, hi - lo)), Some(Ok(()))) {
        return TestResult::Fail("punch hole failed");
    }
    if file.stat().size != 10 * BS {
        return TestResult::Fail("punch hole moved i_size");
    }
    if file.stat().blocks + 4 * sectors != before {
        return TestResult::Fail("punch hole did not release the whole blocks inside it");
    }
    let mut buf = alloc::vec![0u8; 10 * BS as usize];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == buf.len()) {
        return TestResult::Fail("read after punch failed");
    }
    let (lo, hi) = (lo as usize, hi as usize);
    if buf[..lo].iter().chain(&buf[hi..]).any(|&b| b != 0x77) {
        return TestResult::Fail("punch hole damaged bytes outside the hole");
    }
    if buf[lo..hi].iter().any(|&b| b != 0) {
        return TestResult::Fail("the punched range did not read back as zeros");
    }
    // A hole inside one block only zeroes.
    if !matches!(
        poll_once(file.fallocate(PUNCH, 8 * BS + 10, 10)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("sub-block punch failed");
    }
    let mut blk = [0u8; BS as usize];
    if !matches!(poll_once(file.read(8 * BS, &mut blk)), Some(Ok(_)))
        || blk[10..20].iter().any(|&b| b != 0)
        || blk[..10].iter().chain(&blk[20..]).any(|&b| b != 0x77)
        || file.stat().blocks + 4 * sectors != before
    {
        return TestResult::Fail("a sub-block punch did not zero exactly its bytes");
    }
    // At or past EOF: a no-op.
    if !matches!(poll_once(file.fallocate(PUNCH, 10 * BS, BS)), Some(Ok(())))
        || file.stat().size != 10 * BS
    {
        return TestResult::Fail("a punch past EOF was not a no-op");
    }
    // The hole is writable again.
    if !matches!(poll_once(file.write(4 * BS, b"back")), Some(Ok(4))) {
        return TestResult::Fail("writing into the punched hole failed");
    }
    let mut back = [0u8; 4];
    if !matches!(poll_once(file.read(4 * BS, &mut back)), Some(Ok(4))) || &back != b"back" {
        return TestResult::Fail("data written into the punched hole did not read back");
    }

    // Four extents fill the in-inode root; splitting one needs a fifth.
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    for start in [0u64, 4, 8, 12] {
        if !matches!(
            poll_once(file.write(start * BS, &[0x66; 3 * BS as usize])),
            Some(Ok(_))
        ) {
            return TestResult::Fail("seeding four extents failed");
        }
    }
    if !matches!(poll_once(file.fallocate(PUNCH, 5 * BS, BS)), Some(Ok(()))) {
        return TestResult::Fail("punch that splits an extent in a full root failed");
    }
    let mut buf = alloc::vec![0u8; 15 * BS as usize];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == buf.len()) {
        return TestResult::Fail("read after the splitting punch failed");
    }
    for blk in 0..15u64 {
        let want = if blk % 4 == 3 || blk == 5 { 0 } else { 0x66 };
        let at = (blk * BS) as usize;
        if buf[at..at + BS as usize].iter().any(|&b| b != want) {
            return TestResult::Fail("the splitting punch left the wrong blocks");
        }
    }

    // Block-mapped: direct blocks and the single-indirect tree both punch.
    use narf_filesystem::FsInstance;
    let content = [0x5au8; 6000];
    let device = GatedCountingBlock::new(crate::testing::hard_link_image(&content));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("block-map mount failed"),
    };
    let mapped = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("block-map lookup failed"),
    };
    if !matches!(poll_once(mapped.write(14 * BS, &[0xa5])), Some(Ok(1))) {
        return TestResult::Fail("write through the single-indirect block failed");
    }
    let before = mapped.stat().blocks;
    // Blocks 1..=5, block 14 and the emptied indirect block go.
    if !matches!(
        poll_once(mapped.fallocate(PUNCH, BS, 20 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("block-map punch failed");
    }
    if mapped.stat().blocks + 7 * sectors != before || mapped.stat().size != 14 * BS + 1 {
        return TestResult::Fail("block-map punch released the wrong blocks or moved i_size");
    }
    let mut buf = alloc::vec![0u8; 14 * BS as usize + 1];
    if !matches!(poll_once(mapped.read(0, &mut buf)), Some(Ok(n)) if n == buf.len())
        || buf[..BS as usize].iter().any(|&b| b != 0x5a)
        || buf[BS as usize..].iter().any(|&b| b != 0)
    {
        return TestResult::Fail("block-map punch did not read back as zeros");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_punch_hole_releases_and_zeroes);

/// `FALLOC_FL_ZERO_RANGE` (`ext4_zero_range`): the range reads back as
/// zeros but stays allocated — written blocks go unwritten, holes are
/// preallocated, partial edges are zeroed in place — and without KEEP_SIZE
/// `i_size` grows to cover it. Block-mapped inodes are EOPNOTSUPP, as on
/// Linux. NARF answered EOPNOTSUPP for every file.
fn smoke_ext4_zero_range_zeroes_and_keeps_allocation() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    const BS: u64 = 1024;
    const KEEP_SIZE: u32 = 0x01;
    const ZERO_RANGE: u32 = 0x10;
    let sectors = BS / 512;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // Start empty, so the seed is one contiguous extent and the root has
    // room for the splits below without growing the tree.
    if poll_once(file.truncate(0)).is_none_or(|r| r.is_err())
        || !matches!(
            poll_once(file.write(0, &[0x77; 10 * BS as usize])),
            Some(Ok(_))
        )
    {
        return TestResult::Fail("seeding the file failed");
    }
    let before = file.stat().blocks;
    let (lo, hi) = (2 * BS + 100, 7 * BS + 50);
    if !matches!(
        poll_once(file.fallocate(ZERO_RANGE, lo, hi - lo)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("zero range failed");
    }
    if file.stat().blocks != before || file.stat().size != 10 * BS {
        return TestResult::Fail("zero range inside the file changed its allocation or size");
    }
    let mut buf = alloc::vec![0u8; 10 * BS as usize];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == buf.len()) {
        return TestResult::Fail("read after zero range failed");
    }
    let (l, h) = (lo as usize, hi as usize);
    if buf[..l].iter().chain(&buf[h..]).any(|&b| b != 0x77) || buf[l..h].iter().any(|&b| b != 0) {
        return TestResult::Fail("zero range zeroed the wrong bytes");
    }
    // Without KEEP_SIZE past EOF: blocks 10 and 11 are allocated, i_size grows.
    if !matches!(
        poll_once(file.fallocate(ZERO_RANGE, 9 * BS, 3 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("extending zero range failed");
    }
    // Two data blocks (10 and 11); the tree may also grow a block, which
    // `i_blocks` counts too — where the allocator puts them decides that.
    if file.stat().size != 12 * BS || file.stat().blocks < before + 2 * sectors {
        return TestResult::Fail("extending zero range did not allocate and grow i_size");
    }
    // With KEEP_SIZE past EOF: allocated, size unchanged.
    let grown = file.stat().blocks;
    if !matches!(
        poll_once(file.fallocate(ZERO_RANGE | KEEP_SIZE, 12 * BS, 2 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("KEEP_SIZE zero range failed");
    }
    if file.stat().size != 12 * BS || file.stat().blocks < grown + 2 * sectors {
        return TestResult::Fail("KEEP_SIZE zero range moved i_size or did not allocate");
    }
    // Past the largest file size: EFBIG, also where i_size would stay.
    for mode in [ZERO_RANGE, ZERO_RANGE | KEEP_SIZE, 0, KEEP_SIZE] {
        if !matches!(
            poll_once(file.fallocate(mode, 0xFFFF_FFFE * BS, BS)),
            Some(Err(narf_filesystem::FsError::FileTooLarge))
        ) {
            return TestResult::Fail("fallocate past the largest file size must be EFBIG");
        }
    }
    let mut tail = alloc::vec![0xffu8; 3 * BS as usize];
    if !matches!(poll_once(file.read(9 * BS, &mut tail)), Some(Ok(n)) if n == tail.len())
        || tail.iter().any(|&b| b != 0)
    {
        return TestResult::Fail("the zeroed range past the old EOF did not read as zeros");
    }
    // The converted range takes writes again.
    if !matches!(poll_once(file.write(4 * BS + 1, b"zz")), Some(Ok(2))) {
        return TestResult::Fail("writing into the zeroed range failed");
    }
    let mut blk = [0xffu8; BS as usize];
    if !matches!(poll_once(file.read(4 * BS, &mut blk)), Some(Ok(_)))
        || &blk[1..3] != b"zz"
        || blk[..1].iter().chain(&blk[3..]).any(|&b| b != 0)
    {
        return TestResult::Fail("a write into the zeroed range read back wrong");
    }
    // Block-mapped: EOPNOTSUPP, nothing changed.
    use narf_filesystem::FsInstance;
    let content = [0x5au8; 3000];
    let device = GatedCountingBlock::new(crate::testing::hard_link_image(&content));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("block-map mount failed"),
    };
    let mapped = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("block-map lookup failed"),
    };
    let mut check = [0u8; 3000];
    match poll_once(mapped.fallocate(ZERO_RANGE, 0, 2000)) {
        Some(Err(FsError::Unsupported))
            if matches!(poll_once(mapped.read(0, &mut check)), Some(Ok(3000)))
                && check.iter().all(|&b| b == 0x5a) =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail(
            "zero range on a block-mapped file must be Unsupported and change nothing",
        ),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_zero_range_zeroes_and_keeps_allocation
);

/// `FALLOC_FL_COLLAPSE_RANGE` and `FALLOC_FL_INSERT_RANGE`
/// (`ext4_collapse_range` / `ext4_insert_range`): remove whole blocks and
/// pull the rest of the file down, or open a hole and push the rest up,
/// moving `i_size` by the same amount. Extent-mapped inodes only, block
/// aligned, and a collapse may not reach EOF nor an insert start at it.
/// NARF answered EOPNOTSUPP.
fn smoke_ext4_collapse_and_insert_range_shift_the_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    const BS: u64 = 1024;
    const COLLAPSE: u32 = 0x08;
    const INSERT: u32 = 0x20;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // Block i holds 0x10 + i throughout.
    let mut seed = alloc::vec![0u8; 10 * BS as usize];
    for (i, chunk) in seed.chunks_mut(BS as usize).enumerate() {
        chunk.fill(0x10 + i as u8);
    }
    if poll_once(file.truncate(0)).is_none_or(|r| r.is_err())
        || !matches!(poll_once(file.write(0, &seed)), Some(Ok(_)))
    {
        return TestResult::Fail("seeding the file failed");
    }
    let blocks_of =
        |file: &TcbArc<dyn narf_filesystem::FileOps>, n: u64| -> Option<alloc::vec::Vec<u8>> {
            let mut buf = alloc::vec![0u8; (n * BS) as usize];
            match poll_once(file.read(0, &mut buf)) {
                Some(Ok(got)) if got == buf.len() => Some(
                    buf.chunks(BS as usize)
                        .map(|c| {
                            if c.iter().all(|&b| b == c[0]) {
                                c[0]
                            } else {
                                0xff
                            }
                        })
                        .collect(),
                ),
                _ => None,
            }
        };
    let before = file.stat().blocks;
    // Unaligned, and reaching EOF: EINVAL.
    if !matches!(
        poll_once(file.fallocate(COLLAPSE, 100, BS)),
        Some(Err(FsError::InvalidData))
    ) || !matches!(
        poll_once(file.fallocate(COLLAPSE, 8 * BS, 2 * BS)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("an unaligned or EOF-reaching collapse was not EINVAL");
    }
    // Collapse blocks 2..5.
    if !matches!(
        poll_once(file.fallocate(COLLAPSE, 2 * BS, 3 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("collapse range failed");
    }
    if file.stat().size != 7 * BS || file.stat().blocks + 3 * (BS / 512) != before {
        return TestResult::Fail("collapse range did not shrink i_size and release the blocks");
    }
    if blocks_of(&file, 7).as_deref() != Some(&[0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19][..]) {
        return TestResult::Fail("collapse range did not pull the tail down");
    }
    // At or past EOF, and unaligned: EINVAL.
    if !matches!(
        poll_once(file.fallocate(INSERT, 7 * BS, BS)),
        Some(Err(FsError::InvalidData))
    ) || !matches!(
        poll_once(file.fallocate(INSERT, BS, 100)),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("an insert at EOF or unaligned was not EINVAL");
    }
    // Insert two blocks at 3, inside the extent now mapping 2..7: it splits.
    if !matches!(
        poll_once(file.fallocate(INSERT, 3 * BS, 2 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("insert range failed");
    }
    if file.stat().size != 9 * BS || file.stat().blocks + 3 * (BS / 512) != before {
        return TestResult::Fail("insert range did not grow i_size by a hole");
    }
    if blocks_of(&file, 9).as_deref() != Some(&[0x10, 0x11, 0x15, 0, 0, 0x16, 0x17, 0x18, 0x19][..])
    {
        return TestResult::Fail("insert range did not push the tail up behind a hole");
    }
    // The inserted hole takes writes.
    if !matches!(
        poll_once(file.write(4 * BS, &[0x44; BS as usize])),
        Some(Ok(_))
    ) || blocks_of(&file, 9).as_deref()
        != Some(&[0x10, 0x11, 0x15, 0, 0x44, 0x16, 0x17, 0x18, 0x19][..])
    {
        return TestResult::Fail("writing into the inserted hole went wrong");
    }
    // Block-mapped: EOPNOTSUPP for both.
    use narf_filesystem::FsInstance;
    let content = [0x5au8; 4 * BS as usize];
    let device = GatedCountingBlock::new(crate::testing::hard_link_image(&content));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("block-map mount failed"),
    };
    let mapped = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("block-map lookup failed"),
    };
    if !matches!(
        poll_once(mapped.fallocate(COLLAPSE, BS, BS)),
        Some(Err(FsError::Unsupported))
    ) || !matches!(
        poll_once(mapped.fallocate(INSERT, BS, BS)),
        Some(Err(FsError::Unsupported))
    ) || mapped.stat().size != 4 * BS
    {
        return TestResult::Fail("collapse/insert on a block-mapped file must be Unsupported");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_collapse_and_insert_range_shift_the_file
);

/// ext4 sets `FOP_DONTCACHE`, so `RWF_DONTCACHE` I/O is honoured: after the
/// transfer the range is written back and its clean pages leave the cache
/// (dropbehind). The next read therefore goes to the device — and finds the
/// written bytes there. NARF refused the flag with EOPNOTSUPP everywhere.
fn smoke_ext2_dontcache_drop_behind_writes_back_and_drops() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::testing;
    use crate::volume::Ext2Volume;

    let content = [0x5au8; 6000];
    let device = GatedCountingBlock::new(testing::hard_link_image(&content));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("data")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    if !file.supports_dontcache() {
        return TestResult::Fail("ext2/ext4 files must honour RWF_DONTCACHE");
    }
    let mut buf = [0u8; 6000];
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(6000)))
        || !matches!(poll_once(file.write(100, b"new")), Some(Ok(3)))
    {
        return TestResult::Fail("warming the cache failed");
    }
    // Served from the cache: no device reads.
    let reads = device.reads.load(Ordering::Relaxed);
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(6000)))
        || device.reads.load(Ordering::Relaxed) != reads
    {
        return TestResult::Fail("a warm read went to the device");
    }
    if !matches!(poll_once(file.drop_behind(0, 6000)), Some(Ok(()))) {
        return TestResult::Fail("drop_behind failed");
    }
    // The pages are gone: the read goes to the device, and the write made
    // it there first.
    buf.fill(0);
    if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(6000))) {
        return TestResult::Fail("read after dropbehind failed");
    }
    if device.reads.load(Ordering::Relaxed) == reads {
        return TestResult::Fail("dropbehind left the pages cached");
    }
    if &buf[100..103] != b"new" || buf[..100].iter().chain(&buf[103..]).any(|&b| b != 0x5a) {
        return TestResult::Fail("dropbehind dropped a page before writing it back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_dontcache_drop_behind_writes_back_and_drops
);

/// `ext4_new_inode`: on a volume with the extents feature a new regular file
/// gets `EXT4_EXTENTS_FL` and an empty extent root (`ext4_ext_tree_init`).
/// NARF created every file block-mapped, so files it made could never use
/// the extent-only fallocate modes (preallocation, zero/collapse/insert
/// range) — fstests' fsx, which tests on a file it creates, disabled them
/// all. On a plain ext2 volume a new file stays block-mapped.
fn smoke_ext4_new_files_are_extent_mapped() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    const BS: u64 = 1024;
    const KEEP_SIZE: u32 = 0x01;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (volume, _file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let root = volume.root();
    let fresh = match poll_once(root.create("fresh")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create on the ext4 volume failed"),
    };
    if !matches!(
        poll_once(fresh.fallocate(KEEP_SIZE, 0, 4 * BS)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("a file created on ext4 is not extent-mapped");
    }
    let payload = [0xc3u8; 3 * BS as usize];
    let mut back = [0u8; 3 * BS as usize];
    if !matches!(poll_once(fresh.write(BS, &payload)), Some(Ok(_)))
        || !matches!(poll_once(fresh.read(BS, &mut back)), Some(Ok(n)) if n == back.len())
        || back != payload
    {
        return TestResult::Fail("data did not round-trip through a new extent-mapped file");
    }
    // Plain ext2: no extents feature, so the new file stays block-mapped.
    let content = [0x5au8; 100];
    let device = GatedCountingBlock::new(crate::testing::hard_link_image(&content));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device,
        narf_lib::id::DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("ext2 mount failed"),
    };
    let plain = match poll_once(volume.root().create("plain")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create on the ext2 volume failed"),
    };
    match poll_once(plain.fallocate(KEEP_SIZE, 0, 4 * BS)) {
        Some(Err(FsError::Unsupported)) => TestResult::Pass,
        _ => TestResult::Fail("a file created on plain ext2 must stay block-mapped"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_new_files_are_extent_mapped);

/// `ext4_new_inode` gives new directories and slow symlinks an extent tree
/// too; a fast symlink keeps its target inline. And an extent-mapped slow
/// symlink — every link target over 60 bytes on a Linux-made ext4 volume —
/// is read through the mapping: `i_block[0]` holds the extent header, not a
/// block number. NARF made directories and slow symlinks block-mapped, and
/// read a slow symlink's `i_block[0]` as a pointer.
fn smoke_ext4_new_dirs_and_slow_symlinks_are_extent_mapped() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (volume, _file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let root = volume.root();
    let extent_mapped = |ino: u64| -> Option<bool> {
        poll_once(volume.read_inode(ino as u32))
            .and_then(|r| r.ok())
            .map(|inode| inode.uses_extents())
    };
    // A directory, grown past its first block by long names.
    let dir = match poll_once(root.mkdir("d")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let dir_ino = match poll_once(root.lookup_async("d")) {
        Some(Ok(node)) => node.ino(),
        _ => return TestResult::Fail("lookup of the new directory failed"),
    };
    if extent_mapped(dir_ino) != Some(true) {
        return TestResult::Fail("a directory created on ext4 is not extent-mapped");
    }
    let name = |i: u8| -> alloc::string::String {
        let mut n = alloc::string::String::from("entry-");
        n.push((b'a' + i) as char);
        while n.len() < 200 {
            n.push('z');
        }
        n
    };
    for i in 0..8 {
        if !matches!(poll_once(dir.create(&name(i))), Some(Ok(_))) {
            return TestResult::Fail("creating an entry in the new directory failed");
        }
    }
    for i in 0..8 {
        if !matches!(poll_once(dir.lookup_async(&name(i))), Some(Ok(_))) {
            return TestResult::Fail("an entry of the grown directory is missing");
        }
    }
    // A slow symlink: extent-mapped, and its target reads back.
    let mut long = alloc::string::String::from("/usr/lib/");
    while long.len() < 100 {
        long.push('t');
    }
    let slow = match poll_once(root.symlink("slow", &long)) {
        Some(Ok(l)) => l,
        _ => return TestResult::Fail("slow symlink creation failed"),
    };
    if extent_mapped(slow.ino()) != Some(true) {
        return TestResult::Fail("a slow symlink created on ext4 is not extent-mapped");
    }
    let mut buf = [0u8; 128];
    match poll_once(slow.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == long.as_bytes() => {}
        _ => return TestResult::Fail("an extent-mapped slow symlink did not read back its target"),
    }
    // A fast symlink stays inline.
    let fast = match poll_once(root.symlink("fast", "/bin/busybox")) {
        Some(Ok(l)) => l,
        _ => return TestResult::Fail("fast symlink creation failed"),
    };
    if extent_mapped(fast.ino()) != Some(false) {
        return TestResult::Fail("a fast symlink must keep its target inline");
    }
    match poll_once(fast.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"/bin/busybox" => TestResult::Pass,
        _ => TestResult::Fail("a fast symlink did not read back its target"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_new_dirs_and_slow_symlinks_are_extent_mapped
);

/// `i_size` is 64 bits: `i_size_lo` at byte 4 and `i_size_high` at byte 108
/// (`ext4_isize`). The driver kept 32, so a file Linux grew past 4 GiB read
/// back with its size wrapped, a write ending past 4 GiB stored a wrapped
/// size, and truncate/fallocate past 4 GiB were EINVAL. Writing a size past
/// 2 GiB turns RO_COMPAT_LARGE_FILE on (`ext4_update_inode`), and
/// `s_maxbytes` — not 4 GiB — is the limit, answered EFBIG.
fn smoke_ext4_file_size_is_64_bit() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;

    use crate::inode::Inode;
    const GIB: u64 = 1 << 30;

    // The codec: both halves, and a shrink clears a stale high half.
    let mut raw = alloc::vec![0u8; 128];
    let mut inode = Inode::new_regular(0o644);
    inode.size = 5 * GIB + 123;
    inode.encode_into(&mut raw);
    if Inode::parse(&raw).map(|i| i.size) != Some(5 * GIB + 123) {
        return TestResult::Fail("a size past 4 GiB did not round-trip through i_size_high");
    }
    inode.size = 77;
    inode.encode_into(&mut raw);
    if Inode::parse(&raw).map(|i| i.size) != Some(77) {
        return TestResult::Fail("shrinking below 4 GiB left a stale i_size_high");
    }

    // A volume: grow sparsely past 4 GiB, write there, and remount.
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"x"));
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if poll_once(file.truncate(6 * GIB)).is_none_or(|r| r.is_err()) || file.stat().size != 6 * GIB {
        return TestResult::Fail("truncate to 6 GiB failed");
    }
    if !matches!(poll_once(file.write(5 * GIB, b"far")), Some(Ok(3))) {
        return TestResult::Fail("a write at 5 GiB failed");
    }
    let mut back = [0u8; 3];
    if !matches!(poll_once(file.read(5 * GIB, &mut back)), Some(Ok(3))) || &back != b"far" {
        return TestResult::Fail("the byte written at 5 GiB did not read back");
    }
    // `s_maxbytes`: past it is EFBIG, for a size change and for a write.
    let max = volume.max_file_size();
    if !matches!(
        poll_once(file.truncate(max + 1)),
        Some(Err(FsError::FileTooLarge))
    ) {
        return TestResult::Fail("truncate past s_maxbytes must be EFBIG");
    }
    if !matches!(
        poll_once(file.write(max, b"x")),
        Some(Err(FsError::FileTooLarge))
    ) {
        return TestResult::Fail("a write at s_maxbytes must be EFBIG");
    }
    // Unmount syncs: the allocating write at 5 GiB deferred its inode.
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync before remount failed");
    }
    drop(file);
    drop(volume);
    let (volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("the volume did not remount"),
    };
    if file.stat().size != 6 * GIB {
        return TestResult::Fail("a size past 4 GiB did not survive a remount");
    }
    if !matches!(poll_once(file.read(5 * GIB, &mut back)), Some(Ok(3))) || &back != b"far" {
        return TestResult::Fail("the byte at 5 GiB did not survive a remount");
    }
    let mut sb = [0u8; 4];
    if poll_once(volume.read_byte_range(1024 + 100, &mut sb)).is_none_or(|r| r.is_err())
        || u32::from_le_bytes(sb) & crate::superblock::ro_compat::LARGE_FILE == 0
    {
        return TestResult::Fail("a file past 2 GiB did not turn RO_COMPAT_LARGE_FILE on");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_file_size_is_64_bit);

/// ext4 keeps sub-second timestamps in a large inode's `i_*time_extra`
/// words (`ext4_decode_extra_time`: low 2 bits widen the seconds, upper 30
/// are nanoseconds). fontconfig validates its system caches against a font
/// directory's exact `st_mtim`; reporting the seconds alone (or zero) made
/// every cache look stale. The extra word must also survive a write-back
/// of an unchanged timestamp and be dropped when NARF rewrites the seconds.
fn smoke_ext2_extra_timestamps_round_trip() -> TestResult {
    use crate::inode::Inode;
    const MTIME: u32 = 1_700_000_000;
    const NSEC: u32 = 123_456_789;
    let mut buf = alloc::vec![0u8; 256];
    put_u16(&mut buf, 0, 0x4000 | 0o755); // S_IFDIR
    put_u32(&mut buf, 8, MTIME); // i_atime
    put_u32(&mut buf, 12, MTIME); // i_ctime
    put_u32(&mut buf, 16, MTIME); // i_mtime
    put_u16(&mut buf, 128, 32); // i_extra_isize: covers 132..160
    put_u32(&mut buf, 136, NSEC << 2); // i_mtime_extra, epoch 0
    put_u32(&mut buf, 140, (7 << 2) | 1); // i_atime_extra: 7 ns, epoch 1
    let Some(mut inode) = Inode::parse(&buf) else {
        return TestResult::Fail("256-byte inode did not parse");
    };
    let want = narf_filesystem::wall_ns(MTIME.into(), NSEC);
    if inode.mtime_ns() != want {
        return TestResult::Fail("i_mtime_extra nanoseconds were not decoded");
    }
    if inode.atime_ns() != narf_filesystem::wall_ns(i64::from(MTIME) + (1 << 32), 7) {
        return TestResult::Fail("i_atime_extra epoch bits were not applied");
    }
    if inode.ctime_ns() != narf_filesystem::wall_ns(MTIME.into(), 0) {
        return TestResult::Fail("a zero i_ctime_extra did not decode as whole seconds");
    }
    // Unchanged seconds: the extra word is written back as-is.
    let mut out = buf.clone();
    put_u32(&mut out, 136, 0);
    inode.encode_into(&mut out);
    if u32::from_le_bytes([out[136], out[137], out[138], out[139]]) != NSEC << 2 {
        return TestResult::Fail("encode_into dropped an unchanged i_mtime_extra");
    }
    // Rewritten at seconds precision: the old fraction must not survive.
    inode.mtime = MTIME + 5;
    if inode.mtime_ns() != narf_filesystem::wall_ns((MTIME + 5).into(), 0) {
        return TestResult::Fail("a rewritten i_mtime kept the old nanoseconds");
    }
    inode.encode_into(&mut out);
    if u32::from_le_bytes([out[136], out[137], out[138], out[139]]) != 0 {
        return TestResult::Fail("encode_into kept nanoseconds for rewritten seconds");
    }
    // A 128-byte inode has no extra fields: whole seconds, no out-of-bounds.
    let Some(small) = Inode::parse(&buf[..128]) else {
        return TestResult::Fail("128-byte inode did not parse");
    };
    if small.mtime_ns() != narf_filesystem::wall_ns(MTIME.into(), 0) {
        return TestResult::Fail("a 128-byte inode reported sub-second time");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_extra_timestamps_round_trip);

/// `utimensat` stores atime and mtime of any inode as Linux does
/// (`ext4_setattr`, `timestamp_truncate`, `ext4_encode_extra_time`): to the
/// nanosecond, before 1970 and past 2038, held to what the inode has room for,
/// with ctime moved to now. A remount reads back the same.
fn smoke_ext4_set_times_reaches_the_disk() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{wall_ns, FsInstance, InodeAttrs, WallNs};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    type Time = (i64, u32);
    // (inode size, time given, time stored)
    const LAST: i64 = (3 << 32) + i32::MAX as i64;
    let cases: [(u16, Time, Time); 9] = [
        (
            256,
            (1_700_000_000, 123_456_789),
            (1_700_000_000, 123_456_789),
        ),
        (256, (0, 0), (0, 0)),
        (256, (-315_619_200, 5), (-315_619_200, 5)), // 1960
        (
            256,
            (4_102_444_800, 999_999_999),
            (4_102_444_800, 999_999_999),
        ), // 2100
        (256, (i64::MAX, 7), (LAST, 0)),
        (256, (i64::MIN, 7), (i32::MIN.into(), 0)),
        // No room for nanoseconds or for the years past 2038.
        (128, (1_700_000_000, 123_456_789), (1_700_000_000, 0)),
        (128, (-315_619_200, 5), (-315_619_200, 0)),
        (128, (4_102_444_800, 1), (i32::MAX.into(), 0)),
    ];
    let other = wall_ns(1_600_000_000, 0);
    for (inode_size, (secs, nanos), (want_secs, want_nanos)) in cases {
        let (given, want) = (wall_ns(secs, nanos), wall_ns(want_secs, want_nanos));
        let device =
            RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"data", inode_size));
        let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0))
        else {
            return TestResult::Fail("ext4 fixture did not mount");
        };
        let root = volume.root();
        if !matches!(poll_once(root.mkdir("dir")), Some(Ok(_)))
            || !matches!(poll_once(root.symlink("link", "data")), Some(Ok(_)))
            || !matches!(poll_once(root.create_socket("sock", 0o600)), Some(Ok(_)))
        {
            return TestResult::Fail("could not make a directory, a symlink and a socket");
        }
        let times = |a: InodeAttrs| -> (WallNs, WallNs) { (a.atime_ns, a.mtime_ns) };
        for name in ["data", "dir", "link", "sock"] {
            let Some(Ok(node)) = poll_once(root.lookup_async(name)) else {
                return TestResult::Fail("lookup failed");
            };
            if !matches!(
                poll_once(node.set_times_async(Some(other), Some(given))),
                Some(Ok(()))
            ) {
                return TestResult::Fail("ext4 refused to set a time");
            }
            if times(node.inode_attrs()) != (other, want) {
                return TestResult::Fail("stat does not show the times just set");
            }
            // `UTIME_OMIT` leaves the other one alone.
            if !matches!(
                poll_once(node.set_times_async(Some(given), None)),
                Some(Ok(()))
            ) || times(node.inode_attrs()) != (want, want)
            {
                return TestResult::Fail("setting atime alone went wrong");
            }
            if [given, want, other].contains(&node.inode_attrs().ctime_ns) && want != 0 {
                return TestResult::Fail("ctime took the time given instead of now");
            }
        }
        // A directory by its `DirOps`.
        let Some(Ok(dir)) = poll_once(root.lookup_dir_async("dir")) else {
            return TestResult::Fail("lookup_dir failed");
        };
        if !matches!(
            poll_once(dir.set_dir_times_async(None, Some(other))),
            Some(Ok(()))
        ) || dir.dir_mtime_ns() != other
        {
            return TestResult::Fail("a directory's mtime was not set");
        }
        if !matches!(poll_once(volume.sync_filesystem()), Some(Ok(()))) {
            return TestResult::Fail("sync failed");
        }
        drop((dir, root, volume));
        let Some(Ok(again)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
            return TestResult::Fail("remount failed");
        };
        for (name, mtime) in [
            ("data", want),
            ("dir", other),
            ("link", want),
            ("sock", want),
        ] {
            let Some(Ok(node)) = poll_once(again.root().lookup_async(name)) else {
                return TestResult::Fail("lookup after the remount failed");
            };
            if times(node.inode_attrs()) != (want, mtime) {
                return TestResult::Fail("the times did not survive a remount");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_set_times_reaches_the_disk);

/// A read moves the access time of a file, a directory and a symlink, and
/// nothing else. It is in the inode at once and on the disk after a sync,
/// and stays as it is with `chattr +A` and on a read-only volume.
fn smoke_ext4_access_time_reaches_the_disk() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{atime, mnt_flags, wall_ns, FileAttr, FsInstance, WallNs, FS_NOATIME_FL};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const NAMES: [&str; 3] = ["data", "dir", "link"];
    let old = wall_ns(1_600_000_000, 5);
    for inode_size in [128, 256] {
        let device =
            RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"data", inode_size));
        let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0))
        else {
            return TestResult::Fail("ext4 fixture did not mount");
        };
        let root = volume.root();
        if !matches!(poll_once(root.mkdir("dir")), Some(Ok(_)))
            || !matches!(poll_once(root.symlink("link", "data")), Some(Ok(_)))
        {
            return TestResult::Fail("could not make a directory and a symlink");
        }
        let mut stored: [WallNs; 3] = [0; 3];
        for (name, stored) in NAMES.into_iter().zip(&mut stored) {
            let Some(Ok(node)) = poll_once(root.lookup_async(name)) else {
                return TestResult::Fail("lookup failed");
            };
            if !matches!(
                poll_once(node.set_times_async(Some(old), Some(old))),
                Some(Ok(()))
            ) {
                return TestResult::Fail("could not set the times");
            }
            let before = node.inode_attrs();
            atime::touch_atime(&*node, mnt_flags::NOATIME, || true);
            atime::touch_atime(&*node, mnt_flags::RELATIME, || false);
            volume.__test_set_frozen(true);
            atime::touch_atime(&*node, mnt_flags::RELATIME, || true);
            node.update_atime();
            volume.__test_set_frozen(false);
            if node.inode_attrs().atime_ns != before.atime_ns {
                return TestResult::Fail("the access time moved where the mount keeps it");
            }
            atime::touch_atime(&*node, mnt_flags::RELATIME, || true);
            let after = node.inode_attrs();
            // `ctime` is from just before, and in whole seconds at 128 bytes.
            if after.atime_ns < before.ctime_ns || after.atime_ns == before.atime_ns {
                return TestResult::Fail("a read did not move the access time");
            }
            if (after.mtime_ns, after.ctime_ns) != (before.mtime_ns, before.ctime_ns) {
                return TestResult::Fail("a read moved mtime or ctime");
            }
            *stored = after.atime_ns;
        }
        // By its `DirOps`, as getdents does.
        let Some(Ok(dir)) = poll_once(root.lookup_dir_async("dir")) else {
            return TestResult::Fail("lookup_dir failed");
        };
        if !matches!(
            poll_once(dir.set_dir_times_async(Some(old), Some(old))),
            Some(Ok(()))
        ) {
            return TestResult::Fail("could not set the times of a directory");
        }
        atime::touch_dir_atime(&*dir, mnt_flags::NODIRATIME, || true);
        let kept = dir.inode_attrs().atime_ns;
        atime::touch_dir_atime(&*dir, mnt_flags::RELATIME, || true);
        stored[1] = dir.inode_attrs().atime_ns;
        if stored[1] == kept {
            return TestResult::Fail("a listing did not move the access time");
        }
        if !matches!(poll_once(volume.sync_filesystem()), Some(Ok(()))) {
            return TestResult::Fail("sync failed");
        }
        drop((dir, root, volume));
        let Some(Ok(again)) = poll_once(Ext2Volume::mount_read_only(
            device.clone(),
            DomainId::DRIVER_0,
        )) else {
            return TestResult::Fail("remount failed");
        };
        for (name, stored) in NAMES.into_iter().zip(stored) {
            let Some(Ok(node)) = poll_once(again.root().lookup_async(name)) else {
                return TestResult::Fail("lookup after the remount failed");
            };
            atime::touch_atime(&*node, 0, || true);
            if node.inode_attrs().atime_ns != stored {
                return TestResult::Fail("the access time did not survive a remount");
            }
        }
        drop(again);
        let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
            return TestResult::Fail("mounting for chattr failed");
        };
        for name in ["data", "dir"] {
            let Some(Ok(node)) = poll_once(volume.root().lookup_async(name)) else {
                return TestResult::Fail("lookup for chattr failed");
            };
            let attr = FileAttr {
                old_flags: node.inode_flags(),
                ..FileAttr::from_flags(node.inode_flags() | FS_NOATIME_FL)
            };
            if !matches!(poll_once(node.fileattr_set(attr)), Some(Ok(()))) {
                return TestResult::Fail("chattr +A failed");
            }
            let kept = node.inode_attrs().atime_ns;
            if node.atime_needs_update(true) || node.atime_needs_update(false) {
                return TestResult::Fail("chattr +A does not keep the access time");
            }
            atime::touch_atime(&*node, 0, || true);
            if node.inode_attrs().atime_ns != kept {
                return TestResult::Fail("a read moved the access time with chattr +A");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_access_time_reaches_the_disk);

/// `chattr`: the flags of files and directories are on disk, with Linux's
/// answers for those that an inode cannot have (`ext4_fileattr_set`), and what
/// is made in a directory gets the ones it hands down (`EXT4_FL_INHERITED`).
fn smoke_ext4_chattr_reaches_the_disk() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{
        FileAttr, FileOps, FsError, FsInstance, FS_APPEND_FL, FS_DAX_FL, FS_DIRSYNC_FL,
        FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NODUMP_FL, FS_SYNC_FL,
    };
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const EXTENTS: u32 = crate::inode::I_FLAGS_EXTENTS;
    const HANDED_DOWN: u32 = FS_NODUMP_FL | FS_NOATIME_FL | FS_SYNC_FL;
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"data"));
    let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("ext4 fixture did not mount");
    };
    let set = |file: &dyn FileOps, flags: u32| {
        poll_once(file.fileattr_set(FileAttr {
            old_flags: file.inode_flags(),
            ..FileAttr::from_flags(flags)
        }))
    };
    let root = volume.root();
    let Some(Ok(file)) = poll_once(root.lookup_async("data")) else {
        return TestResult::Fail("lookup failed");
    };
    if file.inode_attrs().flags != Some(EXTENTS) {
        return TestResult::Fail("a file does not show its extents flag");
    }
    let before = file.inode_attrs().ctime_ns;
    // What a file cannot have, or nobody can set, is refused.
    for (flags, want, why) in [
        (
            EXTENTS | FS_DIRSYNC_FL,
            FsError::OperationNotSupported,
            "a file took a directory's flag",
        ),
        (
            EXTENTS | 0x0004_0000, // EXT4_HUGE_FILE_FL
            FsError::OperationNotSupported,
            "an invisible flag was accepted",
        ),
        (
            EXTENTS | 0x4000_0000, // EXT4_CASEFOLD_FL
            FsError::OperationNotSupported,
            "casefold was accepted",
        ),
    ] {
        if set(&*file, flags) != Some(Err(want)) || file.inode_flags() != EXTENTS {
            return TestResult::Fail(why);
        }
    }
    // `dax_compatible`: a file whose data is journaled has no DAX. Who may
    // change that is CAP_SYS_RESOURCE.
    let set_as = |capable: fn(u32) -> bool, flags: u32| {
        let before = narf_filesystem::__test_swap_caller_capable_hook(Some(capable));
        let done = set(&*file, flags);
        narf_filesystem::__test_swap_caller_capable_hook(before);
        done
    };
    if set(&*file, EXTENTS | FS_DAX_FL) != Some(Ok(()))
        || file.inode_flags() != EXTENTS | FS_DAX_FL
        || set_as(|_| true, EXTENTS | 0x4000) != Some(Err(FsError::OperationNotSupported))
        || set_as(|_| false, EXTENTS | 0x4000) != Some(Err(FsError::OperationNotPermitted))
        || set(&*file, EXTENTS) != Some(Ok(()))
    {
        return TestResult::Fail("DAX and data journaling do not exclude each other");
    }
    // A volume without the `project` feature has project 0 alone.
    let project = FileAttr {
        projid: 7,
        old_flags: EXTENTS,
        fsx: true,
        ..FileAttr::from_flags(EXTENTS)
    };
    if poll_once(file.fileattr_set(project)) != Some(Err(FsError::OperationNotSupported)) {
        return TestResult::Fail("a file got a project");
    }
    let immutable = EXTENTS | FS_IMMUTABLE_FL;
    // The caller was checked against flags that the file no longer has.
    let stale = FileAttr {
        old_flags: immutable,
        ..FileAttr::from_flags(EXTENTS | FS_NODUMP_FL)
    };
    if poll_once(file.fileattr_set(stale)) != Some(Err(FsError::TryAgain))
        || file.inode_flags() != EXTENTS
    {
        return TestResult::Fail("chattr went by flags from before");
    }
    if set(&*file, immutable) != Some(Ok(())) || file.inode_flags() != immutable {
        return TestResult::Fail("chattr +i failed");
    }
    if file.inode_attrs().ctime_ns <= before {
        return TestResult::Fail("chattr did not move ctime");
    }
    // Through a descriptor from before.
    if poll_once(file.write(0, b"x")) != Some(Err(FsError::OperationNotPermitted)) {
        return TestResult::Fail("an immutable file was written");
    }
    // As after a check that `chattr +i` was too late for.
    let refused = Some(Err(FsError::OperationNotPermitted));
    if poll_once(file.truncate(0)) != refused
        || poll_once(file.set_perms(0o600)) != refused
        || poll_once(file.set_owners(1, 1)) != refused
        || poll_once(file.set_times_async(None, Some(0))) != refused
        || poll_once(file.set_xattr("user.a", b"b", 0)) != refused
        || poll_once(root.unlink("data")) != refused
        || poll_once(root.rename("data", "other")) != refused
        || poll_once(root.link("data", "other")) != refused
    {
        return TestResult::Fail("an immutable file was changed");
    }
    // `ext4_ioctl_check_immutable`.
    if set(&*file, immutable | FS_NODUMP_FL) != Some(Err(FsError::OperationNotPermitted))
        || set(&*file, immutable) != Some(Ok(()))
    {
        return TestResult::Fail("the other flags of an immutable file are not frozen");
    }

    let Some(Ok(dir)) = poll_once(root.mkdir("dir")) else {
        return TestResult::Fail("mkdir failed");
    };
    let extents = dir.dir_inode_flags() & EXTENTS;
    let flags = extents | HANDED_DOWN | FS_DIRSYNC_FL | FS_APPEND_FL;
    let attr = FileAttr {
        old_flags: dir.dir_inode_flags(),
        ..FileAttr::from_flags(flags)
    };
    if poll_once(dir.dir_fileattr_set(attr)) != Some(Ok(()))
        || dir.dir_inode_flags() != flags
        || dir.inode_attrs().flags != Some(flags)
    {
        return TestResult::Fail("a directory did not take its flags");
    }
    if !matches!(poll_once(dir.create("f")), Some(Ok(_)))
        || !matches!(poll_once(dir.mkdir("d")), Some(Ok(_)))
        || !matches!(poll_once(dir.symlink("l", "data")), Some(Ok(_)))
        || !matches!(poll_once(dir.create_socket("s", 0o600)), Some(Ok(_)))
        || !matches!(poll_once(volume.sync_filesystem()), Some(Ok(())))
    {
        return TestResult::Fail("could not fill the directory");
    }
    if poll_once(dir.unlink("f")) != refused
        || poll_once(dir.rmdir("d")) != refused
        || poll_once(dir.rename("f", "g")) != refused
    {
        return TestResult::Fail("an append-only directory lost a name");
    }
    drop((file, dir, root, volume));

    let Some(Ok(again)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("remount failed");
    };
    let root = again.root();
    let (Some(Ok(file)), Some(Ok(dir))) = (
        poll_once(root.lookup_async("data")),
        poll_once(root.lookup_dir_async("dir")),
    ) else {
        return TestResult::Fail("lookup after the remount failed");
    };
    if file.inode_flags() != immutable || dir.dir_inode_flags() != flags {
        return TestResult::Fail("the flags did not survive a remount");
    }
    for (name, want) in [
        ("f", HANDED_DOWN),
        ("d", HANDED_DOWN | FS_DIRSYNC_FL),
        ("l", FS_NODUMP_FL | FS_NOATIME_FL),
        ("s", FS_NODUMP_FL | FS_NOATIME_FL),
    ] {
        let Some(Ok(node)) = poll_once(dir.lookup_async(name)) else {
            return TestResult::Fail("lookup of a new inode failed");
        };
        if node.inode_flags() & !EXTENTS != want {
            return TestResult::Fail("a new inode has not the flags its directory hands down");
        }
    }
    if set(&*file, EXTENTS) != Some(Ok(())) || poll_once(file.write(0, b"x")) != Some(Ok(1)) {
        return TestResult::Fail("chattr -i did not make the file writable");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_chattr_reaches_the_disk);

/// `chattr -e` gives a small file a block map, and `chattr +e` gives any file an
/// extent tree, with its data where it was (`ext4_ind_migrate`,
/// `ext4_ext_migrate`).
fn smoke_ext4_chattr_moves_a_map() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileAttr, FileOps, FsError, FsInstance, FS_NODUMP_FL};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const EXTENTS: u32 = crate::inode::I_FLAGS_EXTENTS;
    const BLOCK: u64 = 1024;
    // In the inode, and below a single and a double indirect block, with a hole
    // between any two but the first ones.
    const WRITTEN: [u64; 9] = [0, 1, 3, 5, 7, 11, 40, 90, 300];
    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"data"));
    let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("ext4 fixture did not mount");
    };
    let set = |file: &dyn FileOps, flags: u32| {
        poll_once(file.fileattr_set(FileAttr {
            old_flags: file.inode_flags(),
            ..FileAttr::from_flags(flags)
        }))
    };
    let free = || match poll_once(volume.statfs()) {
        Some(Ok(stat)) => stat.blocks_free,
        _ => 0,
    };
    let holds = |file: &dyn FileOps| {
        (0..=300u64).all(|at| {
            let want = if WRITTEN.contains(&at) {
                at as u8 + 1
            } else {
                0
            };
            let mut got = [0xffu8; BLOCK as usize];
            poll_once(file.read(at * BLOCK, &mut got)) == Some(Ok(got.len()))
                && got.iter().all(|&byte| byte == want)
        })
    };
    let root = volume.root();
    let (Some(Ok(small)), Some(Ok(big))) = (
        poll_once(root.lookup_async("data")),
        poll_once(root.create("big")),
    ) else {
        return TestResult::Fail("could not get the files");
    };
    // One extent, and none.
    if set(&*small, 0) != Some(Ok(())) || set(&*big, 0) != Some(Ok(())) {
        return TestResult::Fail("chattr -e failed");
    }
    if small.inode_flags() != 0 || big.inode_flags() != 0 {
        return TestResult::Fail("chattr -e left the flag");
    }
    let mut got = [0u8; 4];
    if poll_once(small.read(0, &mut got)) != Some(Ok(4)) || &got != b"data" {
        return TestResult::Fail("chattr -e lost the data");
    }
    if set(&*small, EXTENTS) != Some(Ok(())) || small.inode_flags() != EXTENTS {
        return TestResult::Fail("chattr +e of a small file failed");
    }
    for at in WRITTEN {
        if poll_once(big.write(at * BLOCK, &[at as u8 + 1; BLOCK as usize]))
            != Some(Ok(BLOCK as usize))
        {
            return TestResult::Fail("a write to the block map failed");
        }
    }
    if poll_once(big.fsync(false)) != Some(Ok(())) || !holds(&*big) {
        return TestResult::Fail("the block map does not hold the data");
    }
    // Three indirect blocks go, and one leaf comes.
    let (before, blocks) = (free(), big.stat().blocks);
    if set(&*big, EXTENTS | FS_NODUMP_FL) != Some(Ok(()))
        || big.inode_flags() != EXTENTS | FS_NODUMP_FL
        || free() != before + 2
        || big.stat().blocks + 4 != blocks
        || !holds(&*big)
    {
        return TestResult::Fail("chattr +e did not move the map");
    }
    // The other flags are set all the same.
    if set(&*big, 0) != Some(Err(FsError::OperationNotSupported)) || big.inode_flags() != EXTENTS {
        return TestResult::Fail("chattr -e took a map that the inode cannot hold");
    }
    if poll_once(big.write(2 * BLOCK, &[0; BLOCK as usize])) != Some(Ok(BLOCK as usize))
        || !matches!(poll_once(volume.sync_filesystem()), Some(Ok(())))
    {
        return TestResult::Fail("a write to the extents failed");
    }
    drop((small, big, root));
    let Some(Ok(again)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("remount failed");
    };
    match poll_once(again.root().lookup_async("big")) {
        Some(Ok(big)) if big.inode_flags() == EXTENTS && holds(&*big) => TestResult::Pass,
        _ => TestResult::Fail("the extents are not on the disk"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_chattr_moves_a_map);

/// `chattr +i` writes the file's dirty pages first, and a store through a
/// mapping from before is refused from then on (`ext4_page_mkwrite`).
fn smoke_ext4_immutable_refuses_a_mapped_store() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{page_cache, FileAttr, FsInstance, FS_IMMUTABLE_FL};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, build_ext4_extent_image(b"data"));
    let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("ext4 fixture did not mount");
    };
    let Some(Ok(file)) = poll_once(volume.root().lookup_async("data")) else {
        return TestResult::Fail("lookup failed");
    };
    let set = |flags: u32| {
        let attr = FileAttr {
            old_flags: file.inode_flags(),
            ..FileAttr::from_flags(crate::inode::I_FLAGS_EXTENTS | flags)
        };
        poll_once(file.fileattr_set(attr)) == Some(Ok(()))
    };
    let Some(Ok(page)) = poll_once(file.mmap_fault_async(0)) else {
        return TestResult::Fail("mmap fault failed");
    };
    let result = (|| {
        if !page_cache::mapped_folio_write_fault(page) {
            return Err("a store before chattr was not taken");
        }
        if !set(FS_IMMUTABLE_FL) {
            return Err("chattr +i failed");
        }
        if page_cache::mapped_folio_write_enabled(page) != Some(false) {
            return Err("chattr +i left a dirty page writable");
        }
        if page_cache::mapped_folio_write_fault(page) {
            return Err("a store into an immutable file was taken");
        }
        if !set(0) || !page_cache::mapped_folio_write_fault(page) {
            return Err("a store after chattr -i was not taken");
        }
        Ok(())
    })();
    page_cache::release_mapped_folio(page);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_immutable_refuses_a_mapped_store
);

/// An inode that an older kernel made in a large slot, without room for the
/// `*_extra` words, gets it at its first change (`__ext4_mark_inode_dirty`),
/// unless its extended attributes are there.
fn smoke_ext4_old_inode_gets_room_for_nanoseconds() -> TestResult {
    use crate::inode::expand_extra_isize;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{wall_ns, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let mut raw = [0xAAu8; 256];
    raw[128..132].fill(0);
    let xattrs = {
        let mut raw = raw;
        raw[128..132].copy_from_slice(&[4, 0, 0, 0]);
        raw[132..136].copy_from_slice(&crate::volume::xattr::XATTR_MAGIC.to_le_bytes());
        raw
    };
    let mut kept = xattrs;
    expand_extra_isize(&mut kept, 32);
    if kept != xattrs {
        return TestResult::Fail("extended attributes in the inode were overwritten");
    }
    expand_extra_isize(&mut raw, 32);
    if raw[128..130] != [32, 0] || raw[130..160] != [0; 30] || raw[160..] != [0xAA; 96] {
        return TestResult::Fail("the room for the extra fields was not made");
    }

    // The same on a volume that asks for nothing (`s_want_extra_isize` 0).
    let mut image = build_ext4_extent_image_sized(b"data", 256);
    put_u16(&mut image, 1024 + 350, 0);
    put_u16(&mut image, 5 * 1024 + 11 * 256 + 128, 0);
    let device = RamBlockDevice::from_image(512, image);
    let Some(Ok(volume)) = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("ext4 fixture did not mount");
    };
    let Some(Ok(new)) = poll_once(volume.root().create("new")) else {
        return TestResult::Fail("create failed");
    };
    let Some(Ok(old)) = poll_once(volume.root().lookup_async("data")) else {
        return TestResult::Fail("lookup failed");
    };
    // An attribute that comes first leaves the room too.
    if !matches!(poll_once(old.set_xattr("user.k", b"v", 0)), Some(Ok(()))) {
        return TestResult::Fail("setxattr failed");
    }
    let want = wall_ns(4_102_444_800, 7);
    for file in [&new, &old] {
        if !matches!(
            poll_once(file.set_times_async(Some(want), Some(want))),
            Some(Ok(()))
        ) {
            return TestResult::Fail("set_times failed");
        }
        match poll_once(volume.read_inode(file.ino() as u32)) {
            Some(Ok(inode)) if inode.mtime_ns() == want && inode.atime_ns() == want => {}
            _ => return TestResult::Fail("an inode had no room for nanoseconds"),
        }
    }
    match poll_once(old.get_xattr("user.k")) {
        Some(Ok(value)) if value == b"v" => TestResult::Pass,
        _ => TestResult::Fail("the attribute was lost"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_old_inode_gets_room_for_nanoseconds
);

/// The times ext4 stamps itself have nanoseconds too (`current_time`), and a
/// run of writes within one tick changes them once, as on Linux.
fn smoke_ext4_stamps_have_nanoseconds() -> TestResult {
    use crate::inode::{Inode, InodeTime};
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_ext4_extent_image_sized(b"data", 256));
    let mounted = poll_once(crate::volume::Ext2Volume::mount(device, DomainId::DRIVER_0));
    let Some(Ok(volume)) = mounted else {
        return TestResult::Fail("ext4 fixture did not mount");
    };
    let Some(Ok(file)) = poll_once(volume.root().create("new")) else {
        return TestResult::Fail("create failed");
    };
    let mut stamps = alloc::vec![file.inode_attrs().mtime_ns];
    for mode in [0o600, 0o640] {
        if !matches!(poll_once(file.set_perms(mode)), Some(Ok(()))) {
            return TestResult::Fail("chmod failed");
        }
        stamps.push(file.inode_attrs().ctime_ns);
    }
    if stamps.iter().all(|ns| ns % 1_000_000_000 == 0) {
        return TestResult::Fail("ext4 stamps whole seconds");
    }

    let at = |ns| InodeTime::new(narf_filesystem::wall_ns(1_700_000_000, ns), 256);
    let mut inode = Inode::new_regular(0o644);
    inode.update_times_for_write(at(5_000_001));
    let first = narf_filesystem::wall_ns(1_700_000_000, 5_000_001);
    if inode.mtime_ns() != first || inode.ctime_ns() != first {
        return TestResult::Fail("a write's times lost their nanoseconds");
    }
    inode.update_times_for_write(at(5_999_999));
    if inode.mtime_ns() != first {
        return TestResult::Fail("a write in the same tick moved mtime");
    }
    inode.update_times_for_write(at(6_000_000));
    if inode.mtime_ns() == first || inode.ctime_ns() == first {
        return TestResult::Fail("a write in the next tick left the times");
    }
    // A chmod in the same tick moved ctime, and a write leaves both.
    inode.touch_ctime(at(6_500_000));
    inode.update_times_for_write(at(6_600_000));
    if inode.mtime_ns() != narf_filesystem::wall_ns(1_700_000_000, 6_000_000) {
        return TestResult::Fail("a write moved mtime within its tick");
    }
    // 2038 comes: a small `i_extra_isize` leaves no room for the epoch bits.
    let late = InodeTime::new(narf_filesystem::wall_ns(1 << 32, 9), 256);
    inode.set_mtime(late);
    let mut raw = alloc::vec![0u8; 256];
    inode.encode_into(&mut raw);
    match Inode::parse(&raw) {
        Some(back) if back.mtime_ns() == narf_filesystem::wall_ns(i32::MAX.into(), 0) => {}
        _ => return TestResult::Fail("a time with no room for its epoch was not held to 2038"),
    }
    put_u16(&mut raw, 128, 32);
    inode.encode_into(&mut raw);
    match Inode::parse(&raw) {
        Some(back) if back.mtime_ns() == inode.mtime_ns() => TestResult::Pass,
        _ => TestResult::Fail("the epoch bits did not reach the inode"),
    }
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_stamps_have_nanoseconds);

/// A directory on ext2/ext4 stats with its on-disk `i_mtime`, not the epoch:
/// `DirOps::dir_mtime_ns` is what the stat path reads for directories, and
/// `inode_attrs().mtime_ns` carries the exact value past the lossy
/// ns→cycles→ns round trip.
fn smoke_ext2_dir_reports_mtime() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const ROOT_MTIME: u32 = 1_650_000_123;
    let mut img = build_ext2_image(b"x");
    put_u32(&mut img, 5 * 1024 + 128 + 16, ROOT_MTIME); // root i_mtime
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let want = narf_filesystem::wall_ns(ROOT_MTIME.into(), 0);
    if root.dir_mtime_ns() != want {
        return TestResult::Fail("ext2 directory did not report its on-disk mtime");
    }
    if root.inode_attrs().mtime_ns != want {
        return TestResult::Fail("ext2 directory InodeAttrs::mtime_ns is not exact");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_dir_reports_mtime);

/// The Unix bind/listen/chmod sequence on a persistent ext4 directory.
fn check_ext4_pathname_socket_inode(features: u32) -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsError, FsInstance};

    let mut image = build_ext4_extent_image(b"x");
    put_u32(&mut image, 1024 + 96, features);
    let disk = RamBlockDevice::from_image(512, image);
    let (volume, _) = match mount_ext4_data(disk) {
        Ok(mounted) => mounted,
        Err(e) => return TestResult::Fail(e),
    };
    let dir = volume.root();
    let Some(Ok(file)) = poll_once(dir.create_socket_with_attrs("control", 0o750, 70001, 70002))
    else {
        return TestResult::Fail("ext4 refused pathname socket creation");
    };
    if file.owners() != (70001, 70002)
        || file.stat().mode.file_type != FileType::Socket
        || file.stat().mode.perms != 0o750
        || !matches!(poll_once(file.set_perms(0o600)), Some(Ok(())))
    {
        return TestResult::Fail("socket type, ownership or chmod was lost");
    }
    let Some(Ok(inode)) = poll_once(volume.read_inode(file.ino() as u32)) else {
        return TestResult::Fail("socket inode missing from disk");
    };
    if inode.mode != crate::inode::S_IFSOCK | 0o600
        || (inode.uid, inode.gid) != (70001, 70002)
        || inode.flags & crate::inode::I_FLAGS_EXTENTS != 0
        || inode.blocks != 0
        || inode.block.iter().any(|&b| b != 0)
    {
        return TestResult::Fail("on-disk socket metadata invalid");
    }
    if !matches!(poll_once(dir.enumerate_async(0, 32)), Some(Ok(entries))
        if entries.iter().any(|(n, t)| n == "control" && *t == FileType::Socket))
        || !matches!(
            poll_once(dir.create_socket("control", 0o777)),
            Some(Err(FsError::Busy))
        )
    {
        return TestResult::Fail("socket dirent missing or overwritten by duplicate bind");
    }
    if !matches!(poll_once(dir.unlink("control")), Some(Ok(())))
        || !matches!(
            poll_once(dir.lookup_async("control")),
            Some(Err(FsError::NotFound))
        )
    {
        return TestResult::Fail("socket unlink left a name behind");
    }
    TestResult::Pass
}
fn smoke_ext4_pathname_socket_inode() -> TestResult {
    use crate::superblock::incompat::{EXTENTS, FILETYPE};
    for features in [EXTENTS, EXTENTS | FILETYPE] {
        let result = check_ext4_pathname_socket_inode(features);
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_pathname_socket_inode);

/// `link(2)` on ext2/ext4 gives the existing inode a second name and bumps
/// `i_links_count` (`ext4_link`); a name that already exists is refused
/// (EEXIST at the syscall layer). fontconfig's `FcAtomicLock` takes its
/// cache lock with `link(tmp, .LCK)`, so an unsupported link broke locking.
fn smoke_ext2_hardlink() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, build_ext2_image(b"x"));
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    // The fixture leaves i_links_count unset; compare against the starting
    // value rather than assume 1.
    let links_before = match poll_once(volume.read_inode(12)) {
        Some(Ok(inode)) => inode.links_count,
        _ => return TestResult::Fail("read of the data inode failed"),
    };
    if !matches!(poll_once(root.link("data", "alias")), Some(Ok(()))) {
        return TestResult::Fail("link of an existing file failed");
    }
    let (Some(Ok(data)), Some(Ok(alias))) = (
        poll_once(root.lookup_async("data")),
        poll_once(root.lookup_async("alias")),
    ) else {
        return TestResult::Fail("a linked name did not resolve");
    };
    if data.ino() != alias.ino() {
        return TestResult::Fail("the new link names a different inode");
    }
    match poll_once(volume.read_inode(data.ino() as u32)) {
        Some(Ok(inode)) if inode.links_count == links_before + 1 => {}
        _ => return TestResult::Fail("link did not raise i_links_count by one"),
    }
    if !matches!(
        poll_once(root.link("data", "alias")),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("link onto an existing name was not refused");
    }
    if !matches!(
        poll_once(root.link("missing", "x")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("link of a missing name did not report NotFound");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_hardlink);

// ── Read-only devices are never written (narf.disks=boot-only) ──────

/// In-memory sync disk that counts every write it accepts.
struct CountingMemDisk {
    bytes: narf_lib::sync::IrqSafeSpinLock<Vec<u8>>,
    writes: core::sync::atomic::AtomicUsize,
}

impl CountingMemDisk {
    fn new(image: Vec<u8>) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(Self {
            bytes: narf_lib::sync::IrqSafeSpinLock::new(image),
            writes: core::sync::atomic::AtomicUsize::new(0),
        })
    }
    fn writes(&self) -> usize {
        self.writes.load(core::sync::atomic::Ordering::Relaxed)
    }
    fn snapshot(&self) -> Vec<u8> {
        self.bytes.lock().clone()
    }
}

impl narf_block::BlockDeviceSync for CountingMemDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        self.bytes.lock().len() as u64 / 512
    }
    fn read(
        &self,
        lba: u64,
        n_blocks: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::BlockIoError> {
        let start = lba as usize * 512;
        let len = n_blocks as usize * 512;
        let bytes = self.bytes.lock();
        let src = bytes
            .get(start..start + len)
            .ok_or(narf_block::BlockIoError::OutOfRange)?;
        out.get_mut(..len)
            .ok_or(narf_block::BlockIoError::BufferTooSmall)?
            .copy_from_slice(src);
        Ok(())
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        self.writes
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let start = lba as usize * 512;
        let len = n_blocks as usize * 512;
        let mut bytes = self.bytes.lock();
        bytes
            .get_mut(start..start + len)
            .ok_or(narf_block::BlockIoError::OutOfRange)?
            .copy_from_slice(&data[..len]);
        Ok(())
    }
}

/// The journal fixture of `journal_tests.rs` with its log emptied
/// (`s_start == 0`) but the superblock's `RECOVER` bit still set: the state a
/// writable mount repairs by rewriting the primary superblock.
fn build_ext3_stale_recover_image() -> Vec<u8> {
    let mut img = crate::journal_tests::ext3_image(true, 1, 0x8000 | 0o600);
    crate::journal_tests::empty_log(&mut img);
    img
}

/// Mount `image` through a real `narf.disks=boot-only` [`PolicyGuard`] on an
/// untrusted disk. Returns the volume result, the inner disk and the image.
fn mount_through_boot_only_guard(
    image: Vec<u8>,
) -> (
    Result<
        narf_lib::tcb_arena::TcbArc<crate::volume::Ext2Volume<narf_block::SyncBlock>>,
        narf_filesystem::FsError,
    >,
    narf_lib::tcb_arena::TcbArc<CountingMemDisk>,
) {
    use narf_block::disk_policy::{DiskPolicy, PolicyGuard};
    let disk = CountingMemDisk::new(image);
    let guard = narf_lib::tcb_arena::TcbArc::new(PolicyGuard::new(
        "ext-ro-test",
        u64::MAX - 0x5afe,
        disk.clone() as narf_lib::tcb_arena::TcbArc<dyn narf_block::BlockDeviceSync>,
    )) as narf_lib::tcb_arena::TcbArc<dyn narf_block::BlockDeviceSync>;
    narf_block::disk_policy::__set_policy_for_test(Some(DiskPolicy::BootOnly));
    let mounted = poll_once(crate::volume::Ext2Volume::mount(
        narf_block::SyncBlock::new(guard),
        narf_lib::id::DomainId::DRIVER_0,
    ))
    .unwrap_or(Err(narf_filesystem::FsError::InvalidData));
    (mounted, disk)
}

/// Positive control: on a writable disk the mount really writes the
/// superblock, so the read-only tests below are meaningful. The journal is
/// running, so as on Linux `RECOVER` stays set while the filesystem is
/// mounted read-write (`ext4_setup_super`) and is cleared by the clean
/// unmount (`ext4_put_super`), with the log empty.
fn smoke_ext3_stale_recover_writable_mount_repairs_superblock() -> TestResult {
    let disk = CountingMemDisk::new(build_ext3_stale_recover_image());
    let mounted = poll_once(crate::volume::Ext2Volume::mount(
        narf_block::SyncBlock::new(
            disk.clone() as narf_lib::tcb_arena::TcbArc<dyn narf_block::BlockDeviceSync>
        ),
        narf_lib::id::DomainId::DRIVER_0,
    ));
    let Some(Ok(volume)) = mounted else {
        return TestResult::Fail("writable mount of the stale-RECOVER image failed");
    };
    let recover = |disk: &CountingMemDisk| {
        let img = disk.snapshot();
        u32::from_le_bytes(img[1024 + 96..1024 + 100].try_into().unwrap())
            & super::superblock::incompat::RECOVER
            != 0
    };
    if disk.writes() == 0 || !recover(&disk) {
        return TestResult::Fail("a journaled read-write mount must keep RECOVER set");
    }
    drop(volume);
    let img = disk.snapshot();
    let jsb = &img[16 * 1024..16 * 1024 + 1024];
    if recover(&disk) || u32::from_be_bytes(jsb[0x1C..0x20].try_into().unwrap()) != 0 {
        return TestResult::Fail("the clean unmount must clear RECOVER and leave the log empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext3_stale_recover_writable_mount_repairs_superblock
);

/// The same image on a boot-only-guarded (untrusted) disk: `RECOVER` is set
/// and the device cannot be written, so Linux's `ext4_load_journal` refuses
/// the mount with EROFS ("write access unavailable, cannot proceed (try
/// mounting with noload)") whether or not the log holds anything, and
/// writes nothing.
fn smoke_ext3_read_only_device_mount_never_writes() -> TestResult {
    let image = build_ext3_stale_recover_image();
    let (mounted, disk) = mount_through_boot_only_guard(image.clone());
    narf_block::disk_policy::__set_policy_for_test(None);
    if !matches!(mounted, Err(narf_filesystem::FsError::ReadOnly)) {
        return TestResult::Fail("RECOVER on a read-only device must be EROFS");
    }
    if disk.writes() != 0 || disk.snapshot() != image {
        return TestResult::Fail("read-only-device ext3 mount wrote to the disk");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext3_read_only_device_mount_never_writes
);

/// A dirty journal (needs_recovery, `s_start != 0`) on a read-only device:
/// EROFS and nothing written, as Linux does. There is no in-memory replay.
fn smoke_ext3_dirty_journal_read_only_device_is_erofs() -> TestResult {
    let image = crate::journal_tests::ext3_image(true, 1, 0x8000 | 0o600);
    let (mounted, disk) = mount_through_boot_only_guard(image.clone());
    narf_block::disk_policy::__set_policy_for_test(None);
    if !matches!(mounted, Err(narf_filesystem::FsError::ReadOnly)) {
        return TestResult::Fail("dirty journal on a read-only device must be EROFS");
    }
    if disk.writes() != 0 || disk.snapshot() != image {
        return TestResult::Fail("dirty-journal read-only mount wrote to the disk");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext3_dirty_journal_read_only_device_is_erofs
);

// ── FITRIM — first discard caller (#1166) ─────────────────────────

/// Block device that advertises discard and records every range
/// handed to [`narf_block::BlockDevice::discard`], so the FITRIM
/// fixture can prove freed ranges actually reach the driver's
/// trim hook instead of trusting the volume's word for it.
#[derive(Debug)]
struct RecordingDiscardBlock {
    inner: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
    discards: narf_lib::sync::IrqSafeSpinLock<Vec<narf_block::LbaRange>>,
}

impl narf_block::BlockDevice for RecordingDiscardBlock {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, feature: narf_block::BlockFeature) -> bool {
        feature == narf_block::BlockFeature::Discard || self.inner.supports(feature)
    }
    fn submit(
        &self,
        request: narf_block::BlockRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        self.inner.submit(request)
    }
    fn flush(&self) -> impl core::future::Future<Output = ()> + Send {
        self.inner.flush()
    }
    fn discard(
        &self,
        range: narf_block::LbaRange,
    ) -> impl core::future::Future<Output = ()> + Send {
        self.discards.lock().push(range);
        self.inner.discard(range)
    }
    fn cancel(
        &self,
        tag: u64,
    ) -> impl core::future::Future<Output = narf_block::CancelResult> + Send {
        self.inner.cancel(tag)
    }
}

/// Mount the deterministic `build_ext2_image` volume on a
/// discard-recording device. Returns the device (for the recorded
/// ranges) and the mounted volume.
fn fitrim_fixture() -> Option<(
    alloc::sync::Arc<RecordingDiscardBlock>,
    narf_lib::tcb_arena::TcbArc<crate::volume::Ext2Volume<RecordingDiscardBlock>>,
)> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;
    let mut image = build_ext2_image(b"page cache");
    set_free_counts(&mut image, 64, 32);
    let device = alloc::sync::Arc::new(RecordingDiscardBlock {
        inner: RamBlockDevice::from_image(512, image),
        discards: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
    });
    let volume = poll_once(crate::volume::Ext2Volume::mount(
        device.clone(),
        DomainId::DRIVER_0,
    ))?
    .ok()?;
    Some((device, volume))
}

/// Count the free blocks the fixture image's own block bitmap
/// reports, independent of `fitrim`'s scan: bit `i` of group 0
/// maps to absolute block `1 + i` (`s_first_data_block = 1` in
/// `build_ext2_image`), and the group holds
/// `total_blocks - 1` valid bits.
fn free_blocks_in_test_image(
    volume: &crate::volume::Ext2Volume<RecordingDiscardBlock>,
) -> Option<u64> {
    let mut bitmap = vec![0u8; volume.block_size()];
    if !matches!(poll_once(volume.read_block(3, &mut bitmap)), Some(Ok(()))) {
        return None;
    }
    let bits = volume.superblock.total_blocks() - 1;
    let mut free = 0u64;
    for bit in 0..bits {
        let byte = (bit / 8) as usize;
        if byte < bitmap.len() && (bitmap[byte] >> (bit % 8)) & 1 == 0 {
            free += 1;
        }
    }
    Some(free)
}

/// True when every LBA in `[start, start + blocks)` is covered by
/// some recorded discard range.
fn discards_cover(discards: &[narf_block::LbaRange], start: u64, blocks: u64) -> bool {
    (start..start + blocks).all(|lba| {
        discards
            .iter()
            .any(|r| lba >= r.start && lba < r.start + r.blocks)
    })
}

/// FITRIM over the whole fixture volume trims exactly the free
/// blocks the on-disk bitmap reports, as whole-filesystem-block
/// discard ranges, and the blocks freed just before the call are
/// among them — the freed ranges reach the driver trim hook.
fn smoke_ext2_fitrim_trims_freed_blocks() -> TestResult {
    let (device, volume) = match fitrim_fixture() {
        Some(pair) => pair,
        None => return TestResult::Fail("fitrim fixture mount failed"),
    };
    // Allocate then free a contiguous run, so the fixture has a
    // known-free run to look for in the recorded discards.
    let mut freed = Vec::new();
    for _ in 0..4 {
        match poll_once(volume.alloc_block()) {
            Some(Ok(block)) => freed.push(block),
            _ => return TestResult::Fail("alloc_block failed in fitrim fixture"),
        }
    }
    for block in &freed {
        if !matches!(poll_once(volume.free_block(*block)), Some(Ok(()))) {
            return TestResult::Fail("free_block failed in fitrim fixture");
        }
    }
    let fs_bytes = volume.superblock.total_blocks() * volume.block_size() as u64;
    let trimmed = match poll_once(volume.fitrim(0, fs_bytes, 0)) {
        Some(Ok(trimmed)) => trimmed,
        Some(Err(_)) => return TestResult::Fail("fitrim failed on the fixture volume"),
        None => return TestResult::Fail("fitrim did not complete on first poll"),
    };
    let free_blocks = match free_blocks_in_test_image(&volume) {
        Some(free) => free,
        None => return TestResult::Fail("could not read fixture block bitmap"),
    };
    if trimmed != free_blocks * 1024 {
        return TestResult::Fail("fitrim trimmed bytes disagree with the on-disk free bitmap");
    }
    let discards = device.discards.lock();
    let mut recorded_lbas = 0u64;
    for range in discards.iter() {
        // 1024-byte filesystem blocks on a 512-byte device: every
        // discard must start and end on a whole-filesystem-block
        // boundary (even LBA, even length).
        if range.start % 2 != 0 || range.blocks % 2 != 0 {
            return TestResult::Fail("fitrim discard is not whole-filesystem-block aligned");
        }
        recorded_lbas += range.blocks;
    }
    if recorded_lbas != free_blocks * 2 {
        return TestResult::Fail("recorded discard LBAs disagree with the on-disk free bitmap");
    }
    for block in &freed {
        if !discards_cover(&discards, block * 2, 2) {
            return TestResult::Fail("freed block never reached the driver trim hook");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_fitrim_trims_freed_blocks);

/// `minlen` filters short runs: the fixture image's largest free
/// run is 52 blocks (bits 11..=62 clear — blocks 12..=63), so a
/// 53-block minimum trims nothing and records no discard.
fn smoke_ext2_fitrim_minlen_filters_short_runs() -> TestResult {
    let (device, volume) = match fitrim_fixture() {
        Some(pair) => pair,
        None => return TestResult::Fail("fitrim fixture mount failed"),
    };
    let fs_bytes = volume.superblock.total_blocks() * volume.block_size() as u64;
    let trimmed = match poll_once(volume.fitrim(0, fs_bytes, 53 * 1024)) {
        Some(Ok(trimmed)) => trimmed,
        Some(Err(_)) => return TestResult::Fail("fitrim with minlen failed"),
        None => return TestResult::Fail("fitrim with minlen did not complete on first poll"),
    };
    if trimmed != 0 {
        return TestResult::Fail("fitrim with a 53-block minlen trimmed a shorter run");
    }
    if !device.discards.lock().is_empty() {
        return TestResult::Fail("fitrim with a 53-block minlen recorded a discard");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_fitrim_minlen_filters_short_runs
);

/// A device without discard support fails FITRIM with
/// `Unsupported` (EOPNOTSUPP) instead of reporting a trim that
/// never happened, and malformed ranges fail with `InvalidData`.
fn smoke_ext2_fitrim_rejects_unsupported_device_and_bad_ranges() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;
    // Plain RamBlockDevice never claims Discard.
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"page cache"));
    let volume = match poll_once(crate::volume::Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("fitrim error-fixture mount failed"),
    };
    if !matches!(
        poll_once(volume.fitrim(0, 1024, 0)),
        Some(Err(narf_filesystem::FsError::Unsupported))
    ) {
        return TestResult::Fail("fitrim on a no-discard device did not report Unsupported");
    }
    let (_, volume) = match fitrim_fixture() {
        Some(pair) => pair,
        None => return TestResult::Fail("fitrim fixture mount failed"),
    };
    let fs_bytes = volume.superblock.total_blocks() * volume.block_size() as u64;
    if !matches!(
        poll_once(volume.fitrim(fs_bytes, 1024, 0)),
        Some(Err(narf_filesystem::FsError::InvalidData))
    ) {
        return TestResult::Fail("fitrim past the end of the volume did not report InvalidData");
    }
    if !matches!(
        poll_once(volume.fitrim(0, 0, 0)),
        Some(Err(narf_filesystem::FsError::InvalidData))
    ) {
        return TestResult::Fail("zero-length fitrim did not report InvalidData");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_fitrim_rejects_unsupported_device_and_bad_ranges
);

/// The `fstrim_range` wire image is three little-endian u64s
/// (start/len/minlen) and round-trips; a short image is rejected.
/// Also pins the FITRIM ioctl number itself.
fn smoke_ext2_fitrim_wire_range_round_trips() -> TestResult {
    use crate::fitrim::{FstrimRange, FITRIM, FSTRIM_RANGE_LEN};
    if FITRIM != 0xC018_5879 {
        return TestResult::Fail("FITRIM is not _IOWR('X', 121, struct fstrim_range)");
    }
    let range = FstrimRange {
        start: 4096,
        len: 1 << 20,
        minlen: 8192,
    };
    let image = range.encode();
    if image.len() != FSTRIM_RANGE_LEN {
        return TestResult::Fail("fstrim_range image is not 24 bytes");
    }
    match FstrimRange::decode(&image) {
        Ok(back) if back == range => {}
        _ => return TestResult::Fail("fstrim_range did not survive an encode/decode round trip"),
    }
    if u64::from_le_bytes(image[0..8].try_into().unwrap()) != 4096
        || u64::from_le_bytes(image[8..16].try_into().unwrap()) != 1 << 20
        || u64::from_le_bytes(image[16..24].try_into().unwrap()) != 8192
    {
        return TestResult::Fail("fstrim_range wire layout is not start/len/minlen LE u64s");
    }
    if !matches!(
        FstrimRange::decode(&image[..23]),
        Err(narf_filesystem::FsError::InvalidData)
    ) {
        return TestResult::Fail("short fstrim_range image did not report InvalidData");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_fitrim_wire_range_round_trips);

/// `IoctlContext` fake for the file-fd FITRIM path: serves the
/// stored `fstrim_range` image on read and captures the write-back.
struct FitrimTestCtx {
    input: [u8; 24],
    output: narf_lib::sync::IrqSafeSpinLock<Vec<u8>>,
}

impl narf_filesystem::IoctlContext for FitrimTestCtx {
    fn read(&self, _address: u64, destination: &mut [u8]) -> Result<(), narf_filesystem::FsError> {
        narf_lib::context::might_fault();
        let n = destination.len().min(self.input.len());
        destination[..n].copy_from_slice(&self.input[..n]);
        Ok(())
    }
    fn write(&self, _address: u64, source: &[u8]) -> Result<(), narf_filesystem::FsError> {
        narf_lib::context::might_fault();
        *self.output.lock() = source.to_vec();
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

/// The caller's capabilities as a test sets them, put back when dropped.
struct CapableHook(Option<fn(u32) -> bool>);

impl CapableHook {
    fn set(hook: fn(u32) -> bool) -> Self {
        Self(narf_filesystem::__test_swap_caller_capable_hook(Some(hook)))
    }
}

impl Drop for CapableHook {
    fn drop(&mut self) {
        narf_filesystem::__test_swap_caller_capable_hook(self.0);
    }
}

/// FITRIM reaches the volume through both ioctl transports: the
/// directory fd (`DirOps::ioctl_async`, the path `fstrim(8)` uses
/// on the mount point) and a regular-file fd
/// (`FileOps::ioctl_user`). Both report the same trimmed bytes,
/// and the discards land on the driver trim hook.
fn smoke_ext2_fitrim_ioctl_paths() -> TestResult {
    use narf_filesystem::FsInstance;
    let (device, volume) = match fitrim_fixture() {
        Some(pair) => pair,
        None => return TestResult::Fail("fitrim fixture mount failed"),
    };
    let fs_bytes = volume.superblock.total_blocks() * volume.block_size() as u64;
    let input = crate::fitrim::FstrimRange {
        start: 0,
        len: fs_bytes,
        minlen: 0,
    }
    .encode();
    let root = volume.root();
    // Without CAP_SYS_ADMIN both are EPERM, and nothing is discarded.
    let _hook = CapableHook::set(|_| false);
    let ctx = FitrimTestCtx {
        input,
        output: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
    };
    let refused = Err(narf_filesystem::FsError::OperationNotPermitted);
    let by_dir = poll_once(root.ioctl_async(crate::fitrim::FITRIM, 0, &input, 24));
    let by_file = match poll_once(root.lookup_async("data")) {
        Some(Ok(file)) => poll_once(file.ioctl_user(crate::fitrim::FITRIM, 0x1000, &ctx)),
        _ => return TestResult::Fail("lookup of the fitrim fixture file failed"),
    };
    if by_dir.map(|r| r.map(|_| 0)) != Some(refused) || by_file != Some(refused) {
        return TestResult::Fail("FITRIM without CAP_SYS_ADMIN must be EPERM");
    }
    if !device.discards.lock().is_empty() {
        return TestResult::Fail("a refused FITRIM reached the device");
    }
    narf_filesystem::__test_swap_caller_capable_hook(Some(|cap| cap == 21));
    // Directory fd.
    let reply = match poll_once(root.ioctl_async(crate::fitrim::FITRIM, 0, &input, 24)) {
        Some(Ok(reply)) => reply,
        _ => return TestResult::Fail("FITRIM on the root directory fd failed"),
    };
    if reply.result != 0 || reply.output.len() != 24 {
        return TestResult::Fail("FITRIM directory reply is malformed");
    }
    let trimmed_dir = match crate::fitrim::FstrimRange::decode(&reply.output) {
        Ok(range) => range.len,
        Err(_) => return TestResult::Fail("FITRIM directory reply did not decode"),
    };
    // Regular-file fd.
    let file = match poll_once(root.lookup_async("data")) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("lookup of the fitrim fixture file failed"),
    };
    let ctx = FitrimTestCtx {
        input,
        output: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
    };
    if !matches!(
        poll_once(file.ioctl_user(crate::fitrim::FITRIM, 0x1000, &ctx)),
        Some(Ok(0))
    ) {
        return TestResult::Fail("FITRIM on the file fd failed");
    }
    let written = ctx.output.lock().clone();
    let trimmed_file = match crate::fitrim::FstrimRange::decode(&written) {
        Ok(range) => range.len,
        Err(_) => return TestResult::Fail("FITRIM file write-back did not decode"),
    };
    // Discard is idempotent — the bitmap is unchanged — so both
    // transports trim the same free set.
    if trimmed_dir == 0 || trimmed_file == 0 {
        return TestResult::Fail("FITRIM ioctl path trimmed nothing");
    }
    if trimmed_dir != trimmed_file {
        return TestResult::Fail("FITRIM directory and file transports disagree");
    }
    if device.discards.lock().is_empty() {
        return TestResult::Fail("FITRIM ioctl paths recorded no driver discard");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext2_fitrim_ioctl_paths);

/// FITRIM discards only what the bitmaps can vouch for: `noload` leaves a
/// journal that may hold files they do not show (EROFS, as `ext4_ioctl`
/// answers), as does one on another device; a `bigalloc` bitmap counts
/// clusters; and a bitmap that disagrees with its descriptor is damaged.
/// Nothing is discarded. A group of more blocks than its bitmap has bits is
/// refused at mount (`ext4_handle_clustersize`).
fn smoke_ext4_fitrim_refuses_bitmaps_it_cannot_trust() -> TestResult {
    use crate::superblock::ro_compat;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    let mut bigalloc = build_ext4_extent_image(b"x");
    put_u32(&mut bigalloc, 1024 + 28, 4); // s_log_cluster_size: 16 KiB
    put_u32(&mut bigalloc, 1024 + 36, 64 / 16); // s_clusters_per_group
    put_u32(&mut bigalloc, 1024 + 100, ro_compat::BIGALLOC);
    let mut journaled = crate::journal_tests::ext3_image(true, 1, 0x8000 | 0o600);
    let blocks = journaled.len() as u32 / 1024;
    set_free_counts(&mut journaled, blocks, 32);
    let mut external = journaled.clone();
    put_u32(&mut external, 1024 + 224, 0); // s_journal_inum
    let mut damaged = build_ext2_image(b"x");
    set_free_counts(&mut damaged, 64, 32);
    damaged[3 * 1024..4 * 1024].fill(0);
    let mut oversized = damaged.clone();
    oversized.resize(9000 * 1024, 0);
    put_u32(&mut oversized, 1024 + 4, 9000); // s_blocks_count
    put_u32(&mut oversized, 1024 + 32, 16384); // s_blocks_per_group
    if !matches!(
        poll_once(crate::volume::Ext2Volume::mount(
            RamBlockDevice::from_image(512, oversized),
            narf_lib::id::DomainId::DRIVER_0,
        )),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("a group larger than its bitmap must not mount");
    }
    let cases = [
        (journaled.clone(), true, Err(FsError::ReadOnly)),
        (external, false, Err(FsError::ReadOnly)),
        (damaged, false, Err(FsError::Corrupted)),
        (bigalloc, false, Err(FsError::Unsupported)),
        // The same filesystem with its journal loaded is trimmed.
        (journaled, false, Ok(())),
    ];
    for (image, noload, want) in cases {
        let device = alloc::sync::Arc::new(RecordingDiscardBlock {
            inner: RamBlockDevice::from_image(512, image),
            discards: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
        });
        let volume = match poll_once(crate::volume::Ext2Volume::mount_with_options(
            device.clone(),
            narf_lib::id::DomainId::DRIVER_0,
            true,
            noload,
            Default::default(),
        )) {
            Some(Ok(volume)) => volume,
            _ => return TestResult::Fail("read-only mount failed"),
        };
        let got = poll_once(volume.fitrim(0, u64::MAX, 0));
        if got.map(|r| r.map(|_| ())) != Some(want) {
            return TestResult::Fail("fitrim gave the wrong answer for its bitmaps");
        }
        if device.discards.lock().is_empty() != want.is_err() {
            return TestResult::Fail("a refused fitrim must discard nothing");
        }
        // Once the journal aborts, what it had not committed is free in the
        // bitmaps and not on disk.
        if want.is_ok() {
            device.discards.lock().clear();
            let writable = poll_once(volume.remount_read_write());
            volume.journal_abort();
            if writable != Some(Ok(()))
                || poll_once(volume.fitrim(0, u64::MAX, 0)) != Some(Err(FsError::ReadOnly))
                || !device.discards.lock().is_empty()
            {
                return TestResult::Fail("fitrim trusted the bitmaps of an aborted journal");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_fitrim_refuses_bitmaps_it_cannot_trust
);

/// #3590: the bitmap checksum covers `s_blocks_per_group / 8` bytes
/// (floor, as Linux `ext4_block_bitmap_csum_set` and e2fsprogs hash
/// it), not the ceil. A crafted 63-blocks-per-group volume signed the
/// Linux way allocates; hashing the eighth byte too would fail the
/// checksum and quarantine the only group.
fn smoke_ext4_bitmap_csum_length_is_floor() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;
    let mut img = build_ext4_extent_image(b"x");
    if sign_ext4_metadata_csum_fixture(&mut img).is_err() {
        return TestResult::Fail("could not sign the metadata_csum fixture");
    }
    // 63 blocks per group: the checksum covers 7 bitmap bytes.
    put_u32(&mut img, 1024 + 32, 63);
    let sb = match Superblock::parse(&img[1024..2048]) {
        Some(sb) => sb,
        None => return TestResult::Fail("crafted superblock did not parse"),
    };
    let bitmap = img[3 * 1024..3 * 1024 + 7].to_vec();
    if write_bitmap_checksum(&sb, &mut img[2 * 1024..2 * 1024 + 32], &bitmap, false).is_none()
        || write_group_desc_checksum(&sb, 0, &mut img[2 * 1024..2 * 1024 + 32]).is_none()
        || write_superblock_checksum(&sb, &mut img[1024..2048]).is_none()
    {
        return TestResult::Fail("could not re-sign the 63-per-group fixture");
    }
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(crate::volume::Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("63-blocks-per-group volume did not mount"),
    };
    // First free bit is 11, absolute block 12.
    if poll_once(volume.alloc_block()) != Some(Ok(12)) {
        return TestResult::Fail("allocation refused a Linux-signed bitmap checksum");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_bitmap_csum_length_is_floor);

/// #3590: FITRIM on a `BLOCK_UNINIT` group trims the computed bitmap
/// (`ext4_init_block_bitmap`, as Linux `ext4_read_block_bitmap` gives
/// `ext4_trim_fs`), not the unwritten on-disk bytes — and writes no
/// metadata doing it, so the flag and the garbage bitmap survive.
fn smoke_ext4_fitrim_block_uninit_group() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;
    let mut img = build_ext4_extent_image(b"x");
    if sign_ext4_metadata_csum_fixture(&mut img).is_err() {
        return TestResult::Fail("could not sign the metadata_csum fixture");
    }
    // Group 0 holds blocks 1..=63; the computed bitmap marks the base
    // metadata (bits 0,1), both bitmaps (2,3) and the inode table
    // (4..=7) used, leaving 55 free. Say so, set BLOCK_UNINIT, and
    // leave the on-disk bitmap all-ones garbage.
    put_u16(&mut img, 2 * 1024 + 12, 55);
    put_u16(&mut img, 2 * 1024 + 18, super::group_desc::BG_BLOCK_UNINIT);
    img[3 * 1024..4 * 1024].fill(0xff);
    let sb = match Superblock::parse(&img[1024..2048]) {
        Some(sb) => sb,
        None => return TestResult::Fail("fixture superblock did not parse"),
    };
    if write_group_desc_checksum(&sb, 0, &mut img[2 * 1024..2 * 1024 + 32]).is_none() {
        return TestResult::Fail("could not re-sign the group descriptor");
    }
    let device = alloc::sync::Arc::new(RecordingDiscardBlock {
        inner: RamBlockDevice::from_image(512, img),
        discards: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
    });
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device.clone(),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("BLOCK_UNINIT volume did not mount"),
    };
    let fs_bytes = volume.superblock.total_blocks() * volume.block_size() as u64;
    if poll_once(volume.fitrim(0, fs_bytes, 0)) != Some(Ok(55 * 1024)) {
        return TestResult::Fail("FITRIM did not trim the computed uninit bitmap");
    }
    // Free blocks are 9..=63, in 512-byte device LBAs 18..=127.
    if !discards_cover(&device.discards.lock(), 18, 110) {
        return TestResult::Fail("FITRIM discards do not cover the uninit free run");
    }
    drop(volume);
    let after = device.inner.snapshot();
    if after[3 * 1024..4 * 1024].iter().any(|&b| b != 0xff)
        || u16::from_le_bytes([after[2 * 1024 + 18], after[2 * 1024 + 19]])
            & super::group_desc::BG_BLOCK_UNINIT
            == 0
    {
        return TestResult::Fail("FITRIM wrote metadata for an uninit group");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_fitrim_block_uninit_group);

/// #3590: a free-count clamp is recorded, not silent. With
/// `s_free_blocks_count` stale at zero the allocation still proceeds
/// on the authoritative bitmap and the count stays clamped at zero,
/// but the clean unmount leaves `EXT2_ERROR_FS` set for e2fsck.
fn smoke_ext4_free_count_drift_is_recorded() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;
    let mut img = clean_ext4_extent_image(b"x");
    put_u32(&mut img, 1024 + 12, 0); // s_free_blocks_count, stale
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(crate::volume::Ext2Volume::mount(
        device.clone(),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("stale-counter volume did not mount"),
    };
    if !matches!(poll_once(volume.alloc_block()), Some(Ok(_))) {
        return TestResult::Fail("allocation on a stale zero counter was refused");
    }
    if !matches!(poll_once(volume.remount_read_only()), Some(Ok(()))) {
        return TestResult::Fail("remount read-only failed");
    }
    drop(volume);
    let after = device.snapshot();
    let free = u32::from_le_bytes([
        after[1024 + 12],
        after[1024 + 13],
        after[1024 + 14],
        after[1024 + 15],
    ]);
    if free != 0 {
        return TestResult::Fail("clamped free count did not stay at zero");
    }
    if sb_on(&device).state & super::superblock::EXT2_ERROR_FS == 0 {
        return TestResult::Fail("free-count drift was absorbed silently");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_free_count_drift_is_recorded);

/// #3590: `xattr_store` stores `i_blocks` through
/// `ext4_inode_blocks_set` (low half, high half, `EXT4_HUGE_FILE_FL`)
/// like the `write_inode` funnel, instead of the low half alone over
/// the raw slot's stale high half and flag. An inode counting in
/// filesystem blocks under the flag comes back counting sectors with
/// the flag clear and the high half rewritten, xattr block included.
fn smoke_ext4_xattr_store_encodes_i_blocks_huge_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    const DATA_INODE: usize = 5 * 1024 + 11 * 128;
    let mut img = build_ext2_image(b"data");
    put_u32(
        &mut img,
        1024 + 100,
        super::superblock::ro_compat::HUGE_FILE,
    );
    // i_blocks = (1 << 32) | 2 filesystem blocks under HUGE_FILE_FL:
    // ((1 << 32) + 2) << 1 sectors at 1 KiB blocks. The xattr block
    // adds 2 sectors, so the stored count is (2 << 32) | 6 sectors,
    // flag clear.
    put_u32(&mut img, DATA_INODE + 28, 2);
    put_u16(&mut img, DATA_INODE + 116, 1);
    put_u32(&mut img, DATA_INODE + 32, super::inode::I_FLAGS_HUGE_FILE);
    let device = RamBlockDevice::from_image(512, img);
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if !matches!(poll_once(file.set_xattr("user.k", b"v", 0)), Some(Ok(()))) {
        return TestResult::Fail("setxattr on a huge-file inode failed");
    }
    drop((file, volume));
    let after = device.snapshot();
    let lo = u32::from_le_bytes([
        after[DATA_INODE + 28],
        after[DATA_INODE + 29],
        after[DATA_INODE + 30],
        after[DATA_INODE + 31],
    ]);
    let high = u16::from_le_bytes([after[DATA_INODE + 116], after[DATA_INODE + 117]]);
    let flags = u32::from_le_bytes([
        after[DATA_INODE + 32],
        after[DATA_INODE + 33],
        after[DATA_INODE + 34],
        after[DATA_INODE + 35],
    ]);
    if lo != 6 || high != 2 || flags & super::inode::I_FLAGS_HUGE_FILE != 0 {
        return TestResult::Fail("xattr_store left a stale i_blocks high half or flag");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_xattr_store_encodes_i_blocks_huge_file
);

// ── Superblock lifecycle and the write gate (`volume::sb_state`) ─────

fn sb_bytes_with(f: impl FnOnce(&mut [u8])) -> Option<super::superblock::Superblock> {
    let mut b = alloc::vec![0u8; 1024];
    b[56..58].copy_from_slice(&crate::EXT2_SUPER_MAGIC.to_le_bytes());
    put_u16(&mut b, 0x3a, super::superblock::EXT2_VALID_FS);
    f(&mut b);
    super::superblock::Superblock::parse(&b)
}

fn smoke_ext4_rw_gate_rules() -> TestResult {
    use crate::superblock::{compat, incompat, ro_compat, EXT2_ERROR_FS};
    use crate::volume::sb_state::{rw_refusal, GateProfile as P};
    let gate = |f: &dyn Fn(&mut [u8]), j: bool, p: P| {
        sb_bytes_with(|b| f(b)).map(|sb| rw_refusal(&sb, j, p).is_some())
    };
    let none = |_: &mut [u8]| {};
    // (superblock edit, journal clean, profile, refused, rule)
    type Case<'a> = (&'a dyn Fn(&mut [u8]), bool, P, bool, &'static str);
    let cases: [Case<'_>; 12] = [
        (
            &none,
            false,
            P::RootRw,
            false,
            "a clean filesystem is writable",
        ),
        (
            &|b| put_u32(b, 100, 0x8000_0000),
            true,
            P::Default,
            true,
            "unknown ro_compat",
        ),
        (
            &|b| put_u32(b, 100, ro_compat::GDT_CSUM),
            true,
            P::Default,
            true,
            "legacy gdt_csum",
        ),
        (
            &|b| put_u32(b, 96, incompat::RECOVER),
            false,
            P::Default,
            true,
            "dirty journal",
        ),
        (
            &|b| put_u32(b, 96, incompat::RECOVER),
            true,
            P::Default,
            false,
            "stale RECOVER",
        ),
        (
            &|b| put_u32(b, 100, ro_compat::ORPHAN_PRESENT),
            true,
            P::Default,
            false,
            "orphans: the mount finishes them",
        ),
        (
            &|b| put_u32(b, 100, ro_compat::ORPHAN_PRESENT),
            true,
            P::Default,
            false,
            "stale ORPHAN_PRESENT",
        ),
        (
            &|b| put_u32(b, 0xe8, 12),
            true,
            P::Default,
            false,
            "s_last_orphan: the mount finishes it",
        ),
        (
            &|b| {
                put_u32(b, 92, compat::DIR_INDEX);
                b[0xfc] = 3;
            },
            true,
            P::Default,
            true,
            "an unknown default hash",
        ),
        (
            &|b| put_u16(b, 0x3a, 1 | EXT2_ERROR_FS),
            true,
            P::Default,
            false,
            "errors, Linux rules",
        ),
        (
            &|b| put_u16(b, 0x3a, 1 | EXT2_ERROR_FS),
            true,
            P::RootRw,
            true,
            "errors under root-rw",
        ),
        (
            &|b| put_u16(b, 0x3a, 0),
            true,
            P::RootRw,
            true,
            "unclean under root-rw",
        ),
    ];
    for (f, j, p, refused, _why) in cases {
        if gate(f, j, p) != Some(refused) {
            return TestResult::Fail("the write gate disagrees with its rule");
        }
    }
    // Without root-rw an unclean filesystem mounts as Linux mounts it.
    if gate(&|b| put_u16(b, 0x3a, 0), true, P::Default) != Some(false) {
        return TestResult::Fail("Linux mounts an unchecked filesystem read-write");
    }
    // What the refusal means for a read-write request, as Linux decides it.
    use crate::volume::sb_state::Refusal;
    let kind = |ro_bits: u32| {
        sb_bytes_with(|b| put_u32(b, 100, ro_bits)).and_then(|sb| rw_refusal(&sb, true, P::Default))
    };
    if kind(ro_compat::READONLY | 0x8000_0000) != Some(Refusal::ReadOnlyFeature) {
        return TestResult::Fail("READONLY mounts read-only before anything else is checked");
    }
    if !matches!(kind(0x8000_0000), Some(Refusal::Unsupported(_))) {
        return TestResult::Fail("a feature Linux does not know is EINVAL for read-write");
    }
    if !matches!(kind(ro_compat::QUOTA), Some(Refusal::Gate(_))) {
        return TestResult::Fail("quota is a feature Linux writes and NARF does not: EROFS");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rw_gate_rules);

/// The extent fixture as a filesystem Linux unmounted cleanly
/// (`s_state = EXT2_VALID_FS`).
fn clean_ext4_extent_image(data: &[u8]) -> Vec<u8> {
    let mut img = build_ext4_extent_image(data);
    put_u16(&mut img, 1024 + 0x3a, super::superblock::EXT2_VALID_FS);
    img
}

fn sb_on(device: &narf_block::ram::RamBlockDevice) -> super::superblock::Superblock {
    let img = device.snapshot();
    super::superblock::Superblock::parse(&img[1024..2048]).expect("superblock")
}

fn sb_u16(device: &narf_block::ram::RamBlockDevice, at: usize) -> u16 {
    let img = device.snapshot();
    u16::from_le_bytes([img[1024 + at], img[1024 + at + 1]])
}

fn smoke_ext4_rw_mount_marks_dirty_and_remount_ro_clean() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{sb_flags::RDONLY, FsInstance};
    use narf_lib::id::DomainId;

    use crate::superblock::{EXT2_FLAGS_SIGNED_HASH, EXT2_FLAGS_UNSIGNED_HASH, EXT2_VALID_FS};
    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, clean_ext4_extent_image(b"lifecycle"));
    let before = sb_on(&device);
    let mounts = sb_u16(&device, 0x34);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    if !before.is_clean() || volume.is_read_only() {
        return TestResult::Fail("a clean fixture must mount read-write");
    }
    // ext4_setup_super without a journal: not clean, one more mount, a
    // recorded hash signedness, the default maximal mount count.
    let dirty = sb_on(&device);
    if dirty.state & EXT2_VALID_FS != 0 || sb_u16(&device, 0x34) != mounts.wrapping_add(1) {
        return TestResult::Fail("a read-write mount must clear VALID_FS and count the mount");
    }
    if dirty.flags & (EXT2_FLAGS_SIGNED_HASH | EXT2_FLAGS_UNSIGNED_HASH) == 0
        || sb_u16(&device, 0x36) == 0
    {
        return TestResult::Fail("the mount must record hash signedness and a max mount count");
    }
    if poll_once(volume.root().syncfs())
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("syncfs failed");
    }
    if sb_on(&device).state & EXT2_VALID_FS != 0 {
        return TestResult::Fail("syncfs must not mark the filesystem clean");
    }
    // Remount read-only: clean again, and writes are refused.
    if !matches!(
        poll_once(volume.reconfigure_sb_async(RDONLY, RDONLY, "")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("remount read-only failed");
    }
    if sb_on(&device).state != before.state || !volume.always_read_only() {
        return TestResult::Fail("remount read-only must restore s_state and stop writing");
    }
    if !matches!(
        poll_once(volume.root().create("after-ro")),
        Some(Err(narf_filesystem::FsError::ReadOnly))
    ) {
        return TestResult::Fail("a read-only remount must refuse writes with EROFS");
    }
    // Back to read-write, then the last reference drops: clean again.
    if !matches!(
        poll_once(volume.reconfigure_sb_async(0, RDONLY, "")),
        Some(Ok(()))
    ) {
        return TestResult::Fail("remount read-write failed");
    }
    if sb_on(&device).state & EXT2_VALID_FS != 0 {
        return TestResult::Fail("remount read-write must mark the filesystem dirty again");
    }
    drop(volume);
    if sb_on(&device).state != before.state {
        return TestResult::Fail("the last unmount must mark the filesystem clean");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_rw_mount_marks_dirty_and_remount_ro_clean
);

/// A RAM disk whose writes and flushes, once `delay` is set, pend a
/// few polls before completing — a device whose completion arrives by
/// interrupt, not synchronously in the poll that submitted it.
struct SlowRam {
    inner: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
    delay: core::sync::atomic::AtomicBool,
    pends: core::sync::atomic::AtomicUsize,
}

impl SlowRam {
    async fn pend(&self) {
        use core::sync::atomic::Ordering;
        if !self.delay.load(Ordering::Acquire) {
            return;
        }
        for _ in 0..3 {
            let mut done = false;
            core::future::poll_fn(|cx| {
                if done {
                    core::task::Poll::Ready(())
                } else {
                    done = true;
                    self.pends.fetch_add(1, Ordering::AcqRel);
                    cx.waker().wake_by_ref();
                    core::task::Poll::Pending
                }
            })
            .await;
        }
    }
}

impl narf_block::BlockDevice for SlowRam {
    fn logical_block_size(&self) -> u32 {
        narf_block::BlockDevice::logical_block_size(&*self.inner)
    }
    fn physical_block_size(&self) -> u32 {
        narf_block::BlockDevice::physical_block_size(&*self.inner)
    }
    fn capacity_blocks(&self) -> u64 {
        narf_block::BlockDevice::capacity_blocks(&*self.inner)
    }
    fn supports(&self, f: narf_block::BlockFeature) -> bool {
        narf_block::BlockDevice::supports(&*self.inner, f)
    }
    fn is_read_only(&self) -> bool {
        false
    }
    async fn submit(&self, req: narf_block::BlockRequest) -> narf_block::BlockCompletion {
        if matches!(req.op, narf_block::BlockOp::Write { .. }) {
            self.pend().await;
        }
        narf_block::BlockDevice::submit(&*self.inner, req).await
    }
    async fn flush(&self) {
        self.pend().await;
        narf_block::BlockDevice::flush(&*self.inner).await;
    }
    async fn discard(&self, r: narf_block::LbaRange) {
        narf_block::BlockDevice::discard(&*self.inner, r).await;
    }
    async fn cancel(&self, tag: u64) -> narf_block::CancelResult {
        narf_block::BlockDevice::cancel(&*self.inner, tag).await
    }
}

/// The last reference dropping drives the flush and `mark_clean` to
/// completion even when they pend: polling the future once and
/// abandoning it mid-commit left `RECOVER` set, so the next boot
/// recovered the journal after an orderly unmount.
fn smoke_ext4_drop_drives_pending_mark_clean_to_completion() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::superblock::incompat;
    use crate::volume::Ext2Volume;

    let mut image = crate::journal_tests::ext3_image(false, 1, 0x8000 | 0o600);
    crate::journal_tests::empty_log(&mut image);
    let ram = RamBlockDevice::from_image(512, image);
    let device = Arc::new(SlowRam {
        inner: ram.clone(),
        delay: AtomicBool::new(false),
        pends: AtomicUsize::new(0),
    });
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("journaled mount failed"),
    };
    if volume.is_read_only() {
        return TestResult::Fail("the fixture must mount read-write");
    }
    let recover = |ram: &RamBlockDevice| {
        let img = ram.snapshot();
        u32::from_le_bytes(img[1024 + 96..1024 + 100].try_into().unwrap()) & incompat::RECOVER != 0
    };
    if !recover(&ram) {
        return TestResult::Fail("a journaled read-write mount must set RECOVER");
    }
    // From here every write and flush pends before completing, as an
    // interrupt-driven device's do. The drop must wait them out.
    device.delay.store(true, Ordering::Release);
    drop(volume);
    if device.pends.load(Ordering::Acquire) == 0 {
        return TestResult::Fail("the fixture device never pended; the test proves nothing");
    }
    if recover(&ram) {
        return TestResult::Fail("Drop abandoned the pending mark_clean; RECOVER stayed set");
    }
    let img = ram.snapshot();
    let jsb = &img[16 * 1024..16 * 1024 + 1024];
    if u32::from_be_bytes(jsb[0x1C..0x20].try_into().unwrap()) != 0 {
        return TestResult::Fail("the clean unmount must leave the log empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_drop_drives_pending_mark_clean_to_completion
);

/// `s_mount_state` semantics: a filesystem mounted with `EXT4_VALID_FS`
/// clear (unchecked) keeps it clear after a clean unmount, while
/// `RECOVER` is cleared — journal replay does not revalidate the
/// filesystem, and Linux restores the mount-time state verbatim
/// (`ext4_put_super`), so e2fsck is still recommended.
fn smoke_ext4_unchecked_mount_state_survives_clean_unmount() -> TestResult {
    use narf_block::disk_policy::{self, DiskPolicy};
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::superblock::{incompat, EXT2_VALID_FS};
    use crate::volume::Ext2Volume;

    let mut image = crate::journal_tests::ext3_image(false, 1, 0x8000 | 0o600);
    crate::journal_tests::empty_log(&mut image);
    // s_state: unchecked.
    put_u16(&mut image, 1024 + 0x3a, 0);
    // Linux mounts an unchecked filesystem read-write with a warning;
    // the root-rw gate would refuse it, so name the default profile.
    disk_policy::__set_policy_for_test(Some(DiskPolicy::All));
    let device = RamBlockDevice::from_image(512, image);
    let volume = poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0));
    let read_only = match &volume {
        Some(Ok(v)) => Some(v.is_read_only()),
        _ => None,
    };
    drop(volume);
    disk_policy::__set_policy_for_test(None);
    let Some(read_only) = read_only else {
        return TestResult::Fail("unchecked journaled mount failed");
    };
    if read_only {
        return TestResult::Fail("an unchecked filesystem must mount read-write by default");
    }
    let img = device.snapshot();
    let incompat_bits = u32::from_le_bytes(img[1024 + 96..1024 + 100].try_into().unwrap());
    if incompat_bits & incompat::RECOVER != 0 {
        return TestResult::Fail("the clean unmount must clear RECOVER");
    }
    if sb_on(&device).state & EXT2_VALID_FS != 0 {
        return TestResult::Fail(
            "a clean unmount must not revalidate an unchecked filesystem (s_mount_state)",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_unchecked_mount_state_survives_clean_unmount
);

fn smoke_ext4_fs_error_records_and_root_rw_stops_writing() -> TestResult {
    use narf_block::disk_policy::{self, DiskPolicy};
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::superblock::EXT2_ERROR_FS;
    use crate::volume::sb_state::ErrorSite;
    use crate::volume::Ext2Volume;

    let run = |policy| {
        disk_policy::__set_policy_for_test(Some(policy));
        let device = RamBlockDevice::from_image(512, clean_ext4_extent_image(b"errors"));
        let volume = poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0))?.ok()?;
        poll_once(volume.fs_error(ErrorSite {
            func: "smoke_test",
            ino: 12,
            block: 7,
            errno: narf_lib::errno::EUCLEAN,
        }))?;
        let ro = volume.always_read_only();
        let img = device.snapshot();
        let count = u32::from_le_bytes(img[1024 + 0x194..1024 + 0x198].try_into().ok()?);
        let func = img[1024 + 0x1a8..1024 + 0x1a8 + 10].to_vec();
        let code = img[1024 + 0x27a];
        drop(volume);
        Some((ro, count, func, code, sb_on(&device).state))
    };
    let root_rw = run(DiskPolicy::RootRw);
    let default = run(DiskPolicy::All);
    disk_policy::__set_policy_for_test(None);
    let (Some(root_rw), Some(default)) = (root_rw, default) else {
        return TestResult::Fail("mount or fs_error failed");
    };
    if root_rw.1 != 1 || root_rw.2 != b"smoke_test" || root_rw.3 != 5 {
        return TestResult::Fail(
            "the error count, function and EXT4_ERR_EFSCORRUPTED must be recorded",
        );
    }
    if !root_rw.0 || default.0 {
        return TestResult::Fail("root-rw stops writing after an error; errors=continue does not");
    }
    if root_rw.4 & EXT2_ERROR_FS == 0 || default.4 & EXT2_ERROR_FS == 0 {
        return TestResult::Fail("EXT4_ERROR_FS must survive the unmount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_fs_error_records_and_root_rw_stops_writing
);

/// A superblock state write (`fs_error`'s FUA record) must not make the
/// running journal transaction's uncommitted counters durable: a file
/// created in the transaction has already decremented the running copy's
/// `s_free_inodes_count`, but the device superblock keeps the committed
/// count until the commit, or a power cut leaves e2fsck a free count that
/// disagrees with the inode bitmap ("Free inodes count wrong").
fn smoke_ext4_fs_error_does_not_leak_uncommitted_counters() -> TestResult {
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::sb_state::ErrorSite;
    use crate::volume::Ext2Volume;

    // The journal fixture leaves the superblock free counts zero; seed
    // them so the create's decrement is visible when it commits. The
    // group descriptor's counts need the same seeding: the allocator
    // skips a group whose descriptor counts nothing free
    // (`ext4_mb_good_group`), so superblock counts alone left the
    // create with nowhere to allocate.
    let mut img = build_ext3_stale_recover_image();
    img[1024 + 12..1024 + 16].copy_from_slice(&100u32.to_le_bytes());
    img[1024 + 16..1024 + 20].copy_from_slice(&20u32.to_le_bytes());
    img[2048 + 12..2048 + 14].copy_from_slice(&100u16.to_le_bytes());
    img[2048 + 14..2048 + 16].copy_from_slice(&20u16.to_le_bytes());
    let disk = CountingMemDisk::new(img);
    let volume = match poll_once(Ext2Volume::mount(
        narf_block::SyncBlock::new(
            disk.clone() as narf_lib::tcb_arena::TcbArc<dyn narf_block::BlockDeviceSync>
        ),
        DomainId::DRIVER_0,
    )) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("journaled mount failed"),
    };
    let free_inodes = |disk: &CountingMemDisk| {
        let img = disk.snapshot();
        u32::from_le_bytes(img[1024 + 16..1024 + 20].try_into().unwrap())
    };
    let committed = free_inodes(&disk);
    if !matches!(poll_once(volume.root().create("uncommitted")), Some(Ok(_))) {
        return TestResult::Fail("create in the running transaction failed");
    }
    if free_inodes(&disk) != committed {
        return TestResult::Fail("the create must not reach the device before the commit");
    }
    if poll_once(volume.fs_error(ErrorSite {
        func: "smoke_test",
        ino: 12,
        block: 7,
        errno: narf_lib::errno::EUCLEAN,
    }))
    .is_none()
    {
        return TestResult::Fail("fs_error did not complete");
    }
    let img = disk.snapshot();
    let errors = u32::from_le_bytes(img[1024 + 0x194..1024 + 0x198].try_into().unwrap());
    if errors != 1 {
        return TestResult::Fail("the error record must still reach the device with FUA");
    }
    if free_inodes(&disk) != committed {
        return TestResult::Fail(
            "fs_error leaked the uncommitted s_free_inodes_count to the device",
        );
    }
    // The commit carries both the counter and the error record.
    if poll_once(volume.root().syncfs())
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("syncfs failed");
    }
    if free_inodes(&disk) != committed - 1 {
        return TestResult::Fail("the commit must land the counter exactly once");
    }
    let img = disk.snapshot();
    let errors = u32::from_le_bytes(img[1024 + 0x194..1024 + 0x198].try_into().unwrap());
    if errors != 1 {
        return TestResult::Fail("the checkpoint must not put back the pre-error superblock");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_fs_error_does_not_leak_uncommitted_counters
);

fn smoke_ext4_refused_rw_mount_writes_nothing() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    // A feature NARF cannot write (quota): read-only, and not one byte of
    // the image changes, the gate's own repair included.
    let mut img = clean_ext4_extent_image(b"refused");
    let ro_bits = u32::from_le_bytes(img[1024 + 0x64..1024 + 0x68].try_into().unwrap());
    put_u32(
        &mut img,
        1024 + 0x64,
        ro_bits | super::superblock::ro_compat::QUOTA,
    );
    let device = RamBlockDevice::from_image(512, img);
    let before = device.snapshot();
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let ro = volume.is_read_only();
    let refusal = volume.refusal();
    drop(volume);
    if !ro || refusal.is_none() {
        return TestResult::Fail("quota must refuse read-write, with a reason");
    }
    if device.snapshot() != before {
        return TestResult::Fail("a refused read-write mount must write nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_refused_rw_mount_writes_nothing
);

// ── Lazily initialized groups (`volume::uninit`) ─────────────────────

fn smoke_ext4_uninit_group_layout_follows_linux() -> TestResult {
    use crate::group_desc::GroupDesc;
    use crate::superblock::{compat, ro_compat};
    use crate::volume::uninit::{
        base_meta_blocks, blocks_in_group, free_bits, gdt_blocks, has_super, init_block_bitmap,
        init_inode_bitmap,
    };
    // 4 KiB blocks, 32768 blocks and 8192 inodes per group, 100 groups plus a
    // short last one, 64-byte descriptors, 256-byte inodes, 63 reserved GDT
    // blocks, sparse_super: mke2fs's defaults for a 13 GiB filesystem.
    let sb = match sb_bytes_with(|b| {
        put_u32(b, 4, 100 * 32768 + 1000); // s_blocks_count
        put_u32(b, 24, 2); // s_log_block_size → 4096
        put_u32(b, 32, 32768);
        put_u32(b, 40, 8192);
        put_u32(b, 76, 1);
        put_u16(b, 88, 256);
        put_u32(b, 96, super::superblock::incompat::SIXTYFOURBIT);
        put_u32(b, 100, ro_compat::SPARSE_SUPER | ro_compat::METADATA_CSUM);
        put_u16(b, 0xce, 63);
        put_u16(b, 254, 64);
    }) {
        Some(sb) => sb,
        None => return TestResult::Fail("superblock fixture"),
    };
    // ext4_bg_has_super: 0, 1, and powers of 3, 5 and 7.
    let with_super: alloc::vec::Vec<u32> = (0..100).filter(|&g| has_super(&sb, g)).collect();
    if with_super != [0, 1, 3, 5, 7, 9, 25, 27, 49, 81] {
        return TestResult::Fail("sparse_super backups are 0, 1 and powers of 3, 5, 7");
    }
    // 101 groups of 64-byte descriptors fill two 4 KiB blocks.
    if gdt_blocks(&sb) != 2
        || base_meta_blocks(&sb, 3) != 1 + 2 + 63
        || base_meta_blocks(&sb, 2) != 0
    {
        return TestResult::Fail(
            "base metadata is superblock + GDT + reserved GDT, in backup groups",
        );
    }
    if blocks_in_group(&sb, 100) != 1000 || blocks_in_group(&sb, 99) != 32768 {
        return TestResult::Fail("the last group is short");
    }
    // sparse_super2 names its two backups.
    let sb2 = sb_bytes_with(|b| {
        put_u32(b, 4, 100 * 32768 + 1000);
        put_u32(b, 24, 2);
        put_u32(b, 32, 32768);
        put_u32(b, 40, 8192);
        put_u32(b, 76, 1);
        put_u32(b, 92, compat::SPARSE_SUPER2);
        put_u32(b, 0x24c, 1);
        put_u32(b, 0x250, 99);
    });
    let Some(sb2) = sb2 else {
        return TestResult::Fail("sparse_super2 fixture");
    };
    if (0..101)
        .filter(|&g| has_super(&sb2, g))
        .collect::<alloc::vec::Vec<_>>()
        != [0, 1, 99]
    {
        return TestResult::Fail("sparse_super2 backups are the groups s_backup_bgs names");
    }
    // A flex_bg group whose bitmaps and inode table live in group 0: only
    // the superblock copy and descriptor tables are used, plus nothing past
    // the end; a short last group marks its tail used.
    let elsewhere = GroupDesc {
        block_bitmap: 1000,
        inode_bitmap: 1100,
        inode_table: 1200,
        free_blocks_count: 0,
        free_inodes_count: 0,
        used_dirs_count: 0,
        flags: 0,
        itable_unused: 0,
    };
    let Some(g3) = init_block_bitmap(&sb, 3, &elsewhere) else {
        return TestResult::Fail("init_block_bitmap refused a valid group");
    };
    if free_bits(&g3, 32768) != 32768 - 66 || g3[0] != 0xff || g3[66 / 8] & (1 << (66 % 8)) != 0 {
        return TestResult::Fail("a backup group's base metadata, and nothing else, is in use");
    }
    let Some(last) = init_block_bitmap(&sb, 100, &elsewhere) else {
        return TestResult::Fail("init_block_bitmap refused the last group");
    };
    if free_bits(&last, 32768) != 1000 {
        return TestResult::Fail("the bits past a short group's end are in use");
    }
    // Its own bitmaps and inode table, when inside the group, are in use.
    let first = 2 * 32768u64;
    let own = GroupDesc {
        block_bitmap: first,
        inode_bitmap: first + 1,
        inode_table: first + 2,
        ..elsewhere
    };
    let Some(g2) = init_block_bitmap(&sb, 2, &own) else {
        return TestResult::Fail("init_block_bitmap refused an own-metadata group");
    };
    // 8192 inodes of 256 bytes are 512 table blocks.
    if free_bits(&g2, 32768) != 32768 - 2 - 512 {
        return TestResult::Fail("a group's own bitmaps and inode table are in use");
    }
    let inodes = init_inode_bitmap(&sb);
    if free_bits(&inodes, 8192) != 8192 || free_bits(&inodes, 4096 * 8) != 8192 {
        return TestResult::Fail("an INODE_UNINIT bitmap is all free, padding set");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_uninit_group_layout_follows_linux
);

/// `i_block` of the extent fixture's `data` (inode 12, 128-byte inodes).
const DATA_IBLOCK: usize = 5 * 1024 + 11 * 128 + 40;

/// `__ext4_ext_check` before an extent change: a leaf whose tail checksum
/// fails refuses the write with EFSBADCRC (`BadChecksum`); one whose first
/// extent does not start at its index key refuses with EFSCORRUPTED
/// (`Corrupted`). Either way nothing is allocated and the error is recorded
/// in the superblock (`ERROR_FS`, `s_error_count`).
fn smoke_ext4_extent_write_checks_the_tree_first() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    for csum in [true, false] {
        let mut image = clean_ext4_extent_image(b"x");
        if csum && sign_ext4_metadata_csum_fixture(&mut image).is_err() {
            return TestResult::Fail("could not sign the metadata_csum fixture");
        }
        let device = RamBlockDevice::from_image(512, image);
        let (volume, file) = match mount_ext4_data(device.clone()) {
            Ok(v) => v,
            Err(e) => return TestResult::Fail(e),
        };
        for block in [2u64, 4, 6, 8] {
            if !matches!(poll_once(file.write(block * 1024, b"e")), Some(Ok(1))) {
                return TestResult::Fail("writing extents into holes failed");
            }
        }
        // Unmount syncs: the grown tree's root is in the deferred inode.
        if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
            return TestResult::Fail("sync before remount failed");
        }
        drop(file);
        drop(volume);
        let mut img = device.snapshot();
        if u16::from_le_bytes([img[DATA_IBLOCK + 6], img[DATA_IBLOCK + 7]]) != 1 {
            return TestResult::Fail("five extents should have grown the tree to depth 1");
        }
        let leaf_no = u32::from_le_bytes([
            img[DATA_IBLOCK + 16],
            img[DATA_IBLOCK + 17],
            img[DATA_IBLOCK + 18],
            img[DATA_IBLOCK + 19],
        ]);
        let leaf = leaf_no as usize * 1024;
        let want = if csum {
            // An unused entry slot: inside what the tail checksum covers.
            img[leaf + 12 + 12 * 40] ^= 1;
            FsError::BadChecksum
        } else {
            // The first extent no longer starts at its index key, 0.
            put_u32(&mut img, leaf + 12, 1);
            FsError::Corrupted
        };
        let used = count_used_blocks(&img);
        let device = RamBlockDevice::from_image(512, img);
        let (volume, file) = match mount_ext4_data(device.clone()) {
            Ok(v) => v,
            Err(e) => return TestResult::Fail(e),
        };
        let got = poll_once(file.write(10 * 1024, b"z"));
        drop(file);
        drop(volume);
        if got != Some(Err(want)) {
            return TestResult::Fail(if csum {
                "a write into a leaf with a bad tail checksum must be EBADMSG"
            } else {
                "a write into a leaf whose first key is not its index's must be EUCLEAN"
            });
        }
        let after = device.snapshot();
        if count_used_blocks(&after) != used {
            return TestResult::Fail("a refused extent change allocated a block");
        }
        let error_count = u32::from_le_bytes([
            after[1024 + 0x194],
            after[1024 + 0x195],
            after[1024 + 0x196],
            after[1024 + 0x197],
        ]);
        if sb_on(&device).state & super::superblock::EXT2_ERROR_FS == 0 || error_count == 0 {
            return TestResult::Fail("a damaged extent tree was not recorded in the superblock");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_write_checks_the_tree_first
);

/// An extent insert whose tree cannot grow (ENOSPC for the new leaf block
/// after the data block was taken) frees the data block and leaves the
/// inode as it was: the bitmap and the descriptor's count match the state
/// before the write, `i_blocks` is unchanged, the file reads as before.
fn smoke_ext4_extent_grow_enospc_frees_the_data_block() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    let mut image = clean_ext4_extent_image(b"x");
    // Five free blocks (59..=63): three take the root to its four extents,
    // the fourth is the data block of the write that cannot grow the tree,
    // and an ordinary allocation leaves the fifth (2% of 64 blocks).
    for bit in 11..58usize {
        image[3 * 1024 + bit / 8] |= 1 << (bit % 8);
    }
    set_free_counts(&mut image, 64, 32);
    let device = RamBlockDevice::from_image(512, image);
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    for block in [2u64, 4, 6] {
        if !matches!(poll_once(file.write(block * 1024, b"e")), Some(Ok(1))) {
            return TestResult::Fail("writing extents into holes failed");
        }
    }
    // Persist the seeded tree first: allocating writes defer the inode,
    // and the snapshots below compare on-disk state.
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync after seeding failed");
    }
    let before = device.snapshot();
    let blocks_before = file.stat().blocks;
    if poll_once(file.write(8 * 1024, b"f")) != Some(Err(FsError::NoSpace)) {
        return TestResult::Fail("an extent insert that cannot grow the tree must be ENOSPC");
    }
    if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync before remount failed");
    }
    drop(file);
    drop(volume);
    let after = device.snapshot();
    if count_used_blocks(&after) != count_used_blocks(&before) {
        return TestResult::Fail("the data block of the refused insert leaked");
    }
    if after[2048 + 12..2048 + 14] != before[2048 + 12..2048 + 14] {
        return TestResult::Fail("the descriptor's free count drifted from the bitmap");
    }
    if after[DATA_IBLOCK..DATA_IBLOCK + 60] != before[DATA_IBLOCK..DATA_IBLOCK + 60] {
        return TestResult::Fail("the refused insert changed the extent root");
    }
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if file.stat().blocks != blocks_before {
        return TestResult::Fail("i_blocks counts the refused insert's block");
    }
    let mut got = vec![0u8; 9 * 1024];
    let n = match poll_once(file.read(0, &mut got)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("reading the file back failed"),
    };
    if n != 6 * 1024 + 1 || got[0] != b'x' || got[2048] != b'e' || got[6 * 1024] != b'e' {
        return TestResult::Fail("the file changed after a refused insert");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_grow_enospc_frees_the_data_block
);

/// The extent fixture grown to 2048 blocks of 1 KiB, of which an ordinary
/// allocation leaves 2% (40) free.
fn roomy_ext4_extent_image() -> Vec<u8> {
    const TOTAL: u32 = 2048;
    let mut image = clean_ext4_extent_image(b"x");
    image.resize(TOTAL as usize * 1024, 0);
    put_u32(&mut image, 1024 + 4, TOTAL);
    put_u32(&mut image, 1024 + 32, 8192); // s_blocks_per_group
                                          // The bits past the end of the volume.
    for bit in TOTAL as usize - 1..8192 {
        image[3 * 1024 + bit / 8] |= 1 << (bit % 8);
    }
    set_free_counts(&mut image, TOTAL, 32);
    image
}

/// Writing into space `fallocate` gave a file does not fail for want of
/// space. On a volume that is full for everyone else the writes split the
/// unwritten extent with tree blocks from the reserve (`s_resv_clusters`),
/// and a full leaf splits in half, so the tree stays small in any order.
fn smoke_ext4_write_into_fallocated_space_on_a_full_volume() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    const BS: u64 = 1024;
    const N: u64 = 800;
    let device = RamBlockDevice::from_image(512, roomy_ext4_extent_image());
    let (volume, file) = match mount_ext4_data(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if !matches!(poll_once(file.fallocate(0, 0, N * BS)), Some(Ok(()))) {
        return TestResult::Fail("fallocate failed");
    }
    let Some(Ok(filler)) = poll_once(volume.root().create("filler")) else {
        return TestResult::Fail("create failed");
    };
    let mut at = 0;
    loop {
        match poll_once(filler.write(at, &[7; 1024])) {
            Some(Ok(1024)) => at += BS,
            Some(Err(FsError::NoSpace)) => break,
            _ => return TestResult::Fail("filling the volume failed"),
        }
    }
    match poll_once(volume.statfs()) {
        Some(Ok(fs)) if fs.blocks_available == 0 && fs.blocks_free == 40 => {}
        _ => return TestResult::Fail("an ordinary writer must leave the reserve"),
    }
    // Every other block, all over the file.
    for i in 0..N / 2 {
        let block = (i * 37 % (N / 2)) * 2 + 1;
        let data = [block as u8 | 1; 1024];
        if !matches!(poll_once(file.write(block * BS, &data)), Some(Ok(1024))) {
            return TestResult::Fail("a write into fallocated space failed");
        }
    }
    // 801 extents at 84 a leaf, every leaf at least half full.
    let tree = file.stat().blocks / 2 - N;
    if !(11..=21).contains(&tree) {
        return TestResult::Fail("the extent tree is larger than its extents need");
    }
    if poll_once(filler.write(at, b"x")) != Some(Err(FsError::NoSpace)) {
        return TestResult::Fail("an ordinary write took the reserve");
    }
    if !matches!(poll_once(volume.root().syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    drop((file, filler, volume));
    let (_volume, file) = match mount_ext4_data(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let mut got = [0u8; 1024];
    // Block 0 is the fixture's own.
    for block in 1..N {
        let want = if block % 2 == 1 { block as u8 | 1 } else { 0 };
        if !matches!(poll_once(file.read(block * BS, &mut got)), Some(Ok(1024)))
            || got.iter().any(|&b| b != want)
        {
            return TestResult::Fail("the file reads back wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_write_into_fallocated_space_on_a_full_volume
);

/// A page read in while a write splits the leaf that maps it does not take
/// the extents that moved for holes.
fn smoke_ext4_page_read_during_a_leaf_split() -> TestResult {
    use crate::volume::Ext2Volume;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    const PAGE: u64 = 4096;
    let device = GatedCountingBlock::new(roomy_ext4_extent_image());
    let mount = || match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => match poll_once(volume.root().lookup_async("data")) {
            Some(Ok(file)) => Some((volume, file)),
            _ => None,
        },
        _ => None,
    };
    let Some((volume, file)) = mount() else {
        return TestResult::Fail("mount failed");
    };
    if !matches!(poll_once(file.fallocate(0, 0, 50 * PAGE)), Some(Ok(()))) {
        return TestResult::Fail("fallocate failed");
    }
    // About 82 extents, in a leaf that holds 84. A page adds two more.
    for block in (1..82u64).step_by(2) {
        if !matches!(
            poll_once(file.write(block * 1024, &[5; 1024])),
            Some(Ok(1024))
        ) {
            return TestResult::Fail("write failed");
        }
    }
    if !matches!(poll_once(volume.root().syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    drop((file, volume));
    let Some((volume, file)) = mount() else {
        return TestResult::Fail("remount failed");
    };
    // The leaf is in the cache for the read below.
    if !matches!(poll_once(file.read(0, &mut [0])), Some(Ok(1))) {
        return TestResult::Fail("read failed");
    }
    // Blocks 60..64: hole, data, hole, data. The first read waits.
    let mut got = [0u8; 4096];
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    device.held.store(true, Ordering::Release);
    {
        let mut read = file.read(15 * PAGE, &mut got);
        if read.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("the read did not wait for the device");
        }
        // It goes on only when it is polled again.
        device.held.store(false, Ordering::Release);
        let blocks = file.stat().blocks;
        for page in [30, 32, 34] {
            if !matches!(
                poll_once(file.write(page * PAGE, &[6; 4096])),
                Some(Ok(4096))
            ) {
                return TestResult::Fail("write failed");
            }
        }
        if file.stat().blocks == blocks {
            return TestResult::Fail("the writes were to split the leaf");
        }
        if !matches!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(4096))) {
            return TestResult::Fail("the read did not finish");
        }
    }
    if got[1024..2048] != [5; 1024] || got[3072..] != [5; 1024] {
        return TestResult::Fail("the page has zeros in place of data");
    }
    drop((file, volume));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_page_read_during_a_leaf_split);

/// A page read that a change to the file's extent tree overlaps is not
/// mistaken for damage: not when a write in front of the first extent moves
/// the first key of a leaf, not when `INSERT_RANGE` moves every key, and not
/// when a truncate frees the leaf and another file gets its block. The read
/// goes again, and nothing is recorded in the superblock.
fn smoke_ext4_page_read_during_a_tree_change_is_no_damage() -> TestResult {
    use crate::volume::Ext2Volume;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    const PAGE: u64 = 4096;
    const INSERT_RANGE: u32 = 0x20;
    #[derive(PartialEq)]
    enum Change {
        WriteInFront,
        Insert,
        Truncate,
    }
    for change in [Change::WriteInFront, Change::Insert, Change::Truncate] {
        let device = GatedCountingBlock::new(roomy_ext4_extent_image());
        let mount = || match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(volume)) => Some(volume),
            _ => None,
        };
        let Some(volume) = mount() else {
            return TestResult::Fail("mount failed");
        };
        let Some(Ok(file)) = poll_once(volume.root().create("f")) else {
            return TestResult::Fail("create failed");
        };
        // Every other block from 40 on: a tree with leaves of its own.
        for block in (40..60u64).step_by(2) {
            if !matches!(
                poll_once(file.write(block * 1024, &[5; 1024])),
                Some(Ok(1024))
            ) {
                return TestResult::Fail("write failed");
            }
        }
        if !matches!(poll_once(volume.root().syncfs()), Some(Ok(()))) {
            return TestResult::Fail("sync failed");
        }
        drop((file, volume));
        let Some(volume) = mount() else {
            return TestResult::Fail("remount failed");
        };
        let Some(Ok(file)) = poll_once(volume.root().lookup_async("f")) else {
            return TestResult::Fail("lookup failed");
        };
        // The leaf is in the cache for the read below.
        if !matches!(poll_once(file.read(48 * 1024, &mut [0])), Some(Ok(1))) {
            return TestResult::Fail("read failed");
        }
        // Blocks 40..44: data, hole, data, hole. The first read waits.
        let mut got = [0u8; 4096];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        device.held.store(true, Ordering::Release);
        {
            let mut read = file.read(10 * PAGE, &mut got);
            if read.as_mut().poll(&mut cx).is_ready() {
                return TestResult::Fail("the read did not wait for the device");
            }
            // It goes on only when it is polled again.
            device.held.store(false, Ordering::Release);
            let changed = match change {
                Change::WriteInFront => {
                    matches!(poll_once(file.write(38 * 1024, &[6; 1024])), Some(Ok(1024)))
                }
                Change::Insert => {
                    matches!(
                        poll_once(file.fallocate(INSERT_RANGE, 0, PAGE)),
                        Some(Ok(()))
                    )
                }
                Change::Truncate => {
                    matches!(poll_once(file.truncate(0)), Some(Ok(())))
                        && matches!(poll_once(volume.root().create("other")), Some(Ok(other))
                        if matches!(
                            poll_once(other.write(0, &[0xF3; 64 * 1024])),
                            Some(Ok(_))
                        ))
                        && matches!(poll_once(volume.root().syncfs()), Some(Ok(())))
                }
            };
            if !changed {
                return TestResult::Fail("the change to the tree failed");
            }
            if !matches!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(_))) {
                return TestResult::Fail("the read took a changing tree for damage");
            }
        }
        if change == Change::WriteInFront
            && (got[..1024] != [5; 1024] || got[2048..3072] != [5; 1024])
        {
            return TestResult::Fail("the page has the wrong bytes");
        }
        if volume.errors_seen.load(Ordering::Relaxed) {
            return TestResult::Fail("damage was recorded on a healthy volume");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_page_read_during_a_tree_change_is_no_damage
);

/// A read that meets damage while the file's map is changing waits for the
/// change to end and looks again. Damage that is still there is recorded.
fn smoke_ext4_damage_is_judged_after_a_map_change() -> TestResult {
    use crate::volume::Ext2Volume;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    let device = narf_block::ram::RamBlockDevice::from_image(512, {
        let mut image = roomy_ext4_extent_image();
        // The extent of "data" points past the end of the volume.
        put_u32(&mut image, DATA_IBLOCK + 20, 5000);
        image
    });
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("mount failed"),
    };
    let Some(Ok(file)) = poll_once(volume.root().lookup_async("data")) else {
        return TestResult::Fail("lookup failed");
    };
    let recorded = || volume.errors_seen.load(Ordering::Relaxed);
    struct Count(core::sync::atomic::AtomicU32);
    impl alloc::task::Wake for Count {
        fn wake(self: alloc::sync::Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let woken = alloc::sync::Arc::new(Count(core::sync::atomic::AtomicU32::new(0)));
    let waker = core::task::Waker::from(woken.clone());
    let mut cx = Context::from_waker(&waker);
    let mut byte = [0];
    let mut read = file.read(0, &mut byte);
    let Some(change) = poll_once(volume.map_change(file.ino() as u32)) else {
        return TestResult::Fail("a change waited for a read without a turn");
    };
    if read.as_mut().poll(&mut cx).is_ready() || recorded() {
        return TestResult::Fail("the read did not wait for the change");
    }
    // Polled again meanwhile, it still waits only once.
    if read.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("the read did not go on waiting");
    }
    drop(change);
    if woken.0.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("the end of the change was to wake the read once");
    }
    if !matches!(
        read.as_mut().poll(&mut cx),
        Poll::Ready(Err(narf_filesystem::FsError::Corrupted))
    ) || !recorded()
    {
        return TestResult::Fail("damage that stays was not recorded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_damage_is_judged_after_a_map_change
);

/// A read that changes to block maps keep overlapping gets its turn: after
/// `MAP_READ_TRIES` tries the next change waits until the read is done, and
/// then goes on.
fn smoke_ext4_read_gets_its_turn_among_map_changes() -> TestResult {
    use crate::volume::map_seq::{MapError, MAP_READ_TRIES};
    use crate::volume::Ext2Volume;
    use core::future::Future;
    use core::task::{Context, Poll};
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;
    let device = narf_block::ram::RamBlockDevice::from_image(512, roomy_ext4_extent_image());
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("mount failed"),
    };
    let Some(Ok(file)) = poll_once(volume.root().lookup_async("data")) else {
        return TestResult::Fail("lookup failed");
    };
    let ino = file.ino() as u32;
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut byte = [0];
    let mut read = file.read(0, &mut byte);
    for _ in 0..MAP_READ_TRIES {
        let Some(change) = poll_once(volume.map_move(ino)) else {
            return TestResult::Fail("a change waited for a read without a turn");
        };
        if read.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("a read did not wait for a change that moves blocks");
        }
        drop(change);
    }
    let mut next = core::pin::pin!(volume.map_move(ino));
    if next.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("a change overlapped a read that has its turn");
    }
    if !matches!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(1))) {
        return TestResult::Fail("the read did not finish in its turn");
    }
    if next.as_mut().poll(&mut cx).is_pending() {
        return TestResult::Fail("the change did not go on after the read");
    }
    // A change to one file is nothing to a read of another.
    let mut look = volume.map_read(ino);
    look.begin();
    drop(poll_once(volume.map_move(ino + 64)));
    let done = poll_once(volume.map_read_done(&mut look, Ok::<(), MapError>(())));
    if !matches!(done, Some(Ok(Some(())))) {
        return TestResult::Fail("a change to another file made a read go again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_read_gets_its_turn_among_map_changes
);

/// A look at the block map before every single write of a change to it: what
/// it finds is where the block was before the change or is after it, or it
/// waits, and nothing is recorded as damage.
fn smoke_ext4_block_map_reads_at_every_step_of_a_change() -> TestResult {
    use crate::volume::Ext2Volume;
    use core::sync::atomic::Ordering;
    use core::task::{Context, Poll};
    use narf_filesystem::{FileOps, FsInstance};
    use narf_lib::id::DomainId;
    const KEEP_SIZE: u32 = 0x01;
    const PUNCH_HOLE: u32 = 0x02;
    const COLLAPSE_RANGE: u32 = 0x08;
    const INSERT_RANGE: u32 = 0x20;
    /// The blocks of the file: every other one, in more than one leaf.
    const BLOCKS: core::ops::Range<u64> = 40..260;
    let changes: [(&str, u32, u64, u64); 8] = [
        ("a block in front of a full leaf", KEEP_SIZE, 38, 1),
        ("a block in front of a leaf with room", KEEP_SIZE, 36, 1),
        ("a block in the middle", KEEP_SIZE, 141, 1),
        ("INSERT_RANGE", INSERT_RANGE, 0, 4),
        ("COLLAPSE_RANGE", COLLAPSE_RANGE, 0, 4),
        ("COLLAPSE_RANGE inside a leaf", COLLAPSE_RANGE, 60, 4),
        ("a hole in front", PUNCH_HOLE | KEEP_SIZE, 40, 60),
        ("a hole over a leaf", PUNCH_HOLE | KEEP_SIZE, 100, 156),
    ];
    let look = |file: &dyn FileOps, cx: &mut Context<'_>| -> Option<Vec<Option<u64>>> {
        (BLOCKS.start..BLOCKS.end)
            .step_by(2)
            .map(|block| match file.bmap(block, 1024).as_mut().poll(cx) {
                Poll::Ready(Ok(at)) => Some(Some(at)),
                Poll::Ready(Err(_)) => None,
                Poll::Pending => Some(None),
            })
            .collect()
    };
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let device = GatedCountingBlock::new(roomy_ext4_extent_image());
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(volume)) => volume,
        _ => return TestResult::Fail("mount failed"),
    };
    let Some(Ok(file)) = poll_once(volume.root().create("f")) else {
        return TestResult::Fail("create failed");
    };
    for block in BLOCKS.step_by(2) {
        if !matches!(
            poll_once(file.write(block * 1024, &[5; 1024])),
            Some(Ok(1024))
        ) {
            return TestResult::Fail("write failed");
        }
    }
    if !matches!(poll_once(volume.root().syncfs()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    for (what, mode, first, len) in changes {
        let Some(before) = look(&*file, &mut cx) else {
            return TestResult::Fail("bmap failed");
        };
        let mut seen = Vec::new();
        device.step_writes.store(true, Ordering::Release);
        {
            let mut change = file.fallocate(mode, first * 1024, len * 1024);
            loop {
                match change.as_mut().poll(&mut cx) {
                    Poll::Ready(Ok(())) => break,
                    Poll::Ready(Err(_)) => return TestResult::Fail(what),
                    Poll::Pending => seen.push(look(&*file, &mut cx)),
                }
            }
        }
        device.step_writes.store(false, Ordering::Release);
        let Some(after) = look(&*file, &mut cx) else {
            return TestResult::Fail("bmap failed");
        };
        let sound = |looked: &Option<Vec<Option<u64>>>| {
            looked.as_ref().is_some_and(|looked| {
                looked
                    .iter()
                    .enumerate()
                    .all(|(i, at)| at.is_none() || *at == before[i] || *at == after[i])
            })
        };
        if seen.len() < 3 || before.contains(&None) || after.contains(&None) {
            return TestResult::Fail("the change was to take several writes");
        }
        if !seen.iter().all(sound) || volume.errors_seen.load(Ordering::Relaxed) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_block_map_reads_at_every_step_of_a_change
);

/// A block that becomes written joins the written extents next to it
/// (`ext4_ext_try_to_merge`): fallocated space written once, forwards,
/// backwards or odd blocks first, ends as one extent in the inode.
fn smoke_ext4_written_blocks_merge_into_one_extent() -> TestResult {
    use crate::extent::{ExtentHeader, ExtentLeaf};
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    const N: u64 = 100;
    type Order = fn(u64) -> u64;
    let orders: [(&str, Order); 3] = [
        ("written forwards, the extents do not merge", |i| i),
        ("written backwards, the extents do not merge", |i| N - 1 - i),
        ("written with gaps, the extents do not merge", |i| {
            // 1, 0, 3, 2, ...
            i ^ 1
        }),
    ];
    for (what, order) in orders {
        let device = RamBlockDevice::from_image(512, roomy_ext4_extent_image());
        let (volume, _data) = match mount_ext4_data(device) {
            Ok(v) => v,
            Err(e) => return TestResult::Fail(e),
        };
        let Some(Ok(file)) = poll_once(volume.root().create("f")) else {
            return TestResult::Fail("create failed");
        };
        if !matches!(poll_once(file.fallocate(0, 0, N * 1024)), Some(Ok(()))) {
            return TestResult::Fail("fallocate failed");
        }
        for i in 0..N {
            if !matches!(
                poll_once(file.write(order(i) * 1024, &[3; 1024])),
                Some(Ok(1024))
            ) {
                return TestResult::Fail("write failed");
            }
        }
        if !matches!(poll_once(file.fsync(false)), Some(Ok(()))) {
            return TestResult::Fail("fsync failed");
        }
        let inode = match poll_once(volume.read_inode(file.ino() as u32)) {
            Some(Ok(inode)) => inode,
            _ => return TestResult::Fail("could not read the inode"),
        };
        let root: Vec<u8> = inode.block.iter().flat_map(|w| w.to_le_bytes()).collect();
        let one = ExtentHeader::parse(&root).is_some_and(|h| h.is_leaf() && h.entries == 1)
            && ExtentLeaf::parse(&root[12..24])
                .is_some_and(|e| u64::from(e.len) == N && !e.is_uninitialized);
        if !one {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_written_blocks_merge_into_one_extent
);

/// The namespace keeps Linux's no-journal-safe shapes and link limits.
/// - A rename over an existing name repoints that name's dirent in place
///   (`ext4_setent`): the dirent stays where it was, naming the new inode,
///   and the replaced inode is freed.
/// - `link` of an inode at `EXT4_LINK_MAX` (65000) links is EMLINK, and
///   changes nothing.
/// - `mkdir` in a directory at 65000 links is EMLINK; `dir_nlink` lifts that
///   only for an indexed directory (`EXT4_DIR_LINK_MAX`).
fn smoke_ext2_namespace_follows_linux_link_rules() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const ROOT_BLOCK: usize = 9 * 1024;
    const ITAB: usize = 5 * 1024;
    let dirent_of = |img: &[u8], name: &[u8]| -> Option<(usize, u32)> {
        let mut off = 0usize;
        while off + 8 <= 1024 {
            let at = ROOT_BLOCK + off;
            let ino = u32::from_le_bytes([img[at], img[at + 1], img[at + 2], img[at + 3]]);
            let rec_len = usize::from(u16::from_le_bytes([img[at + 4], img[at + 5]]));
            let len = usize::from(img[at + 6]);
            if rec_len < 8 {
                return None;
            }
            if ino != 0 && &img[at + 8..at + 8 + len] == name {
                return Some((off, ino));
            }
            off += rec_len;
        }
        None
    };

    // Rename over an existing name.
    let device = RamBlockDevice::from_image(512, build_ext2_image(b"old"));
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    if !matches!(poll_once(root.create("tmp")), Some(Ok(_))) {
        return TestResult::Fail("could not create the replacement source");
    }
    let Some((_, tmp_ino)) = dirent_of(&device.snapshot(), b"tmp") else {
        return TestResult::Fail("the created name is not in the root block");
    };
    let Some((data_off, 12)) = dirent_of(&device.snapshot(), b"data") else {
        return TestResult::Fail("fixture has no `data` -> 12");
    };
    if !matches!(poll_once(root.rename("tmp", "data")), Some(Ok(()))) {
        return TestResult::Fail("rename over an existing name failed");
    }
    drop(root);
    drop(volume);
    let img = device.snapshot();
    if dirent_of(&img, b"data") != Some((data_off, tmp_ino)) {
        return TestResult::Fail("a replacing rename must repoint the dirent in place");
    }
    if dirent_of(&img, b"tmp").is_some() {
        return TestResult::Fail("the source name survived the rename");
    }
    if img[4 * 1024 + 1] & (1 << 3) != 0 {
        return TestResult::Fail("the replaced inode 12 was not freed");
    }

    // link at EXT4_LINK_MAX.
    let mut img = build_ext2_image(b"x");
    put_u16(&mut img, ITAB + 11 * 128 + 26, 65000);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    if poll_once(volume.root().link("data", "again")) != Some(Err(FsError::TooManyLinks)) {
        return TestResult::Fail("link of an inode at 65000 links must be EMLINK");
    }
    drop(volume);
    let img = device.snapshot();
    if u16::from_le_bytes([img[ITAB + 11 * 128 + 26], img[ITAB + 11 * 128 + 27]]) != 65000
        || dirent_of(&img, b"again").is_some()
    {
        return TestResult::Fail("a refused link changed the link count or the directory");
    }

    // mkdir in a directory at EXT4_LINK_MAX, without and with dir_nlink: the
    // root is not indexed, so dir_nlink does not lift the limit.
    for dir_nlink in [false, true] {
        let mut img = build_ext2_image(b"x");
        put_u16(&mut img, ITAB + 128 + 26, 65000);
        if dir_nlink {
            put_u32(
                &mut img,
                1024 + 100,
                super::superblock::ro_compat::DIR_NLINK,
            );
        }
        let device = RamBlockDevice::from_image(512, img);
        let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let made = poll_once(volume.root().mkdir("sub")).map(|r| r.map(|_| ()));
        if made != Some(Err(FsError::TooManyLinks)) {
            return TestResult::Fail(
                "mkdir in a linear directory at 65000 links must be EMLINK, dir_nlink or not",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext2_namespace_follows_linux_link_rules
);

/// `ext4_inode_blocks` / `ext4_inode_blocks_set`. With huge_file, an inode
/// whose `i_blocks` uses its high half (`l_i_blocks_high`, byte 116) keeps
/// it across a rewrite, since the count is 48 bits (#2553). Without
/// huge_file Linux never reads those bits, and a write stores them as it
/// does: zero.
fn smoke_ext4_inode_blocks_high_half_follows_huge_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    const DATA_INODE: usize = 5 * 1024 + 11 * 128;
    for huge_file in [true, false] {
        let mut img = build_ext2_image(b"data");
        put_u16(&mut img, DATA_INODE + 116, 1);
        if huge_file {
            put_u32(
                &mut img,
                1024 + 100,
                super::superblock::ro_compat::HUGE_FILE,
            );
        }
        let device = RamBlockDevice::from_image(512, img);
        let volume = match poll_once(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let file = match poll_once(volume.root().lookup_async("data")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup of `data` failed"),
        };
        let wrote = poll_once(file.write(4, b"more"));
        if !matches!(poll_once(file.syncfs()), Some(Ok(()))) {
            return TestResult::Fail("syncfs failed");
        }
        drop(file);
        drop(volume);
        let high = {
            let img = device.snapshot();
            u16::from_le_bytes([img[DATA_INODE + 116], img[DATA_INODE + 117]])
        };
        if huge_file {
            if wrote != Some(Ok(4)) || high != 1 {
                return TestResult::Fail(
                    "with huge_file a rewrite must keep the 48-bit i_blocks high half",
                );
            }
        } else if wrote != Some(Ok(4)) || high != 0 {
            return TestResult::Fail("without huge_file the high half must be written as 0");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_inode_blocks_high_half_follows_huge_file
);

// ── Superblock geometry validation (audit cluster A, rows S1–S9 + M3) ──
//
// Every test corrupts one geometry field of a mountable fixture and
// asserts the mount is REFUSED with an error — never a panic, never a
// hung or half-mounted volume. Linux v7.3 `fs/ext4/super.c`
// (`ext4_load_super`, `ext4_inode_info_init`,
// `ext4_block_group_meta_init`, `ext4_check_geometry`) rejects each of
// these with EINVAL; NARF maps the rejection to `FsError::InvalidData`.

/// Mount `img` on a 512-byte-LBS RAM device. `Some(Ok(()))` mounts,
/// `Some(Err(e))` is a refusal, `None` means the mount future did not
/// resolve in one poll.
fn try_mount(img: Vec<u8>) -> Option<Result<(), narf_filesystem::FsError>> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, img);
    match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(_)) => Some(Ok(())),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    }
}

/// `build_ext2_image` with the 32-bit superblock field at `off` (relative
/// to the superblock, which starts at byte 1024 of the image) overwritten.
fn corrupt_ext2_u32(off: usize, v: u32) -> Vec<u8> {
    let mut img = build_ext2_image(b"data");
    put_u32(&mut img, 1024 + off, v);
    img
}

/// `build_ext2_image` with the 32-bit group-descriptor field at `off`
/// (relative to the descriptor table, which starts at block 2) overwritten.
fn corrupt_ext2_gdt_u32(off: usize, v: u32) -> Vec<u8> {
    let mut img = build_ext2_image(b"data");
    put_u32(&mut img, 2 * 1024 + off, v);
    img
}

/// `build_ext2_image` with the 16-bit superblock field at `off` (relative
/// to the superblock) overwritten.
fn corrupt_ext2_u16(off: usize, v: u16) -> Vec<u8> {
    let mut img = build_ext2_image(b"data");
    put_u16(&mut img, 1024 + off, v);
    img
}

// S1: `s_blocks_per_group == 0` — `block_group_count()` divides by it.
fn smoke_ext4_rejects_zero_blocks_per_group() -> TestResult {
    if !matches!(try_mount(corrupt_ext2_u32(32, 0)), Some(Err(_))) {
        return TestResult::Fail("mount accepted s_blocks_per_group = 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_zero_blocks_per_group);

// S2: `s_inodes_per_group` zero, below one block's worth of inodes,
// misaligned, or above one block bitmap's worth (1 KiB block, 128-byte
// inodes: inodes-per-block is 8, the bitmap holds 8192).
fn smoke_ext4_rejects_bad_inodes_per_group() -> TestResult {
    for ipg in [0u32, 4, 20, 8193] {
        if !matches!(try_mount(corrupt_ext2_u32(40, ipg)), Some(Err(_))) {
            return TestResult::Fail("mount accepted a bad s_inodes_per_group");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_inodes_per_group);

// S3: `s_log_block_size` above 6 (7 → 128 KiB blocks; 32 wraps the shift
// in `block_size()`).
fn smoke_ext4_rejects_bad_log_block_size() -> TestResult {
    for log in [7u32, 32] {
        if !matches!(try_mount(corrupt_ext2_u32(24, log)), Some(Err(_))) {
            return TestResult::Fail("mount accepted a bad s_log_block_size");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_log_block_size);

// S4: `s_blocks_count` past the device (64-block fixture image).
fn smoke_ext4_rejects_blocks_count_past_device() -> TestResult {
    if !matches!(try_mount(corrupt_ext2_u32(4, 128)), Some(Err(_))) {
        return TestResult::Fail("mount accepted s_blocks_count past the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_rejects_blocks_count_past_device
);

// S4: `s_first_data_block` beyond the end, and 0 with a 1 KiB block size.
fn smoke_ext4_rejects_bad_first_data_block() -> TestResult {
    for first in [0u32, 64] {
        if !matches!(try_mount(corrupt_ext2_u32(20, first)), Some(Err(_))) {
            return TestResult::Fail("mount accepted a bad s_first_data_block");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_first_data_block);

// S4: the group count past `(1 << 32) - desc_per_block`. No device image
// can hold that many groups, so this runs at the validator level: a
// filesystem claiming near-2^64 blocks on a device as large as itself.
fn smoke_ext4_rejects_group_count_overflow() -> TestResult {
    use crate::superblock::GeometryError;

    let sb = match sb_bytes_with(|b| {
        put_u32(b, 0, 32); // s_inodes_count
        put_u32(b, 4, 0xFFFF_FFFF); // s_blocks_count
        put_u32(b, 20, 1); // s_first_data_block
        put_u32(b, 24, 0); // s_log_block_size → 1024
        put_u32(b, 32, 1); // s_blocks_per_group
        put_u32(b, 40, 32); // s_inodes_per_group
        put_u32(b, 76, 1); // rev 1
        put_u32(b, 84, 11); // s_first_ino
        put_u16(b, 88, 128); // s_inode_size
    }) {
        Some(sb) => sb,
        None => return TestResult::Fail("superblock fixture"),
    };
    if !matches!(
        sb.check_geometry(u64::MAX, 512),
        Err(GeometryError::GroupCountTooLarge(_))
    ) {
        return TestResult::Fail("group count past (1<<32) - desc_per_block must be EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_group_count_overflow);

// S4 (adjacent check in the same `ext4_check_geometry`):
// `s_inodes_count != groups * s_inodes_per_group`.
fn smoke_ext4_rejects_inodes_count_mismatch() -> TestResult {
    if !matches!(try_mount(corrupt_ext2_u32(0, 33)), Some(Err(_))) {
        return TestResult::Fail("mount accepted s_inodes_count != groups * inodes_per_group");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_inodes_count_mismatch);

// S5: the ~137 GiB BGDT allocation from the audit (`blocks_count =
// 0xFFFFFFFF`, `blocks_per_group = 1`) must be refused by the S4 device
// check before any allocation is attempted.
fn smoke_ext4_rejects_huge_bgdt_geometry() -> TestResult {
    let mut img = build_ext2_image(b"data");
    put_u32(&mut img, 1024 + 4, 0xFFFF_FFFF); // s_blocks_count
    put_u32(&mut img, 1024 + 32, 1); // s_blocks_per_group
    if !matches!(try_mount(img), Some(Err(_))) {
        return TestResult::Fail("mount accepted geometry demanding a ~137 GiB BGDT");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_huge_bgdt_geometry);

// S6 (+ M3): with 64BIT, `s_desc_size` must be 64..=1024 and a power of
// two. A descriptor larger than the block (e.g. 2048) would make
// `gdt_blocks` divide by zero (`block_size / desc_size == 0`); the mount
// rejection closes that path. 64 and 1024 still mount.
fn smoke_ext4_rejects_bad_desc_size() -> TestResult {
    use crate::superblock::incompat;

    for desc in [0u16, 32, 48, 2048] {
        let mut img = build_ext2_image(b"data");
        put_u32(&mut img, 1024 + 96, incompat::SIXTYFOURBIT);
        put_u16(&mut img, 1024 + 254, desc);
        if !matches!(try_mount(img), Some(Err(_))) {
            return TestResult::Fail("mount accepted a bad 64BIT s_desc_size");
        }
    }
    for desc in [64u16, 1024] {
        let mut img = build_ext2_image(b"data");
        put_u32(&mut img, 1024 + 96, incompat::SIXTYFOURBIT);
        put_u16(&mut img, 1024 + 254, desc);
        if !matches!(try_mount(img), Some(Ok(()))) {
            return TestResult::Fail("mount rejected a valid 64BIT s_desc_size");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_desc_size);

// M1: a block or inode bitmap pointing outside its group is EINVAL at
// mount. The one-group fixture spans blocks 1..=63, so block 0 is below
// `s_first_data_block` and block 64 is past the group's last block.
fn smoke_ext4_rejects_desc_bitmap_outside_group() -> TestResult {
    for (off, block) in [(0usize, 0u32), (0, 64), (4, 0), (4, 64)] {
        if !matches!(try_mount(corrupt_ext2_gdt_u32(off, block)), Some(Err(_))) {
            return TestResult::Fail("mount accepted a bitmap pointer outside its group");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_rejects_desc_bitmap_outside_group
);

// M1: a bitmap or inode table overlapping the superblock (block 1) or
// the descriptor table (block 2) is EINVAL at mount.
fn smoke_ext4_rejects_desc_overlapping_superblock_or_gdt() -> TestResult {
    for (off, block) in [(0usize, 1u32), (0, 2), (4, 1), (4, 2), (8, 1), (8, 2)] {
        if !matches!(try_mount(corrupt_ext2_gdt_u32(off, block)), Some(Err(_))) {
            return TestResult::Fail(
                "mount accepted a descriptor pointer overlapping the superblock/GDT",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_rejects_desc_overlapping_superblock_or_gdt
);

// M1: an inode table starting outside its group, or whose 4-block span
// runs past the group's last block (5..=8 is the table here, so 61..=64
// overruns), is EINVAL at mount.
fn smoke_ext4_rejects_desc_inode_table_outside_group() -> TestResult {
    for table in [0u32, 61, 64] {
        if !matches!(try_mount(corrupt_ext2_gdt_u32(8, table)), Some(Err(_))) {
            return TestResult::Fail("mount accepted an inode table outside its group");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_rejects_desc_inode_table_outside_group
);

// M1 (multi-group): group 1's bitmaps must lie in group 1 (blocks
// 33..=63), not group 0. The two-group fixture mounts when valid and is
// refused when group 1's block bitmap points into group 0; with FLEX_BG
// the same pointer is legal, because flex-bg groups share one metadata
// pool and "inside its group" is the whole volume.
fn smoke_ext4_rejects_desc_bitmap_outside_its_group() -> TestResult {
    use crate::superblock::incompat;

    if !matches!(try_mount(build_ext2_image_2group()), Some(Ok(()))) {
        return TestResult::Fail("the valid two-group fixture must mount");
    }
    // Group 1's descriptor is the second 32-byte entry of block 2.
    let mut img = build_ext2_image_2group();
    put_u32(&mut img, 2 * 1024 + 32, 5); // group 1 bg_block_bitmap → group 0
    if !matches!(try_mount(img), Some(Err(_))) {
        return TestResult::Fail("mount accepted group 1's bitmap in group 0");
    }
    let mut img = build_ext2_image_2group();
    put_u32(&mut img, 1024 + 96, incompat::FLEX_BG);
    put_u32(&mut img, 2 * 1024 + 32, 5); // same pointer, now legal
    if !matches!(try_mount(img), Some(Ok(()))) {
        return TestResult::Fail("FLEX_BG must allow group 1's bitmap in group 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_rejects_desc_bitmap_outside_its_group
);

// S7: `s_inode_size` below 128, not a power of two, or above the block size.
fn smoke_ext4_rejects_bad_inode_size() -> TestResult {
    for size in [64u16, 192, 2048] {
        if !matches!(try_mount(corrupt_ext2_u16(88, size)), Some(Err(_))) {
            return TestResult::Fail("mount accepted a bad s_inode_size");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_inode_size);

// S8: `s_first_ino` below 11 (rev-1 volume; 0 is corrupt here too, not
// "use the default" — Linux rejects it the same way).
fn smoke_ext4_rejects_bad_first_ino() -> TestResult {
    for first_ino in [0u32, 1] {
        if !matches!(try_mount(corrupt_ext2_u32(84, first_ino)), Some(Err(_))) {
            return TestResult::Fail("mount accepted s_first_ino < 11");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_first_ino);

// S9: with 256-byte inodes and EXTRA_ISIZE, `s_want_extra_isize` and
// `s_min_extra_isize` must not exceed `s_inode_size - 128` (128). Without
// the feature Linux ignores the fields, so a large value still mounts.
fn smoke_ext4_rejects_bad_extra_isize() -> TestResult {
    use crate::superblock::ro_compat;

    let with_feature = |want: u16, min: u16| {
        let mut img = build_ext4_extent_image_sized(b"data", 256);
        put_u32(&mut img, 1024 + 100, ro_compat::EXTRA_ISIZE);
        put_u16(&mut img, 1024 + 0x15C, min);
        put_u16(&mut img, 1024 + 0x15E, want);
        img
    };
    // Valid extra sizes mount.
    if !matches!(try_mount(with_feature(32, 32)), Some(Ok(()))) {
        return TestResult::Fail("mount rejected valid s_want/min_extra_isize");
    }
    for (want, min) in [(200u16, 32), (32, 200)] {
        if !matches!(try_mount(with_feature(want, min)), Some(Err(_))) {
            return TestResult::Fail("mount accepted s_want/min_extra_isize past the max");
        }
    }
    // Without EXTRA_ISIZE the fields are ignored, per Linux.
    let mut img = build_ext4_extent_image_sized(b"data", 256);
    put_u16(&mut img, 1024 + 0x15E, 200);
    if !matches!(try_mount(img), Some(Ok(()))) {
        return TestResult::Fail("mount rejected an ignored s_want_extra_isize");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_rejects_bad_extra_isize);

// The validator accepts a well-formed geometry (unit-level positive
// control for the mount tests above).
fn smoke_ext4_geometry_validator_accepts_valid() -> TestResult {
    let sb = match sb_bytes_with(|b| {
        put_u32(b, 0, 32); // s_inodes_count
        put_u32(b, 4, 64); // s_blocks_count
        put_u32(b, 20, 1); // s_first_data_block
        put_u32(b, 24, 0); // s_log_block_size → 1024
        put_u32(b, 32, 64); // s_blocks_per_group
        put_u32(b, 40, 32); // s_inodes_per_group
        put_u32(b, 76, 1); // rev 1
        put_u32(b, 84, 11); // s_first_ino
        put_u16(b, 88, 128); // s_inode_size
    }) {
        Some(sb) => sb,
        None => return TestResult::Fail("superblock fixture"),
    };
    // Device: 128 512-byte blocks = 64 1 KiB filesystem blocks.
    if sb.check_geometry(128, 512).is_err() {
        return TestResult::Fail("valid geometry must pass check_geometry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_geometry_validator_accepts_valid
);

/// Mount `img` and read inode `ino` from it (issue #2553 fixtures).
fn read_inode_from(img: Vec<u8>, ino: u32) -> Result<super::inode::Inode, &'static str> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return Err("mount failed"),
    };
    match poll_once(volume.read_inode(ino)) {
        Some(Ok(inode)) => Ok(inode),
        Some(Err(_)) => Err("read_inode refused the inode"),
        None => Err("read_inode did not complete"),
    }
}

/// Issue #2553 row I1 (`ext4_isize`): `i_size_high` is part of the size
/// only for regular files. On main a directory with garbage there got a
/// size near 2^64, and lookup and readdir looped over that many blocks.
fn smoke_ext4_inode_size_high_counts_only_for_regular_files() -> TestResult {
    const ITAB: usize = 5 * 1024;
    let mut img = build_ext2_image(b"hello");
    put_u32(&mut img, ITAB + 128 + 108, 0xFFFF_FFFF); // root: i_size_high
    put_u32(&mut img, ITAB + 11 * 128 + 108, 1); // inode 12: i_size_high
    let root = match read_inode_from(img.clone(), super::EXT2_ROOT_INO) {
        Ok(inode) => inode,
        Err(why) => return TestResult::Fail(why),
    };
    if root.size != 1024 {
        return TestResult::Fail("a directory's size must ignore i_size_high");
    }
    let file = match read_inode_from(img, 12) {
        Ok(inode) => inode,
        Err(why) => return TestResult::Fail(why),
    };
    if file.size != (1u64 << 32) + 5 {
        return TestResult::Fail("a regular file's size must still use i_size_high");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_inode_size_high_counts_only_for_regular_files
);

/// Issue #2553 rows I2, I4 and I5: inodes `__ext4_iget` refuses as
/// corrupt are refused by `read_inode` too.
fn smoke_ext4_corrupt_inode_fields_rejected_like_iget() -> TestResult {
    const ISIZE: usize = 256;
    let file_off = 5 * 1024 + 11 * ISIZE;
    let base = build_ext4_extent_image_sized(b"hello", ISIZE as u16);
    if read_inode_from(base.clone(), 12).is_err() {
        return TestResult::Fail("the uncorrupted fixture inode must read");
    }
    type Corruption<'a> = (&'static str, &'a dyn Fn(&mut [u8]));
    let cases: [Corruption<'_>; 4] = [
        ("an i_size past s_maxbytes must be refused", &|img| {
            put_u32(img, file_off + 108, 0x1000); // 16 TiB
        }),
        (
            "i_extra_isize past the inode size must be refused",
            &|img| {
                put_u16(img, file_off + 128, 132);
            },
        ),
        (
            "i_extra_isize not a multiple of 4 must be refused",
            &|img| {
                put_u16(img, file_off + 128, 30);
            },
        ),
        ("inline data and extents together must be refused", &|img| {
            put_u32(img, file_off + 32, 0x0008_0000 | 0x1000_0000);
        }),
    ];
    for (why, corrupt) in cases {
        let mut img = base.clone();
        corrupt(&mut img);
        if read_inode_from(img, 12).is_ok() {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_corrupt_inode_fields_rejected_like_iget
);

/// Mount `img` (1 KiB-block fixtures) for the issue #2553 iget tests.
fn mount_2553(
    img: Vec<u8>,
) -> Result<
    narf_lib::tcb_arena::TcbArc<crate::volume::Ext2Volume<narf_block::ram::RamBlockDevice>>,
    &'static str,
> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, img);
    match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => Ok(v),
        _ => Err("mount failed"),
    }
}

/// Issue #2553 row I3: `__ext4_iget` refuses an inode with no links that
/// nothing holds open (ESTALE, which `ext4_lookup` reports as
/// EFSCORRUPTED), but orphan recovery still reads it.
fn smoke_ext4_iget_refuses_an_unlinked_inode() -> TestResult {
    const ITAB: usize = 5 * 1024;
    let mut img = build_ext2_image(b"hello");
    put_u16(&mut img, ITAB + 11 * 128 + 26, 1);
    let volume = match mount_2553(img.clone()) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    if !matches!(poll_once(volume.iget(12)), Some(Ok(_))) {
        return TestResult::Fail("a linked inode must load");
    }
    put_u16(&mut img, ITAB + 11 * 128 + 26, 0);
    let volume = match mount_2553(img.clone()) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    if !matches!(
        poll_once(volume.iget(12)),
        Some(Err(narf_filesystem::FsError::Corrupted))
    ) {
        return TestResult::Fail("iget of an inode with no links must be Corrupted");
    }
    if read_inode_from(img.clone(), 12).is_err() {
        return TestResult::Fail("read_inode (orphan recovery's path) must still read it");
    }
    // Linked, but `i_mode` 0: "bogus i_mode".
    put_u16(&mut img, ITAB + 11 * 128 + 26, 1);
    put_u16(&mut img, ITAB + 11 * 128, 0);
    let volume = match mount_2553(img) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    if !matches!(
        poll_once(volume.iget(12)),
        Some(Err(narf_filesystem::FsError::Corrupted))
    ) {
        return TestResult::Fail("iget of a linked inode with i_mode 0 must be Corrupted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_iget_refuses_an_unlinked_inode);

/// Issue #2553 row I7 (`ext4_inode_blocks` / `ext4_inode_blocks_set`):
/// with `huge_file`, `i_blocks` is 48 bits and `EXT4_HUGE_FILE_FL` counts
/// filesystem blocks; without it offset 116 is not part of the count.
fn smoke_ext4_inode_blocks_48_bit_under_huge_file() -> TestResult {
    const ITAB: usize = 5 * 1024;
    const FILE: usize = ITAB + 11 * 128;
    const RO_COMPAT: usize = 1024 + 100;
    const HUGE_FILE: u32 = 0x0008;
    const HUGE_FILE_FL: u32 = 0x0004_0000;
    let mut base = build_ext2_image(b"hello");
    put_u32(&mut base, FILE + 28, 2);

    // No huge_file: offset 116 (ext2's l_i_frag / l_i_fsize) is ignored.
    let mut img = base.clone();
    put_u16(&mut img, FILE + 116, 0x1234);
    match read_inode_from(img, 12) {
        Ok(inode) if inode.blocks == 2 => {}
        Ok(_) => return TestResult::Fail("without huge_file only i_blocks_lo counts"),
        Err(why) => return TestResult::Fail(why),
    }

    let ro = u32::from_le_bytes([
        base[RO_COMPAT],
        base[RO_COMPAT + 1],
        base[RO_COMPAT + 2],
        base[RO_COMPAT + 3],
    ]);
    let mut huge = base.clone();
    put_u32(&mut huge, RO_COMPAT, ro | HUGE_FILE);

    let mut img = huge.clone();
    put_u16(&mut img, FILE + 116, 1);
    match read_inode_from(img, 12) {
        Ok(inode) if inode.blocks == (1u64 << 32) | 2 => {}
        Ok(_) => return TestResult::Fail("huge_file must add i_blocks_high"),
        Err(why) => return TestResult::Fail(why),
    }
    let mut img = huge.clone();
    put_u32(&mut img, FILE + 32, HUGE_FILE_FL);
    match read_inode_from(img, 12) {
        // Two 1 KiB filesystem blocks are four sectors.
        Ok(inode) if inode.blocks == 4 => {}
        Ok(_) => return TestResult::Fail("HUGE_FILE_FL counts filesystem blocks"),
        Err(why) => return TestResult::Fail(why),
    }

    // Writes store what ext4_inode_blocks_set stores, and read back.
    let volume = match mount_2553(huge.clone()) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    for (sectors, lo, hi, flag) in [
        ((5u64 << 32) | 2, 2u32, 5u16, false),
        (1u64 << 48, 0, 1 << 15, true),
        (6, 6, 0, false),
    ] {
        let mut inode = match poll_once(volume.read_inode(12)) {
            Some(Ok(i)) => i,
            _ => return TestResult::Fail("read before write"),
        };
        inode.blocks = sectors;
        if !matches!(poll_once(volume.write_inode(12, &inode)), Some(Ok(()))) {
            return TestResult::Fail("a 48-bit i_blocks must be writable with huge_file");
        }
        let mut raw = [0u8; 128];
        if !matches!(
            poll_once(volume.read_byte_range(FILE as u64, &mut raw)),
            Some(Ok(()))
        ) {
            return TestResult::Fail("read back the inode slot");
        }
        let got_lo = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let got_hi = u16::from_le_bytes([raw[116], raw[117]]);
        let got_flag = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]) & HUGE_FILE_FL != 0;
        if (got_lo, got_hi, got_flag) != (lo, hi, flag) {
            return TestResult::Fail("i_blocks stored differently from ext4_inode_blocks_set");
        }
        match poll_once(volume.read_inode(12)) {
            Some(Ok(i)) if i.blocks == sectors => {}
            _ => return TestResult::Fail("i_blocks must read back as written"),
        }
    }

    // Without huge_file a count past 32 bits is EFBIG.
    let volume = match mount_2553(base) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    let mut inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read before write"),
    };
    inode.blocks = 1u64 << 32;
    if !matches!(
        poll_once(volume.write_inode(12, &inode)),
        Some(Err(narf_filesystem::FsError::FileTooLarge))
    ) {
        return TestResult::Fail("without huge_file a 33-bit i_blocks must be EFBIG");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_inode_blocks_48_bit_under_huge_file
);

/// Issue #2553 (`ext4_get_maxbytes`): a block-mapped inode is bounded by
/// `s_bitmap_maxbytes` (what 12 direct + 3 indirect pointers address), an
/// extent-mapped one by the larger `s_maxbytes`.
fn smoke_ext4_block_mapped_size_bounded_by_bitmap_maxbytes() -> TestResult {
    const FILE: usize = 5 * 1024 + 11 * 128;
    // ext4_max_bitmap_size(10, false): (12 + 256 + 256^2 + 256^3) blocks.
    const BITMAP_MAX: u64 = 16_843_020 << 10;
    let base = build_ext2_image(b"hello");
    let sized = |size: u64| {
        let mut img = base.clone();
        put_u32(&mut img, FILE + 4, size as u32);
        put_u32(&mut img, FILE + 108, (size >> 32) as u32);
        img
    };
    if read_inode_from(sized(BITMAP_MAX), 12).is_err() {
        return TestResult::Fail("a block-mapped size of s_bitmap_maxbytes must read");
    }
    if read_inode_from(sized(BITMAP_MAX + 1), 12).is_ok() {
        return TestResult::Fail("a block-mapped size past s_bitmap_maxbytes must be refused");
    }
    const ISIZE: usize = 256;
    let ext_file = 5 * 1024 + 11 * ISIZE;
    let mut img = build_ext4_extent_image_sized(b"hello", ISIZE as u16);
    put_u32(&mut img, ext_file + 4, (BITMAP_MAX + 1) as u32);
    put_u32(&mut img, ext_file + 108, ((BITMAP_MAX + 1) >> 32) as u32);
    if read_inode_from(img, 12).is_err() {
        return TestResult::Fail(
            "an extent-mapped inode is bounded by s_maxbytes, not the bitmap bound",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_block_mapped_size_bounded_by_bitmap_maxbytes
);

/// Issue #2553 row M7 and `__ext4_iget`'s fast-symlink check: a fast
/// symlink's `i_size` must be 1..=59 with a NUL right after the target; a
/// slow symlink with no block 0 is corrupt, and its target is cut at
/// `blocksize - 1` and at the first NUL (`nd_terminate_link`).
fn smoke_ext4_symlink_sizes_checked_like_ext4() -> TestResult {
    const FILE: usize = 5 * 1024 + 11 * 128;
    let mut base = build_ext2_image(b"hello");
    put_u32(&mut base, FILE + 28, 2);
    put_u16(&mut base, FILE, 0xA000 | 0o777);

    // Fast: i_blocks 0, target in i_block.
    let fast = |size: u32, target: &[u8]| {
        let mut img = base.clone();
        put_u32(&mut img, FILE + 28, 0);
        img[FILE + 40..FILE + 100].fill(0);
        img[FILE + 40..FILE + 40 + target.len()].copy_from_slice(target);
        put_u32(&mut img, FILE + 4, size);
        img
    };
    let volume = match mount_2553(fast(6, b"target")) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    match poll_once(volume.iget(12)) {
        Some(Ok(node)) => {
            let inode = match poll_once(volume.read_inode(12)) {
                Some(Ok(i)) => i,
                _ => return TestResult::Fail("read the fast symlink"),
            };
            let _ = node;
            match poll_once(volume.read_symlink_target(&inode)) {
                Some(Ok(t)) if t == b"target" => {}
                _ => return TestResult::Fail("a valid fast symlink must read its target"),
            }
        }
        _ => return TestResult::Fail("a valid fast symlink must load"),
    }
    for (why, img) in [
        ("a fast symlink of size 0 must be refused", fast(0, b"")),
        (
            "a fast symlink of size 60 must be refused",
            fast(60, &[b'a'; 60]),
        ),
        (
            "a NUL inside a fast symlink must be refused",
            fast(6, b"tar\0et"),
        ),
        (
            "a fast symlink must end in NUL at i_size",
            fast(3, b"target"),
        ),
    ] {
        let volume = match mount_2553(img) {
            Ok(v) => v,
            Err(why) => return TestResult::Fail(why),
        };
        if !matches!(
            poll_once(volume.iget(12)),
            Some(Err(narf_filesystem::FsError::Corrupted))
        ) {
            return TestResult::Fail(why);
        }
    }

    // Slow: i_blocks 2, target in block 10.
    let mut slow = base.clone();
    slow[10 * 1024..11 * 1024].fill(b'a');
    put_u32(&mut slow, FILE + 4, 5000);
    let volume = match mount_2553(slow.clone()) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read the slow symlink"),
    };
    match poll_once(volume.read_symlink_target(&inode)) {
        Some(Ok(t)) if t.len() == 1023 && t.iter().all(|&b| b == b'a') => {}
        _ => return TestResult::Fail("a slow symlink target is cut at blocksize - 1"),
    }
    let mut img = slow.clone();
    img[10 * 1024 + 3] = 0;
    let volume = match mount_2553(img) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read the slow symlink"),
    };
    match poll_once(volume.read_symlink_target(&inode)) {
        Some(Ok(t)) if t == b"aaa" => {}
        _ => return TestResult::Fail("a slow symlink target is cut at its first NUL"),
    }
    let mut img = slow;
    put_u32(&mut img, FILE + 40, 0);
    let volume = match mount_2553(img) {
        Ok(v) => v,
        Err(why) => return TestResult::Fail(why),
    };
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read the slow symlink"),
    };
    if !matches!(
        poll_once(volume.read_symlink_target(&inode)),
        Some(Err(narf_filesystem::FsError::Corrupted))
    ) {
        return TestResult::Fail("a slow symlink with no block 0 must be Corrupted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_symlink_sizes_checked_like_ext4
);

/// `build_ext4_extent_image_sized(b"hello", 128)` layout: inode 12's
/// `i_block` (its extent root) and the file's data block.
const EXT_FILE_IBLOCK: usize = 5 * 1024 + 11 * 128 + 40;
const EXT_FILE_DATA_BLOCK: u32 = 10;
/// A free block the extent fixtures below use as a child node.
const EXT_CHILD_BLOCK: u32 = 40;

/// Write an extent header at `off`.
fn put_extent_header(img: &mut [u8], off: usize, entries: u16, max: u16, depth: u16) {
    put_u16(img, off, 0xF30A);
    put_u16(img, off + 2, entries);
    put_u16(img, off + 4, max);
    put_u16(img, off + 6, depth);
}

/// Write a leaf extent (`logical` → `physical` for `len`) at `off`.
fn put_extent_leaf(img: &mut [u8], off: usize, logical: u32, len: u16, physical: u32) {
    put_u32(img, off, logical);
    put_u16(img, off + 4, len);
    put_u16(img, off + 6, 0);
    put_u32(img, off + 8, physical);
}

/// Write an index entry (`logical` → child block `leaf`) at `off`.
fn put_extent_index(img: &mut [u8], off: usize, logical: u32, leaf: u32) {
    put_u32(img, off, logical);
    put_u32(img, off + 4, leaf);
    put_u32(img, off + 8, 0);
}

/// Mount `img` and map logical block `logical` of inode 12.
fn map_inode12_block(img: Vec<u8>, logical: u64) -> Result<u64, &'static str> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return Err("mount failed"),
    };
    let inode = match poll_once(volume.read_inode(12)) {
        Some(Ok(inode)) => inode,
        _ => return Err("read_inode failed"),
    };
    match poll_once(volume.map_block(&inode, logical)) {
        Some(Ok(physical)) => Ok(physical),
        Some(Err(_)) => Err("map_block refused the tree"),
        None => Err("map_block did not complete"),
    }
}

/// Issue #2551 rows E1-E5: the read path checks each extent node the way
/// `__ext4_ext_check` does before it maps a block through it. On main
/// every case below mapped a block (or read as a hole) instead.
fn smoke_ext4_extent_read_refuses_what_ext4_ext_check_refuses() -> TestResult {
    let ib = EXT_FILE_IBLOCK;
    let child = EXT_CHILD_BLOCK as usize * 1024;
    let data = EXT_FILE_DATA_BLOCK;
    let base = build_ext4_extent_image_sized(b"hello", 128);
    if map_inode12_block(base.clone(), 0) != Ok(u64::from(data)) {
        return TestResult::Fail("the uncorrupted fixture must map block 0");
    }
    type Corruption<'a> = (&'static str, u64, &'a dyn Fn(&mut [u8]));
    let cases: [Corruption<'_>; 7] = [
        ("eh_entries past eh_max must be refused", 0, &|img| {
            put_extent_header(img, ib, 2, 1, 0);
        }),
        ("eh_max 0 must be refused", 0, &|img| {
            put_extent_header(img, ib, 1, 0, 0);
        }),
        ("a zero-length extent must be refused", 0, &|img| {
            put_extent_leaf(img, ib + 12, 0, 0, data);
        }),
        ("an extent past the filesystem must be refused", 0, &|img| {
            put_extent_leaf(img, ib + 12, 0, 1, 100_000);
        }),
        ("overlapping extents must be refused", 0, &|img| {
            put_extent_header(img, ib, 2, 4, 0);
            put_extent_leaf(img, ib + 24, 0, 1, data);
        }),
        ("a child at the wrong depth must be refused", 0, &|img| {
            put_extent_header(img, ib, 1, 4, 2);
            put_extent_index(img, ib + 12, 0, EXT_CHILD_BLOCK);
            put_extent_header(img, child, 1, 84, 0);
            put_extent_leaf(img, child + 12, 0, 1, data);
        }),
        (
            "a child whose first key isn't the parent's must be refused",
            3,
            &|img| {
                put_extent_header(img, ib, 1, 4, 1);
                put_extent_index(img, ib + 12, 0, EXT_CHILD_BLOCK);
                put_extent_header(img, child, 1, 84, 0);
                put_extent_leaf(img, child + 12, 3, 1, data);
            },
        ),
    ];
    for (why, logical, corrupt) in cases {
        let mut img = base.clone();
        corrupt(&mut img);
        if map_inode12_block(img, logical).is_ok() {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_read_refuses_what_ext4_ext_check_refuses
);

/// The checked walk still maps what is valid: a depth-1 tree through a
/// child block, and (issue #2551 row E3) an extent that ends exactly at
/// 2^32, whose `ee_block + ee_len` overflowed u32 on main.
fn smoke_ext4_extent_read_maps_valid_trees() -> TestResult {
    let ib = EXT_FILE_IBLOCK;
    let child = EXT_CHILD_BLOCK as usize * 1024;
    let data = u64::from(EXT_FILE_DATA_BLOCK);
    let mut indexed = build_ext4_extent_image_sized(b"hello", 128);
    put_extent_header(&mut indexed, ib, 1, 4, 1);
    put_extent_index(&mut indexed, ib + 12, 0, EXT_CHILD_BLOCK);
    put_extent_header(&mut indexed, child, 1, 84, 0);
    put_extent_leaf(&mut indexed, child + 12, 0, 1, EXT_FILE_DATA_BLOCK);
    if map_inode12_block(indexed, 0) != Ok(data) {
        return TestResult::Fail("a valid depth-1 tree must map through its child");
    }
    let mut last = build_ext4_extent_image_sized(b"hello", 128);
    put_extent_leaf(&mut last, ib + 12, u32::MAX, 1, EXT_FILE_DATA_BLOCK);
    if map_inode12_block(last, u64::from(u32::MAX)) != Ok(data) {
        return TestResult::Fail("an extent ending at 2^32 must map its last block");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2", smoke_ext4_extent_read_maps_valid_trees);

/// Mount `img` and map logical block `logical` of inode 12, keeping the
/// error.
fn map_inode12(img: Vec<u8>, logical: u64) -> Option<Result<u64, narf_filesystem::FsError>> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    use crate::volume::Ext2Volume;

    let device = RamBlockDevice::from_image(512, img);
    let volume = poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0))?.ok()?;
    let inode = poll_once(volume.read_inode(12))?.ok()?;
    poll_once(volume.map_block(&inode, logical))
}

/// Issue #2551 row E4: `ext4_inode_block_valid` keeps a mapping out of
/// the system zone (block 1's superblock, the descriptor table at 2, the
/// bitmaps at 3 and 4 and the inode table at 5..=8 in these fixtures) on
/// both the extent and the indirect path, and `ext4_get_branch` refuses
/// an indirect block holding any such pointer.
fn smoke_ext4_block_maps_stay_out_of_the_system_zone() -> TestResult {
    use narf_filesystem::FsError;

    let ib = EXT_FILE_IBLOCK;
    let child = EXT_CHILD_BLOCK as usize * 1024;
    let data = EXT_FILE_DATA_BLOCK;
    for (why, physical) in [
        ("an extent onto the superblock must be refused", 1),
        ("an extent onto the descriptor table must be refused", 2),
        ("an extent onto a bitmap must be refused", 4),
        ("an extent onto the inode table must be refused", 6),
    ] {
        let mut img = build_ext4_extent_image_sized(b"hello", 128);
        put_extent_leaf(&mut img, ib + 12, 0, 1, physical);
        if map_inode12(img, 0) != Some(Err(FsError::Corrupted)) {
            return TestResult::Fail(why);
        }
    }
    let mut img = build_ext4_extent_image_sized(b"hello", 128);
    put_extent_header(&mut img, ib, 1, 4, 1);
    put_extent_index(&mut img, ib + 12, 0, 5);
    if map_inode12(img, 0) != Some(Err(FsError::Corrupted)) {
        return TestResult::Fail("an index child inside the inode table must be refused");
    }

    // Block-mapped (ext2) inode 12: i_block[0] at byte 40, i_block[12] at 88.
    const FILE: usize = 5 * 1024 + 11 * 128;
    let mut img = build_ext2_image(b"hello");
    put_u32(&mut img, FILE + 40, 5);
    if map_inode12(img, 0) != Some(Err(FsError::Corrupted)) {
        return TestResult::Fail("a direct block inside the inode table must be refused");
    }
    let mut good = build_ext2_image(b"hello");
    put_u32(&mut good, FILE + 88, EXT_CHILD_BLOCK);
    put_u32(&mut good, child, data);
    if map_inode12(good.clone(), 12) != Some(Ok(u64::from(data))) {
        return TestResult::Fail("a valid indirect block must map");
    }
    let mut bad = good;
    put_u32(&mut bad, child + 4, 3);
    if map_inode12(bad, 12) != Some(Err(FsError::Corrupted)) {
        return TestResult::Fail("an indirect block holding a bitmap pointer must be refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_block_maps_stay_out_of_the_system_zone
);

/// `add_system_zone`: runs of one owner merge, metadata next to the
/// journal stays separate, and journal blocks on top of metadata are
/// EFSCORRUPTED.
fn smoke_ext4_system_zone_add_merges_like_linux() -> TestResult {
    use crate::extent::{zone_add, ZoneRange};
    let mut zone = Vec::new();
    for (start, count) in [(5u64, 4u64), (1, 2), (3, 1), (4, 1)] {
        if zone_add(&mut zone, start, count, 0).is_none() {
            return TestResult::Fail("metadata runs must merge");
        }
    }
    if zone
        != [ZoneRange {
            start: 1,
            count: 8,
            ino: 0,
        }]
    {
        return TestResult::Fail("touching metadata runs must become one");
    }
    if zone_add(&mut zone, 9, 3, 8).is_none() {
        return TestResult::Fail("a journal run beside metadata must be added");
    }
    if zone.len() != 2
        || zone[1]
            != (ZoneRange {
                start: 9,
                count: 3,
                ino: 8,
            })
    {
        return TestResult::Fail("a journal run must not merge into metadata");
    }
    if zone_add(&mut zone, 8, 2, 8).is_some() {
        return TestResult::Fail("journal blocks over metadata must be refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_system_zone_add_merges_like_linux
);

/// Issue #2551 row E6: below the root, each extent node's tail checksum
/// is checked on read (`__ext4_ext_check`, EFSBADCRC).
fn smoke_ext4_extent_read_checks_the_tail_checksum() -> TestResult {
    use narf_filesystem::FsError;

    let ib = EXT_FILE_IBLOCK;
    let child = EXT_CHILD_BLOCK as usize * 1024;
    let data = EXT_FILE_DATA_BLOCK;
    let mut img = build_ext4_extent_image_sized(b"hello", 128);
    put_extent_header(&mut img, ib, 1, 4, 1);
    put_extent_index(&mut img, ib + 12, 0, EXT_CHILD_BLOCK);
    put_extent_header(&mut img, child, 1, 84, 0);
    put_extent_leaf(&mut img, child + 12, 0, 1, data);
    if sign_ext4_metadata_csum_fixture(&mut img).is_err() {
        return TestResult::Fail("could not sign metadata-csum fixture");
    }
    let Some(sb) = Superblock::parse(&img[1024..2048]) else {
        return TestResult::Fail("fixture superblock did not parse");
    };
    if crate::metadata_csum::write_extent_block_checksum(&sb, 12, 0, &mut img[child..child + 1024])
        .is_none()
    {
        return TestResult::Fail("could not checksum the child extent block");
    }
    if map_inode12(img.clone(), 0) != Some(Ok(u64::from(data))) {
        return TestResult::Fail("a child with a good tail checksum must map");
    }
    img[child + 100] ^= 0x5a;
    if map_inode12(img, 0) != Some(Err(FsError::BadChecksum)) {
        return TestResult::Fail("a child with a bad tail checksum must be EFSBADCRC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2",
    smoke_ext4_extent_read_checks_the_tail_checksum
);

mod fscrypt;
mod large_blocks;
