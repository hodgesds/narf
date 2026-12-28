// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test entries for the MINIX driver.
//!
//! Pure-logic tests (no kernel runtime needed): superblock magic,
//! inode-number → block math, directory-entry decode.
//!
//! End-to-end test: build a minimal V3 image in heap memory and
//! mount it via `RamBlockDevice::from_image`.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::dir::DirEntry as MinixDirEntry;
use super::inode::Inode;
use super::superblock::{magic, Superblock};
use super::{MinixVersion, NameLen};
use narf_lib::tcb_arena::TcbArc;

// ── Pure-logic tests ────────────────────────────────────────────────

fn smoke_minix_superblock_magic_recognises_v1_v2_v3() -> TestResult {
    // Build a minimal 28-byte superblock with each magic. Other
    // fields are placeholders — `decode` doesn't validate them.
    let mut buf = vec![0u8; 1024];
    let off = 0;
    // ninodes = 8, imap = 1, zmap = 1, first_data_zone = 4,
    // log_zone_size = 0, max_size = 0x7FFFFFFF, magic = ?, nzones = 16.
    let header = [
        0x08, 0x00, // ninodes = 8 (V1) or low half of nzones (ignored)
        0x10, 0x00, // s_nzones (V1) = 16
        0x01, 0x00, // imap_blocks
        0x01, 0x00, // zmap_blocks
        0x04, 0x00, // firstdatazone
        0x00, 0x00, // log_zone_size
        0xFF, 0xFF, 0xFF, 0x7F, // max_size
    ];
    buf[off..off + 16].copy_from_slice(&header);

    for (m, expected_v, expected_n) in [
        (magic::V1_14, MinixVersion::V1, NameLen::N14),
        (magic::V1_30, MinixVersion::V1, NameLen::N30),
        (magic::V2_14, MinixVersion::V2, NameLen::N14),
        (magic::V2_30, MinixVersion::V2, NameLen::N30),
        (magic::V3, MinixVersion::V3, NameLen::N60),
    ] {
        buf[16] = (m & 0xFF) as u8;
        buf[17] = (m >> 8) as u8;
        // V2/V3 want s_zones at offset 20 — set to 16.
        buf[20..24].copy_from_slice(&16u32.to_le_bytes());
        // V3 also wants s_block_size at offset 24.
        buf[24..26].copy_from_slice(&1024u16.to_le_bytes());
        let sb = match Superblock::decode(&buf, 0) {
            Some(s) => s,
            None => return TestResult::Fail("decode failed for known magic"),
        };
        if sb.version != expected_v || sb.name_len != expected_n {
            return TestResult::Fail("wrong version/name-len decode");
        }
        if sb.block_size != 1024 {
            return TestResult::Fail("block_size != 1024");
        }
    }

    // Bogus magic must fail.
    buf[16] = 0x00;
    buf[17] = 0x00;
    if Superblock::decode(&buf, 0).is_some() {
        return TestResult::Fail("zero magic must not decode");
    }
    TestResult::Pass
}

fn smoke_minix_inode_location_math() -> TestResult {
    // V3 with 1024-byte blocks, 64-byte inodes => 16 inodes/block.
    // imap_blocks = 1, zmap_blocks = 2 → inode table starts at
    // block 2 + 1 + 2 = 5. Inode 1 sits at block 5 offset 0; inode
    // 17 sits at block 6 offset 0.
    let mut buf = vec![0u8; 1024];
    buf[0..2].copy_from_slice(&64u16.to_le_bytes()); // ninodes
    buf[2..4].copy_from_slice(&64u16.to_le_bytes()); // s_nzones (ignored on V3)
    buf[4..6].copy_from_slice(&1u16.to_le_bytes()); // imap
    buf[6..8].copy_from_slice(&2u16.to_le_bytes()); // zmap
    buf[16..18].copy_from_slice(&magic::V3.to_le_bytes());
    buf[20..24].copy_from_slice(&64u32.to_le_bytes());
    buf[24..26].copy_from_slice(&1024u16.to_le_bytes());

    let sb = match Superblock::decode(&buf, 0) {
        Some(s) => s,
        None => return TestResult::Fail("decode failed"),
    };
    if sb.inode_table_first_block() != 5 {
        return TestResult::Fail("inode table first block math wrong");
    }
    match sb.inode_location(1) {
        Some((5, 0)) => {}
        _ => return TestResult::Fail("inode 1 location wrong"),
    }
    match sb.inode_location(16) {
        Some((5, off)) if off == 15 * 64 => {}
        _ => return TestResult::Fail("inode 16 location wrong"),
    }
    match sb.inode_location(17) {
        Some((6, 0)) => {}
        _ => return TestResult::Fail("inode 17 location wrong"),
    }
    if sb.inode_location(0).is_some() {
        return TestResult::Fail("inode 0 must be rejected");
    }
    if sb.inode_location(65).is_some() {
        return TestResult::Fail("OOB inode must be rejected");
    }
    TestResult::Pass
}

fn smoke_minix_dir_entry_decode_v3_60byte() -> TestResult {
    // V3 entry: 2-byte ino + 60-byte name = 62 bytes/entry.
    let mut buf = vec![0u8; 62 * 3];
    // Entry 0: ino=1, name="."
    buf[0..2].copy_from_slice(&1u16.to_le_bytes());
    buf[2] = b'.';
    // Entry 1: ino=1, name=".."
    buf[62..64].copy_from_slice(&1u16.to_le_bytes());
    buf[64] = b'.';
    buf[65] = b'.';
    // Entry 2: ino=2, name="hello.txt"
    buf[124..126].copy_from_slice(&2u16.to_le_bytes());
    buf[126..126 + 9].copy_from_slice(b"hello.txt");

    let entries = MinixDirEntry::decode_all(NameLen::N60, &buf);
    if entries.len() != 3 {
        return TestResult::Fail("expected 3 entries");
    }
    if entries[0].ino != 1 || entries[0].name != "." {
        return TestResult::Fail("entry 0 wrong");
    }
    if entries[1].ino != 1 || entries[1].name != ".." {
        return TestResult::Fail("entry 1 wrong");
    }
    if entries[2].ino != 2 || entries[2].name != "hello.txt" {
        return TestResult::Fail("entry 2 wrong");
    }

    // A zero-ino slot in the middle must be silently skipped.
    let mut sparse = vec![0u8; 62 * 2];
    // Slot 1 has a real entry.
    sparse[62..64].copy_from_slice(&5u16.to_le_bytes());
    sparse[64..67].copy_from_slice(b"foo");
    let parsed = MinixDirEntry::decode_all(NameLen::N60, &sparse);
    if parsed.len() != 1 || parsed[0].ino != 5 || parsed[0].name != "foo" {
        return TestResult::Fail("sparse-slot decode wrong");
    }
    TestResult::Pass
}

fn smoke_minix_inode_decode_v1_v2() -> TestResult {
    // V1 inode: 32 bytes. Build: mode=IFREG|0o644, size=42,
    // mtime=0xCAFE, gid=0, nlinks=1, zone[0]=7.
    let mut v1 = vec![0u8; 32];
    v1[0..2].copy_from_slice(&(super::inode::mode::IFREG | 0o644).to_le_bytes());
    v1[4..8].copy_from_slice(&42u32.to_le_bytes());
    v1[8..12].copy_from_slice(&0xCAFEu32.to_le_bytes());
    v1[13] = 1;
    v1[14..16].copy_from_slice(&7u16.to_le_bytes());
    let i = match Inode::decode(MinixVersion::V1, &v1, 0) {
        Some(i) => i,
        None => return TestResult::Fail("V1 decode failed"),
    };
    if !i.is_reg() || i.size != 42 || i.mtime != 0xCAFE || i.zones[0] != 7 {
        return TestResult::Fail("V1 fields wrong");
    }

    // V2 inode: 64 bytes.
    let mut v2 = vec![0u8; 64];
    v2[0..2].copy_from_slice(&(super::inode::mode::IFDIR | 0o755).to_le_bytes());
    v2[2..4].copy_from_slice(&2u16.to_le_bytes()); // nlinks
    v2[8..12].copy_from_slice(&128u32.to_le_bytes()); // size
    v2[16..20].copy_from_slice(&0x1234u32.to_le_bytes()); // mtime
    v2[24..28].copy_from_slice(&0xABCDu32.to_le_bytes()); // zone[0]
    let j = match Inode::decode(MinixVersion::V2, &v2, 0) {
        Some(i) => i,
        None => return TestResult::Fail("V2 decode failed"),
    };
    if !j.is_dir() || j.size != 128 || j.mtime != 0x1234 || j.zones[0] != 0xABCD {
        return TestResult::Fail("V2 fields wrong");
    }
    if j.nlinks != 2 {
        return TestResult::Fail("V2 nlinks wrong");
    }

    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_superblock_magic_recognises_v1_v2_v3
);
kernel_test_in!("drivers/fs/minix", smoke_minix_inode_location_math);
kernel_test_in!("drivers/fs/minix", smoke_minix_dir_entry_decode_v3_60byte);
kernel_test_in!("drivers/fs/minix", smoke_minix_inode_decode_v1_v2);

/// The module frontend's statfs channel is the flat `narf_fs_*`
/// slot array; the shared slot math must match the built-in
/// volume's `minix_statfs` values (data zones in blocks, free
/// zones/inodes from the bitmap counts, name length by version).
fn smoke_minix_statfs_slots_match_builtin_math() -> TestResult {
    let sb = Superblock {
        version: MinixVersion::V3,
        name_len: NameLen::N60,
        ninodes: 128,
        nzones: 1024,
        imap_blocks: 1,
        zmap_blocks: 1,
        first_data_zone: 24,
        log_zone_size: 0,
        max_size: 0,
        block_size: 1024,
    };
    if sb.statfs_slots(900, 100) != [1024, 1000, 900, 900, 128, 100, 60, 1024] {
        return TestResult::Fail("minix statfs slots wrong at log_zone_size 0");
    }
    let zoned = Superblock {
        log_zone_size: 1,
        ..sb
    };
    if zoned.statfs_slots(900, 100) != [1024, 2000, 1800, 1800, 128, 100, 60, 1024] {
        return TestResult::Fail("minix statfs slots wrong at log_zone_size 1");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_statfs_slots_match_builtin_math
);

// ── End-to-end mount + I/O against RamBlockDevice ──────────────────

/// A waker that does nothing: the harness re-polls futures
/// directly, so no wake is ever needed to make progress.
fn noop_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: `raw_waker`'s vtable upholds the `RawWaker` contract — `no_clone`
    // rebuilds an equivalent waker and `no_op` makes wake/drop side-effect-free
    // on the null data pointer, so all vtable functions are sound to invoke.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { Waker::from_raw(raw_waker()) }
}

/// Synchronous-only future poll. RamBlockDevice's `submit` returns
/// `Ready` after the in-memory copy, so every MINIX op completes on
/// the first poll.
pub(super) fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local owned by this fn and never moved after this
    // point (it lives until `poll_once` returns), so pinning `&mut fut` in
    // place satisfies `Pin::new_unchecked`'s never-move invariant.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Poll a future to completion, re-polling while it pends. For ops
/// on [`DeferredDmaDevice`], whose submits pend exactly once, every
/// op needs only a handful of polls; a future still pending after
/// the bound is a harness failure, not a slow device.
fn drive<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    // SAFETY: same pinning argument as `poll_once`.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let mut fut = unsafe { Pin::new_unchecked(&mut fut) };
    for _ in 0..256 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

/// Drive two futures to completion by alternating polls: poll the
/// first, then the second, repeat until both are ready. Each future
/// is polled while the other is suspended at its `.await` — the
/// interleaving two sequential `poll_once` calls can never produce,
/// and the one a shared scratch buffer's race needs to be observed.
/// Returns `None` for a future still pending after the bound.
fn poll_two<F1, F2>(mut fut1: F1, mut fut2: F2) -> (Option<F1::Output>, Option<F2::Output>)
where
    F1: core::future::Future,
    F2: core::future::Future,
{
    use core::pin::Pin;
    use core::task::{Context, Poll};
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    // SAFETY: same pinning argument as `poll_once`: both futures
    // are locals owned by this fn and never moved after this point.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let mut fut1 = unsafe { Pin::new_unchecked(&mut fut1) };
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let mut fut2 = unsafe { Pin::new_unchecked(&mut fut2) };
    let mut out1 = None;
    let mut out2 = None;
    for _ in 0..64 {
        if out1.is_none() {
            if let Poll::Ready(v) = fut1.as_mut().poll(&mut cx) {
                out1 = Some(v);
            }
        }
        if out2.is_none() {
            if let Poll::Ready(v) = fut2.as_mut().poll(&mut cx) {
                out2 = Some(v);
            }
        }
        if out1.is_some() && out2.is_some() {
            break;
        }
    }
    (out1, out2)
}

/// Build a minimal V3 MINIX image in heap memory.
///
/// Layout (block size = 1024, V3 magic 0x4D5A, name_len = 60):
///   block 0 : boot block (zeros)
///   block 1 : superblock at offset 0 of the block
///   block 2 : inode bitmap (1 block)
///   block 3 : zone bitmap (1 block)
///   block 4 : inode table starts here. We have 16 inodes/block,
///             so with 32 inodes the table spans blocks 4-5.
///   block 6 : data zone — root dir
///   block 7 : data zone — file payload
///
/// `first_data_zone` is 6: the data region must start after the
/// inode table ends, as mkfs.minix lays it out. (With
/// `first_data_zone` = 5 the root dir shared block 5 with inodes
/// 17-32, so creating a 15th file overwrote the directory's `.`
/// slot with its inode — #3215.)
///
/// Inode 1 (root): mode = IFDIR|0755, size = 3*62 = 186 bytes,
///                 zone[0] = 6.
/// Inode 2 (file): mode = IFREG|0644, size = data.len(),
///                 zone[0] = 7.
pub(super) fn build_minix3_image(data: &[u8]) -> Vec<u8> {
    const BS: usize = 1024;
    const NBLOCKS: usize = 32;
    let mut img = vec![0u8; BS * NBLOCKS];

    // ── Superblock (block 1) ────────────────────────────────────
    let sb = &mut img[BS..BS * 2];
    // ninodes = 32 (small).
    sb[0..2].copy_from_slice(&32u16.to_le_bytes());
    // s_nzones (V1 only) - leave zero.
    // imap_blocks = 1
    sb[4..6].copy_from_slice(&1u16.to_le_bytes());
    // zmap_blocks = 1
    sb[6..8].copy_from_slice(&1u16.to_le_bytes());
    // first_data_zone = 6 (data starts after the 2-block inode table)
    sb[8..10].copy_from_slice(&6u16.to_le_bytes());
    // log_zone_size = 0
    sb[10..12].copy_from_slice(&0u16.to_le_bytes());
    // max_size = 0x7FFFFFFF
    sb[12..16].copy_from_slice(&0x7FFFFFFFu32.to_le_bytes());
    // magic = 0x4D5A
    sb[16..18].copy_from_slice(&magic::V3.to_le_bytes());
    // s_state = 0
    // s_zones (V2/V3) at offset 20 = NBLOCKS
    sb[20..24].copy_from_slice(&(NBLOCKS as u32).to_le_bytes());
    // s_block_size at offset 24 = 1024
    sb[24..26].copy_from_slice(&1024u16.to_le_bytes());

    // ── Inode bitmap (block 2) ──────────────────────────────────
    // Bit 0 reserved, bits 1 + 2 set (inodes 1 and 2 used).
    img[BS * 2] = 0b0000_0111;

    // ── Zone bitmap (block 3) ───────────────────────────────────
    // The zone-bitmap is indexed by zone-number-within-data-region.
    // In our image, data zones start at block 6 with first_data_zone
    // = 6. But the zone bitmap convention is bit 0 = "zone 0 of
    // data region" = our absolute zone 6. Bits 1 and 2 mark the root
    // dir (zone 6) and hi.txt (zone 7) used.
    img[BS * 3] = 0b0000_0111;

    // ── Inode table (block 4 onwards) ───────────────────────────
    // Inode 1 at offset 0 of block 4.
    let it = BS * 4;
    let i1 = &mut img[it..it + 64];
    // mode = IFDIR | 0755
    let mode_dir = super::inode::mode::IFDIR | 0o755;
    i1[0..2].copy_from_slice(&mode_dir.to_le_bytes());
    // nlinks = 2
    i1[2..4].copy_from_slice(&2u16.to_le_bytes());
    // size = 3 * 62 = 186 bytes (".", "..", file entry)
    i1[8..12].copy_from_slice(&186u32.to_le_bytes());
    // mtime = 0xCAFE
    i1[16..20].copy_from_slice(&0xCAFEu32.to_le_bytes());
    // zone[0] = 6
    i1[24..28].copy_from_slice(&6u32.to_le_bytes());

    // Inode 2 at offset 64.
    let i2 = &mut img[it + 64..it + 128];
    let mode_reg = super::inode::mode::IFREG | 0o644;
    i2[0..2].copy_from_slice(&mode_reg.to_le_bytes());
    i2[2..4].copy_from_slice(&1u16.to_le_bytes()); // nlinks
    i2[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    i2[16..20].copy_from_slice(&0x1234u32.to_le_bytes()); // mtime
    i2[24..28].copy_from_slice(&7u32.to_le_bytes()); // zone[0] = 7

    // ── Root directory contents (block 6) ───────────────────────
    let dr = BS * 6;
    // Entry 0: ino=1, "."
    img[dr..dr + 2].copy_from_slice(&1u16.to_le_bytes());
    img[dr + 2] = b'.';
    // Entry 1: ino=1, ".."
    img[dr + 62..dr + 64].copy_from_slice(&1u16.to_le_bytes());
    img[dr + 64] = b'.';
    img[dr + 65] = b'.';
    // Entry 2: ino=2, "hi.txt"
    img[dr + 124..dr + 126].copy_from_slice(&2u16.to_le_bytes());
    img[dr + 126..dr + 132].copy_from_slice(b"hi.txt");

    // ── File data (block 7) ─────────────────────────────────────
    img[BS * 7..BS * 7 + data.len()].copy_from_slice(data);

    img
}

fn smoke_minix_mount_ramblock_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let payload = b"hello minix\n";
    let img = build_minix3_image(payload);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("MinixVolume::mount failed"),
    };
    if volume.name() != "minix3" {
        return TestResult::Fail("expected V3 detection");
    }
    let root = volume.root();

    // Enumerate root: should see ".", "..", "hi.txt".
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate_async failed"),
    };
    if entries.len() != 3 {
        return TestResult::Fail("expected 3 entries in root");
    }
    if !entries
        .iter()
        .any(|(n, ft)| n == "hi.txt" && *ft == FileType::File)
    {
        return TestResult::Fail("hi.txt not enumerated as a file");
    }
    if !entries
        .iter()
        .any(|(n, ft)| n == "." && *ft == FileType::Dir)
    {
        return TestResult::Fail("'.' not enumerated as a dir");
    }

    // Look up the file.
    let file = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup_async hi.txt failed"),
    };

    // stat_async should give the correct size.
    let stat = match poll_once(file.stat_async()) {
        Some(Ok(s)) => s,
        _ => return TestResult::Fail("stat_async failed"),
    };
    if stat.size as usize != payload.len() {
        return TestResult::Fail("stat.size mismatch");
    }

    // Read back the contents.
    let mut buf = [0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read failed"),
    };
    if n != payload.len() || &buf[..n] != payload {
        return TestResult::Fail("file contents mismatch");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_mount_ramblock_round_trip);

/// `minix_statfs`: `f_blocks = (s_nzones - s_firstdatazone) <<
/// s_log_zone_size`, `f_bfree = f_bavail` the clear bits of the zone bitmap
/// (`minix_count_free_blocks`), `f_files = s_ninodes`, `f_ffree` the clear
/// bits of the inode bitmap, and `f_namelen` the version's name length.
/// `count_free` counts every bit of the bitmap blocks, so the image pads the
/// bits past the last inode and zone as set, as mkfs.minix does.
fn smoke_minix_statfs_counts_the_bitmaps() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    const BS: usize = 1024;
    let mut img = build_minix3_image(b"hello minix\n");
    // 32 inodes: bits 0..=32 are real. Zones 6..32: bits 0..=26 are real.
    for (block, real_bits) in [(2usize, 33usize), (3, 27)] {
        for bit in real_bits..BS * 8 {
            img[BS * block + bit / 8] |= 1 << (bit % 8);
        }
    }
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("MinixVolume::mount failed"),
    };
    let stat = match poll_once(volume.statfs()) {
        Some(Ok(stat)) => stat,
        _ => return TestResult::Fail("statfs failed"),
    };
    if stat.block_size != 1024 || stat.fragment_size != 1024 || stat.blocks != 26 {
        return TestResult::Fail("statfs did not report the 26 1024-byte data zones");
    }
    // Bits 0..=2 of each bitmap are set: 24 zones and 30 inodes are free.
    if stat.blocks_free != 24 || stat.blocks_available != 24 {
        return TestResult::Fail("statfs did not count the zone bitmap's free bits");
    }
    if stat.files != 32 || stat.files_free != 30 {
        return TestResult::Fail("statfs did not count the inode bitmap's free bits");
    }
    if stat.name_len != 60 {
        return TestResult::Fail("statfs f_namelen is not the V3 name length");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix/statfs",
    smoke_minix_statfs_counts_the_bitmaps
);

// ── Write smoke tests ───────────────────────────────────────────────

/// Build a fresh V3 image with enough room for write-path exercise.
/// `n_zones` (32) gives 26 data zones (24 free) — plenty for a couple
/// of small files + directories.
fn build_minix3_image_writable() -> Vec<u8> {
    build_minix3_image(b"")
}

fn smoke_minix_write_then_read_back() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    // Existing hi.txt file: write data into it, read back.
    let file = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let payload = b"freshly written data";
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
kernel_test_in!("drivers/fs/minix", smoke_minix_write_then_read_back);

fn smoke_minix_create_file_then_delete() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    // Create a new file.
    let _new_file = match poll_once(root.create("new.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    // Look it up.
    if poll_once(root.lookup_async("new.txt"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("created file not found on lookup");
    }
    // Unlink.
    if poll_once(root.unlink("new.txt"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("unlink failed");
    }
    // Lookup must now miss.
    match poll_once(root.lookup_async("new.txt")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("unlinked file still resolves"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_create_file_then_delete);

/// `minix_create` after `inode_init_owner`: a new file has its owner and its
/// whole mode on disk, and an owner that the format cannot hold makes no file.
fn smoke_minix_new_file_is_born_with_owner_and_mode() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    // The largest gid of the version, and one that it cannot hold.
    let cases = [
        (build_minix3_image_writable(), 65535, 65536),
        (build_minix1_image_writable(), 255, 256),
    ];
    for (image, gid, gid_too_large) in cases {
        let device = RamBlockDevice::from_image(512, image);
        let volume = match poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let root = volume.root();
        for (uid, gid) in [(65536, 0), (0, gid_too_large)] {
            let made = poll_once(root.create_with_attrs("large", 0o4755, uid, gid));
            if !matches!(made, Some(Err(FsError::Overflow))) {
                return TestResult::Fail("an owner that the format cannot hold was accepted");
            }
            if !matches!(
                poll_once(root.lookup_async("large")),
                Some(Err(FsError::NotFound))
            ) {
                return TestResult::Fail("a refused create left a file");
            }
        }
        let own = match poll_once(root.create_with_attrs("own", 0o4600, 1000, gid)) {
            Some(Ok(file)) => file,
            _ => return TestResult::Fail("create_with_attrs failed"),
        };
        if own.owners() != (1000, gid) || own.stat().mode.perms != 0o4600 {
            return TestResult::Fail("the new file has another owner or mode");
        }
        let attrs = narf_filesystem::NewDirAttrs {
            perms: 0o2700,
            uid: 1000,
            gid,
        };
        match poll_once(root.mkdir_with_attrs("dir", attrs)) {
            Some(Ok(dir)) if dir.dir_owners() == (1000, gid) && dir.dir_mode() == 0o2700 => {}
            _ => return TestResult::Fail("the new directory has another owner or mode"),
        }
        let fifo = narf_filesystem::FileType::Fifo;
        match poll_once(root.mknod_with_attrs("fifo", fifo, 0, 0o620, 1000, gid)) {
            Some(Ok(node)) if node.owners() == (1000, gid) && node.stat().mode.perms == 0o620 => {}
            _ => return TestResult::Fail("the new FIFO has another owner or mode"),
        }
        match poll_once(root.symlink_with_owner("link", "own", 1000, gid)) {
            Some(Ok(link)) if link.owners() == (1000, gid) => {}
            _ => return TestResult::Fail("the new symlink has another owner"),
        }
        // A mount of its own reads the disk.
        let again = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("second mount failed"),
        };
        match poll_once(again.root().lookup_async("own")) {
            Some(Ok(file)) if file.owners() == (1000, gid) && file.stat().mode.perms == 0o4600 => {}
            _ => return TestResult::Fail("the disk has another owner or mode"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_new_file_is_born_with_owner_and_mode
);

/// `add_nondir`, `minix_mkdir`: a new inode that cannot be written or named goes
/// back, and a name that the format has no room for is ENAMETOOLONG.
fn smoke_minix_failed_create_keeps_no_inode() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    // The number that the next new file gets.
    let next = match poll_once(volume.alloc_inode()) {
        Some(Ok(ino)) => ino,
        _ => return TestResult::Fail("alloc_inode failed"),
    };
    if !matches!(poll_once(volume.free_inode(next)), Some(Ok(()))) {
        return TestResult::Fail("free_inode failed");
    }
    // Not one zone is left for the contents of a directory or a symlink.
    while matches!(poll_once(volume.alloc_zone()), Some(Ok(_))) {}

    let long = "n".repeat(NameLen::N60.bytes() + 1);
    let too_long = [
        poll_once(root.create(&long)).map(|made| made.err()),
        poll_once(root.mkdir(&long)).map(|made| made.err()),
        poll_once(root.symlink(&long, "target")).map(|made| made.err()),
        poll_once(root.rename("hi.txt", &long)).map(|moved| moved.err()),
    ];
    if (too_long.iter()).any(|error| !matches!(error, Some(Some(FsError::NameTooLong)))) {
        return TestResult::Fail("a name of 61 bytes is not ENAMETOOLONG");
    }
    if !matches!(poll_once(root.mkdir("dir")), Some(Err(FsError::NoSpace)))
        || !matches!(
            poll_once(root.symlink("link", "target")),
            Some(Err(FsError::NoSpace))
        )
    {
        return TestResult::Fail("a full filesystem took a directory or a symlink");
    }
    match poll_once(volume.alloc_inode()) {
        Some(Ok(ino)) if ino == next => TestResult::Pass,
        _ => TestResult::Fail("a create that failed kept its inode"),
    }
}
kernel_test_in!("drivers/fs/minix", smoke_minix_failed_create_keeps_no_inode);

fn smoke_minix_mkdir_then_rmdir() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    if poll_once(root.mkdir("sub")).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("mkdir failed");
    }
    let Some(Ok(sub)) = poll_once(root.lookup_dir_async("sub")) else {
        return TestResult::Fail("created dir not found");
    };
    // Its times, held to the unsigned seconds of the format.
    let day = 86_400 * 1_000_000_000;
    if !matches!(
        poll_once(sub.set_dir_times_async(Some(-day), Some(day))),
        Some(Ok(()))
    ) || (sub.inode_attrs().atime_ns, sub.dir_mtime_ns()) != (0, day)
    {
        return TestResult::Fail("a directory's times were not set");
    }
    if poll_once(root.rmdir("sub")).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("rmdir failed");
    }
    // The directory is still open: it keeps its number, and has no names.
    let Some(Ok(next)) = poll_once(root.mkdir("next")) else {
        return TestResult::Fail("mkdir after rmdir failed");
    };
    if next.ino() == sub.ino() || sub.inode_attrs().nlink != 0 {
        return TestResult::Fail("the inode of an open directory was freed");
    }
    if !matches!(poll_once(sub.create("x")), Some(Err(FsError::NotFound)))
        || !matches!(
            poll_once(sub.readdir_async(0, 8)),
            Some(Err(FsError::NotFound))
        )
        || !matches!(
            poll_once(sub.lookup_async("..")),
            Some(Err(FsError::NotFound))
        )
        || !matches!(
            poll_once(root.rename_to("hi.txt", &*sub, "x", 0)),
            Some(Err(FsError::NotFound))
        )
    {
        return TestResult::Fail("a removed directory still has names");
    }
    let made = next.dir_mtime_ns();
    if !matches!(
        poll_once(sub.set_dir_times_async(None, Some(2 * day))),
        Some(Ok(()))
    ) || sub.dir_mtime_ns() != 2 * day
    {
        return TestResult::Fail("a removed directory's times were not set");
    }
    match poll_once(volume.read_inode(next.ino() as u32)) {
        Some(Ok(inode)) if narf_filesystem::WallNs::from(inode.mtime_ns()) == made => {}
        _ => return TestResult::Fail("a removed directory wrote over the next one"),
    }
    match poll_once(root.lookup_async("sub")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("rmdir'd dir still resolves"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_mkdir_then_rmdir);

/// Wait for a future that may wait for an RCU grace period, which each poll
/// brings nearer.
fn wait_rcu<F: core::future::Future>(future: F) -> Option<F::Output> {
    let mut future = alloc::boxed::Box::pin(future);
    (0..1_000_000).find_map(|_| poll_once(future.as_mut()))
}

/// A file that lost its last name stays whole for those who have it open
/// (`minix_evict_inode`): it reads and writes as before, no other file gets
/// its number or its zones, and all of it is free again after the last close.
fn smoke_minix_removed_open_file_keeps_its_zones() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{sb_flags::RDONLY, FsError, FsInstance};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    // One with an indirect zone, for the open file, and one without.
    const LEN: usize = 9 * 1024;
    const SMALL: usize = 3 * 1024;
    for replaced in [false, true] {
        let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
        let mounted = poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0));
        let Some(Ok(volume)) = mounted else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let write = |name: &str, len: usize, byte: u8| {
            let file = poll_once(root.create(name))?.ok()?;
            let wrote = poll_once(file.write(0, &vec![byte; len]))?.ok()?;
            (wrote == len).then_some(file)
        };
        let holds = |file: &dyn narf_filesystem::FileOps, len: usize, byte: u8| {
            let mut buf = vec![0u8; len];
            matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == len)
                && buf.iter().all(|&b| b == byte)
        };
        let free = || {
            let stat = poll_once(volume.statfs())?.ok()?;
            Some((stat.blocks_free, stat.files_free))
        };

        let moved = replaced.then(|| write("moved", SMALL, b'm'));
        let before = free();
        let Some(open) = write("open", LEN, b'o') else {
            return TestResult::Fail("could not write the file");
        };
        let removed = if replaced {
            poll_once(root.rename("moved", "open"))
        } else {
            poll_once(root.unlink("open"))
        };
        if !matches!(removed, Some(Ok(()))) || open.inode_attrs().nlink != 0 {
            return TestResult::Fail("the file was not removed");
        }
        let Some(next) = write("next", SMALL, b'n') else {
            return TestResult::Fail("could not write the next file");
        };
        if next.ino() == open.ino() || !holds(&*open, LEN, b'o') {
            return TestResult::Fail("an open file lost its inode or its data");
        }
        if !matches!(
            wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, "")),
            Some(Err(FsError::Busy))
        ) {
            return TestResult::Fail("a remount read-only took the last write from an open file");
        }
        // What the open file does stays its own.
        let done = matches!(poll_once(open.write(0, &[b'w'; LEN])), Some(Ok(LEN)))
            && holds(&*open, LEN, b'w')
            && matches!(poll_once(open.truncate(100)), Some(Ok(())))
            && matches!(poll_once(open.set_perms(0o600)), Some(Ok(())))
            && matches!(poll_once(open.truncate(0)), Some(Ok(())))
            && matches!(poll_once(open.write(0, &[b'z'; LEN])), Some(Ok(LEN)));
        if !done || !holds(&*next, SMALL, b'n') {
            return TestResult::Fail("a write to a removed file changed another one");
        }
        if let Some(moved) = moved {
            if !moved.is_some_and(|file| holds(&*file, SMALL, b'm')) {
                return TestResult::Fail("the file that replaced it is damaged");
            }
        }
        drop(next);
        if !matches!(poll_once(root.unlink("next")), Some(Ok(()))) {
            return TestResult::Fail("unlink of the next file failed");
        }
        // The last close frees it, and unmounting writes that down.
        let ino = open.ino() as u32;
        drop(open);
        if !matches!(
            wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, "")),
            Some(Ok(()))
        ) {
            return TestResult::Fail("a closed file kept a remount read-only from working");
        }
        if !matches!(wait_rcu(root.syncfs()), Some(Ok(()))) {
            return TestResult::Fail("syncfs failed");
        }
        match poll_once(volume.read_inode(ino)) {
            Some(Ok(inode)) if inode.mode == 0 && inode.nlinks == 0 => {}
            _ => return TestResult::Fail("the inode of a closed file was not cleared"),
        }
        drop((root, volume));
        let mounted = poll_once(MinixVolume::mount(device, DomainId::DRIVER_0));
        let Some(Ok(volume)) = mounted else {
            return TestResult::Fail("second mount failed");
        };
        let after = poll_once(volume.statfs());
        let after = after
            .and_then(|r| r.ok())
            .map(|s| (s.blocks_free, s.files_free));
        // A file that was replaced leaves the name to the one that was there
        // before.
        if before.is_none() || after != before {
            return TestResult::Fail("a removed file kept zones or its inode after the last close");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_removed_open_file_keeps_its_zones
);

/// `O_TMPFILE`: the file has no name, and all of it is free again after the last
/// close; `linkat` makes it an ordinary file. `O_EXCL` rules a name out, as does
/// the last unlink.
fn unnamed_files() -> Result<(), &'static str> {
    use alloc::sync::Arc;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{sb_flags::RDONLY, FileOps, FsError, FsInstance};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let mount = |device: Arc<RamBlockDevice>| {
        poll_once(MinixVolume::mount(device, DomainId::DRIVER_0))
            .and_then(|r| r.ok())
            .ok_or("mount failed")
    };
    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = mount(device.clone())?;
    let other = mount(RamBlockDevice::from_image(
        512,
        build_minix3_image_writable(),
    ))?;
    let root = volume.root();
    let free = |volume: &TcbArc<MinixVolume<RamBlockDevice>>| {
        poll_once(volume.statfs())
            .and_then(|r| r.ok())
            .map(|stat| (stat.blocks_free, stat.files_free))
            .ok_or("statfs failed")
    };
    let make = |body: &[u8]| -> Result<Arc<dyn FileOps>, &'static str> {
        let file = poll_once(root.tmpfile(0o640, 7, 8))
            .and_then(|r| r.ok())
            .ok_or("O_TMPFILE failed")?;
        match poll_once(file.write(0, body)) {
            Some(Ok(n)) if n == body.len() => Ok(file),
            _ => Err("write failed"),
        }
    };
    let link = |name: &str, file: &Arc<dyn FileOps>| poll_once(root.link_node(name, file.clone()));
    let holds = |file: &Arc<dyn FileOps>, body: &[u8]| {
        let mut read = vec![0u8; body.len() + 1];
        matches!(poll_once(file.read(0, &mut read)), Some(Ok(n)) if read[..n] == *body)
    };

    if !root.supports_tmpfile() {
        return Err("no O_TMPFILE on MINIX");
    }
    let before = free(&volume)?;
    let body = [b't'; 3000];
    let file = make(&body)?;
    if file.inode_attrs().nlink != 0
        || file.owners() != (7, 8)
        || file.stat().mode.perms != 0o640
        || !holds(&file, &body)
    {
        return Err("the file was not born with its mode, its owner and no link");
    }
    if !matches!(
        wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, "")),
        Some(Err(FsError::Busy))
    ) {
        return Err("a remount read-only worked with an unnamed file open");
    }
    drop(file);
    if !matches!(wait_rcu(root.syncfs()), Some(Ok(()))) || free(&volume)? != before {
        return Err("the closed file kept zones or its inode");
    }

    let exclusive = make(b"exclusive")?;
    exclusive.forbid_first_link();
    if link("excl", &exclusive) != Some(Err(FsError::NotFound)) {
        return Err("a file of O_EXCL got a name");
    }
    drop(exclusive);
    let file = make(&body)?;
    if link("hi.txt", &file) != Some(Err(FsError::Busy)) {
        return Err("linkat replaced a name");
    }
    if poll_once(other.root().link_node("far", file.clone())) != Some(Err(FsError::CrossDevice)) {
        return Err("a name was made on another filesystem");
    }
    if link("named", &file) != Some(Ok(())) || link("again", &file) != Some(Ok(())) {
        return Err("linkat failed");
    }
    if file.inode_attrs().nlink != 2 {
        return Err("the names were not counted");
    }
    let ino = file.ino();
    drop(file);
    if !matches!(wait_rcu(root.syncfs()), Some(Ok(()))) {
        return Err("syncfs failed");
    }

    let after = mount(RamBlockDevice::from_image(512, device.snapshot()))?;
    for name in ["named", "again"] {
        let found = poll_once(after.root().lookup_async(name))
            .and_then(|r| r.ok())
            .ok_or("a name is not on the disk")?;
        if found.ino() != ino || !holds(&found, &body) {
            return Err("the named file does not read back");
        }
    }

    let file = poll_once(root.lookup_async("named"))
        .and_then(|r| r.ok())
        .ok_or("lookup failed")?;
    for name in ["named", "again"] {
        if !matches!(poll_once(root.unlink(name)), Some(Ok(()))) {
            return Err("unlink failed");
        }
    }
    if link("late", &file) != Some(Err(FsError::NotFound)) {
        return Err("an unlinked file got a new name");
    }
    drop(file);
    if !matches!(wait_rcu(root.syncfs()), Some(Ok(()))) || free(&volume)? != before {
        return Err("the unlinked file kept zones or its inode");
    }
    Ok(())
}

fn smoke_minix_tmpfile() -> TestResult {
    match unnamed_files() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/fs/minix", smoke_minix_tmpfile);

/// An unmount frees a removed file although its node is still there: only a
/// dentry that is gone can hold one by then.
fn smoke_minix_unmount_frees_what_a_dentry_holds() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let Some(Ok(volume)) = poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(Ok(file)) = poll_once(root.create("f")) else {
        return TestResult::Fail("create failed");
    };
    if !matches!(poll_once(file.write(0, b"data")), Some(Ok(4)))
        || !matches!(poll_once(root.unlink("f")), Some(Ok(())))
    {
        return TestResult::Fail("could not write and remove a file");
    }
    let mode = || {
        poll_once(volume.read_inode(file.ino() as u32))?
            .ok()
            .map(|i| i.mode)
    };
    if !matches!(wait_rcu(root.syncfs()), Some(Ok(()))) || matches!(mode(), None | Some(0)) {
        return TestResult::Fail("syncfs freed a file that is open");
    }
    volume.kill_sb();
    if !matches!(wait_rcu(root.syncfs()), Some(Ok(()))) || mode() != Some(0) {
        return TestResult::Fail("an unmount left a removed file allocated");
    }
    // Its node lets go of nothing that another file has by now.
    let Some(Ok(next)) = poll_once(root.create("next")) else {
        return TestResult::Fail("create after the unmount failed");
    };
    if next.ino() != file.ino() {
        return TestResult::Fail("the freed inode number was not used again");
    }
    let size = next.stat().size;
    if matches!(poll_once(file.write(0, b"stale")), Some(Ok(_))) || next.stat().size != size {
        return TestResult::Fail("a node of the freed file wrote into the next one");
    }
    drop(file);
    if !matches!(wait_rcu(root.syncfs()), Some(Ok(())))
        || !matches!(
            poll_once(volume.read_inode(next.ino() as u32)),
            Some(Ok(inode)) if inode.mode != 0
        )
    {
        return TestResult::Fail("an inode was freed twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_unmount_frees_what_a_dentry_holds
);

/// The count of links goes no further than the format holds it: `EMLINK` at
/// 250 on V1, whose field has 8 bits, and at 65530 on V2 and V3.
fn smoke_minix_link_count_has_a_limit() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    for (image, limit) in [
        (build_minix1_image_writable(), 250),
        (build_minix3_image_writable(), 65530),
    ] {
        let device = RamBlockDevice::from_image(512, image);
        let mounted = poll_once(MinixVolume::mount(device, DomainId::DRIVER_0));
        let Some(Ok(volume)) = mounted else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let Some(Ok(file)) = poll_once(root.create("f")) else {
            return TestResult::Fail("create failed");
        };
        let set_links = |ino: u32, nlinks: u16| {
            let mut inode = poll_once(volume.read_inode(ino))?.ok()?;
            inode.nlinks = nlinks;
            poll_once(volume.write_inode(ino, &inode))?.ok()
        };
        let ino = file.ino() as u32;
        if set_links(ino, limit - 1).is_none() || set_links(1, limit).is_none() {
            return TestResult::Fail("could not set a link count");
        }
        if !matches!(poll_once(root.link("f", "last")), Some(Ok(())))
            || u32::from(limit) != file.inode_attrs().nlink
        {
            return TestResult::Fail("the last link that fits was refused");
        }
        if !matches!(
            poll_once(root.link("f", "more")),
            Some(Err(FsError::TooManyLinks))
        ) || !matches!(poll_once(root.mkdir("d")), Some(Err(FsError::TooManyLinks)))
        {
            return TestResult::Fail("a link past the limit was made");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_link_count_has_a_limit);

// ── Timestamps ──────────────────────────────────────────────────────
//
// Linux `minix_V2_iget` sets atime/mtime/ctime from the inode's three
// unsigned 32-bit seconds fields with 0 nanoseconds; `minix_V1_iget`
// reports V1's single `i_time` as all three. Before this, the driver fed
// the raw SECONDS into `Stat::mtime_cycles` (a monotonic-cycle count) and
// reported every directory as the epoch.

/// Write `atime`/`mtime`/`ctime` into the V3 inode `ino` of an image from
/// [`build_minix3_image`] (inode table at block 4, 64-byte inodes).
fn put_minix3_times(img: &mut [u8], ino: usize, atime: u32, mtime: u32, ctime: u32) {
    let off = 1024 * 4 + (ino - 1) * 64;
    img[off + 12..off + 16].copy_from_slice(&atime.to_le_bytes());
    img[off + 16..off + 20].copy_from_slice(&mtime.to_le_bytes());
    img[off + 20..off + 24].copy_from_slice(&ctime.to_le_bytes());
}

const NS: u64 = 1_000_000_000;

/// A file's stat times are its on-disk seconds, exactly, each from its own
/// field; `Stat::mtime_cycles` encodes the wall-clock ns, not raw seconds.
fn smoke_minix_file_reports_exact_times() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    const ATIME: u32 = 1_600_000_001;
    const MTIME: u32 = 1_700_000_002;
    const CTIME: u32 = 1_650_000_003;
    let mut img = build_minix3_image(b"payload");
    put_minix3_times(&mut img, 2, ATIME, MTIME, CTIME);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let attrs = file.inode_attrs();
    if attrs.mtime_ns != (u64::from(MTIME) * NS).into() {
        return TestResult::Fail("file mtime_ns is not the on-disk i_mtime");
    }
    if attrs.atime_ns != (u64::from(ATIME) * NS).into() {
        return TestResult::Fail("file atime_ns is not the on-disk i_atime");
    }
    if attrs.ctime_ns != (u64::from(CTIME) * NS).into() {
        return TestResult::Fail("file ctime_ns is not the on-disk i_ctime");
    }
    let stat = file.stat();
    if stat.mtime_cycles != narf_time::ns_to_cycles(u64::from(MTIME) * NS) {
        return TestResult::Fail("Stat::mtime_cycles does not encode the wall-clock mtime");
    }
    // Negative: the old encoding stuffed raw seconds into the cycle count.
    if stat.mtime_cycles == u64::from(MTIME) {
        return TestResult::Fail("Stat::mtime_cycles still holds raw seconds");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_file_reports_exact_times);

/// The mount root and a looked-up subdirectory report their on-disk
/// `i_mtime` through both `dir_mtime_ns` and `inode_attrs`, not the
/// epoch — including a fresh `root()` after a write to the root inode.
fn smoke_minix_dir_reports_mtime() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    const ROOT_MTIME: u32 = 1_650_000_123;
    const ROOT_CTIME: u32 = 1_650_000_456;
    let mut img = build_minix3_image(b"");
    put_minix3_times(&mut img, 1, ROOT_MTIME, ROOT_MTIME, ROOT_CTIME);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let want = u64::from(ROOT_MTIME) * NS;
    if root.dir_mtime_ns() != want.into() {
        return TestResult::Fail("root dir_mtime_ns is not the on-disk i_mtime");
    }
    let attrs = root.inode_attrs();
    if attrs.mtime_ns != want.into() || attrs.ctime_ns != (u64::from(ROOT_CTIME) * NS).into() {
        return TestResult::Fail("root InodeAttrs times are not exact");
    }
    // mkdir rewrites the root inode; a fresh root() must still carry real
    // times, and the new subdirectory reports the same mtime however it is
    // reached.
    let sub = match poll_once(root.mkdir("sub")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    if sub.dir_mtime_ns() == 0 || sub.dir_mtime_ns() != sub.inode_attrs().mtime_ns {
        return TestResult::Fail("new subdirectory reports no mtime");
    }
    let looked_up = match poll_once(root.lookup_dir_async("sub")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir sub failed"),
    };
    if looked_up.dir_mtime_ns() != sub.dir_mtime_ns() {
        return TestResult::Fail("looked-up subdirectory mtime differs from created");
    }
    let root_mtime = volume.root().dir_mtime_ns();
    if root_mtime != root.dir_mtime_ns() || root_mtime == want.into() {
        return TestResult::Fail("root() does not have the mtime of the last change");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_dir_reports_mtime);

/// Format edges: V1's single `i_time` is atime, mtime and ctime alike;
/// the seconds are UNSIGNED (`s_time_max = U32_MAX`), so a value past
/// 2038 is not a negative time; and a V2 write-back keeps atime and ctime
/// instead of zeroing / clobbering them.
fn smoke_minix_time_format_edges() -> TestResult {
    const LATE: u32 = 0xF000_0000; // year 2097, > i32::MAX
    let mut v1 = vec![0u8; 32];
    v1[0..2].copy_from_slice(&(super::inode::mode::IFREG | 0o644).to_le_bytes());
    v1[8..12].copy_from_slice(&LATE.to_le_bytes());
    let Some(i) = Inode::decode(MinixVersion::V1, &v1, 0) else {
        return TestResult::Fail("V1 decode failed");
    };
    let want = u64::from(LATE) * NS;
    if i.mtime_ns() != want || i.atime_ns() != want || i.ctime_ns() != want {
        return TestResult::Fail("V1 i_time is not reported as atime/mtime/ctime");
    }
    if i.mtime_ns() <= (i32::MAX as u64) * NS {
        return TestResult::Fail("post-2038 seconds decoded as signed");
    }

    let mut v2 = vec![0u8; 64];
    v2[0..2].copy_from_slice(&(super::inode::mode::IFREG | 0o644).to_le_bytes());
    v2[12..16].copy_from_slice(&11u32.to_le_bytes()); // i_atime
    v2[16..20].copy_from_slice(&22u32.to_le_bytes()); // i_mtime
    v2[20..24].copy_from_slice(&33u32.to_le_bytes()); // i_ctime
    let Some(j) = Inode::decode(MinixVersion::V2, &v2, 0) else {
        return TestResult::Fail("V2 decode failed");
    };
    if j.atime_ns() != 11 * NS || j.mtime_ns() != 22 * NS || j.ctime_ns() != 33 * NS {
        return TestResult::Fail("V2 times not decoded from their own fields");
    }
    let mut out = vec![0u8; 64];
    j.encode(MinixVersion::V2, &mut out, 0);
    if out[12..24] != v2[12..24] {
        return TestResult::Fail("V2 encode did not write back atime/mtime/ctime");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_time_format_edges);

/// The minix half of the `mmap_cache_generation` contract (see the
/// FAT smoke of the same name): the generation lives in the volume,
/// keyed by inode number, so every open of one file reports the same
/// value and a mutation through any open — or a final unlink that
/// releases the inode's zones — moves it for all of them.
fn smoke_minix_mmap_cache_generation_tracks_mutations() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let file = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let g0 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("regular file reports no cache generation"),
    };
    let reopened = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup failed"),
    };
    if reopened.mmap_cache_generation() != Some(g0) {
        return TestResult::Fail("two opens of one file disagree on generation");
    }
    if poll_once(reopened.write(0, b"HI"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("write through second open failed");
    }
    let g1 = file.mmap_cache_generation();
    if g1 == Some(g0) || reopened.mmap_cache_generation() != g1 {
        return TestResult::Fail("write through a second open did not invalidate");
    }
    if poll_once(file.truncate(1)).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("truncate failed");
    }
    if file.mmap_cache_generation() == g1 || file.mmap_cache_generation().is_none() {
        return TestResult::Fail("truncate did not move the generation");
    }
    // An unrelated file's generation does not move with hi.txt's.
    let other = match poll_once(root.create("other.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create other.txt failed"),
    };
    let og = other.mmap_cache_generation();
    if og.is_none() {
        return TestResult::Fail("created file reports no cache generation");
    }
    if poll_once(file.write(0, b"x")).and_then(|r| r.ok()) != Some(1) {
        return TestResult::Fail("second write failed");
    }
    if other.mmap_cache_generation() != og {
        return TestResult::Fail("a write to one file moved another file's generation");
    }
    // A directory is not a cacheable file.
    if poll_once(root.mkdir("subdir"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("mkdir failed");
    }
    let dir = match poll_once(root.lookup_async("subdir")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup subdir failed"),
    };
    if dir.mmap_cache_generation().is_some() {
        return TestResult::Fail("directory reports a cache generation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_mmap_cache_generation_tracks_mutations
);

/// The final-unlink half of the minix generation contract (#742):
/// when the last link to a file is unlinked, its zones are released
/// under any node still holding it open, so the generation must move
/// for that held node — otherwise pages it retained would keep
/// validating against an inode whose number (and zones) a later
/// create can recycle.
fn smoke_minix_mmap_cache_generation_moves_on_final_unlink() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.create("doomed.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create doomed.txt failed"),
    };
    if poll_once(file.write(0, b"data")).and_then(|r| r.ok()) != Some(4) {
        return TestResult::Fail("seed write failed");
    }
    let g0 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("regular file reports no cache generation"),
    };
    if !matches!(poll_once(root.unlink("doomed.txt")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }
    match file.mmap_cache_generation() {
        Some(g) if g != g0 => {}
        Some(_) => return TestResult::Fail("final unlink did not move the generation"),
        None => return TestResult::Fail("generation vanished after final unlink"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_mmap_cache_generation_moves_on_final_unlink
);

/// The shared page cache keys retained pages by
/// `mmap_backing_identity`, so the identity must belong to the
/// inode, not to the node an open minted (issue #679): two opens of
/// one file report the volume anchor for its inode number, a
/// different inode reports a different anchor, and the value
/// survives the first open.
fn smoke_minix_mmap_identity_is_per_inode() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let first = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let second = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup failed"),
    };
    if alloc::sync::Arc::ptr_eq(&first, &second) {
        return TestResult::Fail("expected two distinct opens of hi.txt");
    }
    if first.mmap_backing_identity() != second.mmap_backing_identity() {
        return TestResult::Fail("two opens of one inode report different mmap identities");
    }
    let other = match poll_once(root.create("other.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create other.txt failed"),
    };
    if other.mmap_backing_identity() == first.mmap_backing_identity() {
        return TestResult::Fail("two inodes share an mmap identity");
    }
    let identity = first.mmap_backing_identity();
    drop(first);
    if second.mmap_backing_identity() != identity {
        return TestResult::Fail("the identity changed while an open of the inode was alive");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_mmap_identity_is_per_inode);

/// Inode reuse after unlink (issue #679): the inode allocator hands
/// a freed number to the next create once no open of the old file is
/// left. Pages of the old file may still be retained, under an anchor
/// whose address may be used again — what must separate the two files
/// is the generation: the final unlink and the create each issue a
/// fresh one, so the old tenant's retained pages can never validate
/// against the new file.
fn smoke_minix_mmap_identity_inode_reuse_after_unlink() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image_writable();
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let first = match poll_once(root.create("one.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create one.txt failed"),
    };
    if poll_once(first.write(0, b"ONE")).and_then(|r| r.ok()) != Some(3) {
        return TestResult::Fail("write through one.txt failed");
    }
    let ino = first.ino();
    let id_first = first.mmap_backing_identity();
    let gen_first = match first.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("one.txt reports no cache generation"),
    };
    // Unlink while `first` stays open — the POSIX case that leaves a
    // live node holding a dead file's pages.
    if poll_once(root.unlink("one.txt"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("unlink one.txt failed");
    }
    let meanwhile = match poll_once(root.create("open.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create open.txt failed"),
    };
    if meanwhile.ino() == ino || meanwhile.mmap_backing_identity() == id_first {
        return TestResult::Fail("a new file has the identity of one that is still open");
    }
    drop(first);
    let second = match poll_once(root.create("two.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create two.txt failed"),
    };
    if second.ino() != ino {
        return TestResult::Fail("inode number was not reused (test premise)");
    }
    if second.mmap_cache_generation() == Some(gen_first) {
        return TestResult::Fail(
            "new tenant of a recycled inode validates against the old tenant's generation",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_mmap_identity_inode_reuse_after_unlink
);

// ── Truncate-shrink fixtures (issue #844) ────────────────────────
//
// Before the fix, shrink only moved `i_size`: every zone past the
// new EOF stayed allocated, the partial tail zone kept its bytes,
// and a later regrow (a size-only bump) re-served the stale
// pre-shrink bytes instead of zeros. These fixtures pin the
// release-and-zero semantics at driver level, mirroring the
// syscall-level coherence pin for the same defect (Refs #742).

use narf_filesystem::FsInstance as _;

use super::volume::MinixVolume;

/// Position-dependent pattern that never produces a zero byte, so
/// any zero in a read range is proof of zero-fill and any stale
/// pre-shrink byte is distinguishable from it.
fn shrink_pattern_at(off: usize) -> u8 {
    (1 + (off % 250)) as u8
}

fn shrink_pattern(len: usize) -> Vec<u8> {
    (0..len).map(shrink_pattern_at).collect()
}

/// Zone-bitmap probe for the test images: the zone bitmap is
/// block 3; the allocation ordinal for zone `z` is
/// `z - first_data_zone + 1` (see `free_zone`). The V1 fixture's
/// `first_data_zone` is 5, the V3 fixture's is 6.
fn image_zone_used(img: &[u8], zone: u32, first_data_zone: u32) -> bool {
    let ordinal = zone - first_data_zone + 1;
    img[3 * 1024 + (ordinal / 8) as usize] & (1u8 << (ordinal % 8)) != 0
}

/// Absolute zone numbers backing file-zone indices `0..count` of
/// `inode`, in index order (holes skipped — fixtures use fully
/// allocated files, and callers assert the count).
async fn file_zones(
    volume: &MinixVolume<narf_block::ram::RamBlockDevice>,
    inode: &Inode,
    count: u32,
) -> Vec<u32> {
    let mut out = Vec::new();
    for idx in 0..count {
        if let Ok(Some(z)) = volume.map_block(inode, idx).await {
            out.push(z);
        }
    }
    out
}

/// The #862 pin scenario at driver level: write a pattern across
/// multiple zones, shrink mid-zone, regrow — the regrown range
/// must read as zeros, the kept range as the pattern, and the
/// partial tail zone must be zeroed on disk (the regrow is a
/// size-only bump, so the zeros have to come from the shrink).
fn smoke_minix_truncate_shrink_regrow_reads_zeros() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = match poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let data = shrink_pattern(3 * 4096);
    match poll_once(file.write(0, &data)) {
        Some(Ok(12288)) => {}
        _ => return TestResult::Fail("write pattern failed"),
    }
    let before = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    let zones = match poll_once(file_zones(&volume, &before, 12)) {
        Some(z) => z,
        _ => return TestResult::Fail("zone walk failed"),
    };
    if zones.len() != 12 {
        return TestResult::Fail("fixture file does not span 12 zones");
    }
    match poll_once(file.truncate(5000)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("shrink to 5000 failed"),
    }
    let img = device.snapshot();
    for (idx, zone) in zones.iter().enumerate() {
        if image_zone_used(&img, *zone, 6) != (idx < 5) {
            return TestResult::Fail("kept/released zone bitmap state wrong after shrink");
        }
    }
    // Partial tail zone (index 4, file bytes 4096..5120): [0, 904)
    // preserved, [904, 1024) zeroed on disk.
    let tail = &img[zones[4] as usize * 1024..zones[4] as usize * 1024 + 1024];
    for (i, b) in tail.iter().enumerate() {
        let want = if i < 904 {
            shrink_pattern_at(4096 + i)
        } else {
            0
        };
        if *b != want {
            return TestResult::Fail("partial tail zone not zeroed on disk by shrink");
        }
    }
    let shrunk = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read shrunk inode failed"),
    };
    if shrunk.size != 5000 || shrunk.zones[5] != 0 || shrunk.zones[6] != 0 {
        return TestResult::Fail("on-disk inode not shrunk / direct tail slots not cleared");
    }
    match poll_once(file.truncate(3 * 4096)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("regrow failed"),
    }
    let mut back = vec![0u8; 3 * 4096];
    match poll_once(file.read(0, &mut back)) {
        Some(Ok(12288)) => {}
        _ => return TestResult::Fail("read back failed"),
    }
    for (off, b) in back.iter().enumerate() {
        let want = if off < 5000 {
            shrink_pattern_at(off)
        } else {
            0
        };
        if *b != want {
            return TestResult::Fail("regrown range resurrected stale pre-shrink bytes");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_truncate_shrink_regrow_reads_zeros
);

/// Shrink from the indirect range back into the direct range: the
/// whole single-indirect chain detaches — its data zones AND the
/// indirect block itself are freed — and the freed zones are
/// genuinely reusable by a later file.
fn smoke_minix_truncate_shrink_releases_indirect_zones() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = match poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let data = shrink_pattern(20480);
    match poll_once(file.write(0, &data)) {
        Some(Ok(20480)) => {}
        _ => return TestResult::Fail("write pattern failed"),
    }
    let before = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    let ind_block = before.zones[super::inode::IND_SLOT];
    if ind_block == 0 {
        return TestResult::Fail("fixture did not reach the indirect range");
    }
    let zones = match poll_once(file_zones(&volume, &before, 20)) {
        Some(z) => z,
        _ => return TestResult::Fail("zone walk failed"),
    };
    if zones.len() != 20 {
        return TestResult::Fail("fixture file does not span 20 zones");
    }
    match poll_once(file.truncate(5000)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("shrink to 5000 failed"),
    }
    let after = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read shrunk inode failed"),
    };
    if after.size != 5000
        || after.zones[super::inode::IND_SLOT] != 0
        || after.zones[5] != 0
        || after.zones[6] != 0
    {
        return TestResult::Fail("indirect root / direct tail slots not detached on disk");
    }
    let img = device.snapshot();
    for (idx, zone) in zones.iter().enumerate() {
        if image_zone_used(&img, *zone, 6) != (idx < 5) {
            return TestResult::Fail("kept/released zone bitmap state wrong after shrink");
        }
    }
    if image_zone_used(&img, ind_block, 6) {
        return TestResult::Fail("the indirect block itself was not freed");
    }
    // Freed zones are reusable: a fresh file allocates and reads
    // back cleanly, and the shrunk file's kept range is undisturbed.
    let other = match poll_once(volume.root().create("o.bin")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create o.bin failed"),
    };
    let payload = shrink_pattern(3000);
    match poll_once(other.write(0, &payload)) {
        Some(Ok(3000)) => {}
        _ => return TestResult::Fail("write o.bin failed"),
    }
    let mut back = vec![0u8; 3000];
    match poll_once(other.read(0, &mut back)) {
        Some(Ok(3000)) => {}
        _ => return TestResult::Fail("read o.bin failed"),
    }
    if back != payload {
        return TestResult::Fail("file written into freed zones reads back wrong");
    }
    let mut kept = vec![0u8; 5000];
    match poll_once(file.read(0, &mut kept)) {
        Some(Ok(5000)) => {}
        _ => return TestResult::Fail("read kept range failed"),
    }
    if kept != shrink_pattern(5000) {
        return TestResult::Fail("shrunk file's kept range was disturbed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_truncate_shrink_releases_indirect_zones
);

/// Shrink to a size still inside the single-indirect range: the
/// indirect block survives, only its out-of-range slots are
/// cleared (on disk) and their zones freed; the last kept indirect
/// zone's tail is zeroed.
fn smoke_minix_truncate_shrink_inside_indirect_keeps_block() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = match poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let data = shrink_pattern(20480);
    match poll_once(file.write(0, &data)) {
        Some(Ok(20480)) => {}
        _ => return TestResult::Fail("write pattern failed"),
    }
    let before = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    let ind_block = before.zones[super::inode::IND_SLOT];
    if ind_block == 0 {
        return TestResult::Fail("fixture did not reach the indirect range");
    }
    let zones = match poll_once(file_zones(&volume, &before, 20)) {
        Some(z) => z,
        _ => return TestResult::Fail("zone walk failed"),
    };
    if zones.len() != 20 {
        return TestResult::Fail("fixture file does not span 20 zones");
    }
    // keep = ceil(10340 / 1024) = 11 zones (indices 0..10).
    match poll_once(file.truncate(10340)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("shrink to 10340 failed"),
    }
    let after = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read shrunk inode failed"),
    };
    if after.size != 10340 || after.zones[super::inode::IND_SLOT] != ind_block {
        return TestResult::Fail("indirect block did not survive a shrink into its range");
    }
    let img = device.snapshot();
    // On-disk indirect slots: slot s backs file index 7 + s; slots
    // for indices 7..10 live, indices 11.. cleared.
    let ind_off = ind_block as usize * 1024;
    for slot in 0..13usize {
        let off = ind_off + slot * 4;
        let val = u32::from_le_bytes(img[off..off + 4].try_into().unwrap());
        let want = if slot < 4 { zones[7 + slot] } else { 0 };
        if val != want {
            return TestResult::Fail("on-disk indirect slots wrong after partial shrink");
        }
    }
    for (idx, zone) in zones.iter().enumerate() {
        if image_zone_used(&img, *zone, 6) != (idx < 11) {
            return TestResult::Fail("kept/released zone bitmap state wrong after shrink");
        }
    }
    if !image_zone_used(&img, ind_block, 6) {
        return TestResult::Fail("kept indirect block was freed");
    }
    // Partial tail: index 10 covers 10240..11264; the new EOF is
    // 100 bytes in, so [100, 1024) of that zone is zeroed on disk.
    let tail_zone = zones[10] as usize * 1024;
    for i in 0..1024 {
        let want = if i < 100 {
            shrink_pattern_at(10240 + i)
        } else {
            0
        };
        if img[tail_zone + i] != want {
            return TestResult::Fail("indirect partial tail zone not zeroed on disk");
        }
    }
    let mut back = vec![0u8; 10340];
    match poll_once(file.read(0, &mut back)) {
        Some(Ok(10340)) => {}
        _ => return TestResult::Fail("read back failed"),
    }
    if back != shrink_pattern(10340) {
        return TestResult::Fail("kept range reads back wrong after partial shrink");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_truncate_shrink_inside_indirect_keeps_block
);

/// Shrink to zero takes the existing full-release path; pin that
/// it still releases every zone and clears the inode.
fn smoke_minix_truncate_shrink_to_zero_releases_all_zones() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = match poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let data = shrink_pattern(3000);
    match poll_once(file.write(0, &data)) {
        Some(Ok(3000)) => {}
        _ => return TestResult::Fail("write pattern failed"),
    }
    let before = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    let zones = match poll_once(file_zones(&volume, &before, 3)) {
        Some(z) => z,
        _ => return TestResult::Fail("zone walk failed"),
    };
    if zones.len() != 3 {
        return TestResult::Fail("fixture file does not span 3 zones");
    }
    match poll_once(file.truncate(0)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("shrink to zero failed"),
    }
    let after = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    if after.size != 0 || after.zones.iter().any(|z| *z != 0) {
        return TestResult::Fail("size-0 inode still claims zones");
    }
    let img = device.snapshot();
    for zone in &zones {
        if image_zone_used(&img, *zone, 6) {
            return TestResult::Fail("zone not freed by shrink to zero");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_truncate_shrink_to_zero_releases_all_zones
);

/// Test-only block device that delegates to a RAM device but fails
/// write submissions once an armed budget of successful writes is
/// spent — used to fail a shrink mid-flight. `u32::MAX` budget
/// means disarmed.
struct FailWritesDevice {
    inner: alloc::sync::Arc<narf_block::ram::RamBlockDevice>,
    writes_left: alloc::sync::Arc<core::sync::atomic::AtomicU32>,
}

impl narf_block::BlockDevice for FailWritesDevice {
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
        req: narf_block::BlockRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        use core::sync::atomic::Ordering;
        let fail = if matches!(req.op, narf_block::BlockOp::Write { .. }) {
            // Spend one write from the armed budget. The observed
            // value is the budget before this write: u32::MAX =
            // disarmed (pass), n > 0 = spent one (pass), 0 = budget
            // exhausted (fail). `fetch_update` reports the value
            // via Ok when the closure updated it and via Err when
            // it declined (MAX / 0), so read both arms the same way.
            let observed =
                match self
                    .writes_left
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                        if v == u32::MAX || v == 0 {
                            None
                        } else {
                            Some(v - 1)
                        }
                    }) {
                    Ok(prev) => prev,
                    Err(cur) => cur,
                };
            observed == 0
        } else {
            false
        };
        let inner = self.inner.clone();
        async move {
            if fail {
                return narf_block::BlockCompletion {
                    tag: 0,
                    user_tag: req.user_tag,
                    result: Err(narf_block::BlockError::IOError),
                };
            }
            inner.submit(req).await
        }
    }
    async fn flush(&self) {}
    async fn discard(&self, _range: narf_block::LbaRange) {}
    async fn cancel(&self, _tag: u64) -> narf_block::CancelResult {
        narf_block::CancelResult::NotFound
    }
}

/// A write failure mid-shrink must leave the volume consistent:
/// the on-disk inode still claims the old size, every zone it
/// references is still allocated, and the kept data is intact.
/// (Zones detached before the failure may leak — marked used but
/// unreferenced — never the reverse.)
fn smoke_minix_truncate_shrink_failure_keeps_size_and_zones() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};

    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let inner = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let budget = alloc::sync::Arc::new(AtomicU32::new(u32::MAX));
    let device = alloc::sync::Arc::new(FailWritesDevice {
        inner: inner.clone(),
        writes_left: budget.clone(),
    });
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let data = shrink_pattern(20480);
    match poll_once(file.write(0, &data)) {
        Some(Ok(20480)) => {}
        _ => return TestResult::Fail("write pattern failed"),
    }
    // Budget: the shrink's indirect-block write-back (one 1024-byte
    // block = two 512-byte sector writes) plus one more write
    // succeed; the detach-persisting inode write then fails.
    budget.store(3, Ordering::SeqCst);
    match poll_once(file.truncate(5000)) {
        Some(Err(_)) => {}
        _ => return TestResult::Fail("armed device did not fail the shrink"),
    }
    if file.stat().size != 20480 {
        return TestResult::Fail("size moved despite the failed shrink");
    }
    let mut kept = vec![0u8; 5000];
    match poll_once(file.read(0, &mut kept)) {
        Some(Ok(5000)) => {}
        _ => return TestResult::Fail("read kept range failed"),
    }
    if kept != shrink_pattern(5000) {
        return TestResult::Fail("kept data damaged by the failed shrink");
    }
    let on_disk = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    if on_disk.size != 20480 {
        return TestResult::Fail("on-disk size moved despite the failed shrink");
    }
    let img = inner.snapshot();
    for idx in 0..20 {
        let zone = match poll_once(volume.map_block(&on_disk, idx)) {
            Some(Ok(z)) => z,
            _ => return TestResult::Fail("zone walk failed"),
        };
        if let Some(zone) = zone {
            if !image_zone_used(&img, zone, 6) {
                return TestResult::Fail("a zone referenced by the live inode was freed");
            }
        }
    }
    // The volume is still usable: disarmed, the same shrink now
    // succeeds and the regrow reads zeros.
    budget.store(u32::MAX, Ordering::SeqCst);
    match poll_once(file.truncate(5000)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("retry shrink failed"),
    }
    match poll_once(file.truncate(12288)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("regrow failed"),
    }
    let mut back = vec![0u8; 12288];
    match poll_once(file.read(0, &mut back)) {
        Some(Ok(12288)) => {}
        _ => return TestResult::Fail("read back failed"),
    }
    for (off, b) in back.iter().enumerate() {
        let want = if off < 5000 {
            shrink_pattern_at(off)
        } else {
            0
        };
        if *b != want {
            return TestResult::Fail("post-recovery regrow resurrected stale bytes");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_truncate_shrink_failure_keeps_size_and_zones
);

/// Minimal V1 (0x138F, 30-char names) image in the V3 fixtures'
/// layout: 32 inodes, imap block 2, zmap block 3, inode table at
/// block 4, first data zone 5, root inode 1 (zone 5), `hi.txt`
/// inode 2 with zone 6 preassigned and size 0.
pub(super) fn build_minix1_image_writable() -> Vec<u8> {
    const BS: usize = 1024;
    const NBLOCKS: usize = 32;
    let mut img = vec![0u8; BS * NBLOCKS];
    let sb = BS;
    img[sb..sb + 2].copy_from_slice(&32u16.to_le_bytes()); // s_ninodes
    img[sb + 2..sb + 4].copy_from_slice(&(NBLOCKS as u16).to_le_bytes()); // s_nzones
    img[sb + 4..sb + 6].copy_from_slice(&1u16.to_le_bytes()); // s_imap_blocks
    img[sb + 6..sb + 8].copy_from_slice(&1u16.to_le_bytes()); // s_zmap_blocks
    img[sb + 8..sb + 10].copy_from_slice(&5u16.to_le_bytes()); // s_firstdatazone
    img[sb + 10..sb + 12].copy_from_slice(&0u16.to_le_bytes()); // s_log_zone_size
    img[sb + 12..sb + 16].copy_from_slice(&((7 + 512 + 512 * 512) * 1024u32).to_le_bytes()); // s_max_size
    img[sb + 16..sb + 18].copy_from_slice(&0x138Fu16.to_le_bytes()); // V1, 30-char names
    img[BS * 2] = 0b0000_0111; // inode bitmap: reserved + inodes 1, 2
    img[BS * 3] = 0b0000_0111; // zone bitmap: reserved + zones 5, 6
                               // V1 inodes are 32 bytes; 32 per block, table at block 4.
    let put_inode = |img: &mut [u8], ino: usize, mode: u16, size: u32, nlinks: u8, zone0: u16| {
        let off = BS * 4 + (ino - 1) * 32;
        img[off..off + 2].copy_from_slice(&mode.to_le_bytes());
        img[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
        img[off + 8..off + 12].copy_from_slice(&0xcafeu32.to_le_bytes());
        img[off + 13] = nlinks;
        img[off + 14..off + 16].copy_from_slice(&zone0.to_le_bytes());
    };
    put_inode(&mut img, 1, 0o040755, 96, 2, 5); // root dir: 3 entries x 32 bytes
    put_inode(&mut img, 2, 0o100644, 0, 1, 6);
    let root_off = BS * 5;
    let put_entry = |img: &mut [u8], idx: usize, ino: u16, name: &str| {
        let off = root_off + idx * 32;
        img[off..off + 2].copy_from_slice(&ino.to_le_bytes());
        img[off + 2..off + 2 + name.len()].copy_from_slice(name.as_bytes());
    };
    put_entry(&mut img, 0, 1, ".");
    put_entry(&mut img, 1, 1, "..");
    put_entry(&mut img, 2, 2, "hi.txt");
    img
}

/// The same shrink semantics through the V1 on-disk widths: u16
/// zone pointers in the inode and in indirect blocks.
fn smoke_minix_truncate_shrink_regrow_v1() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_minix1_image_writable());
    let volume = match poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hi.txt failed"),
    };
    let data = shrink_pattern(10240);
    match poll_once(file.write(0, &data)) {
        Some(Ok(10240)) => {}
        _ => return TestResult::Fail("write pattern failed"),
    }
    let before = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read inode failed"),
    };
    if before.zones[super::inode::IND_SLOT] == 0 {
        return TestResult::Fail("fixture did not reach the indirect range");
    }
    let zones = match poll_once(file_zones(&volume, &before, 10)) {
        Some(z) => z,
        _ => return TestResult::Fail("zone walk failed"),
    };
    if zones.len() != 10 {
        return TestResult::Fail("fixture file does not span 10 zones");
    }
    match poll_once(file.truncate(5000)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("shrink to 5000 failed"),
    }
    let after = match poll_once(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read shrunk inode failed"),
    };
    if after.size != 5000
        || after.zones[super::inode::IND_SLOT] != 0
        || after.zones[5] != 0
        || after.zones[6] != 0
    {
        return TestResult::Fail("V1 indirect root / direct tail slots not detached");
    }
    let img = device.snapshot();
    for (idx, zone) in zones.iter().enumerate() {
        if image_zone_used(&img, *zone, 5) != (idx < 5) {
            return TestResult::Fail("V1 kept/released zone bitmap state wrong after shrink");
        }
    }
    match poll_once(file.truncate(10240)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("regrow failed"),
    }
    let mut back = vec![0u8; 10240];
    match poll_once(file.read(0, &mut back)) {
        Some(Ok(10240)) => {}
        _ => return TestResult::Fail("read back failed"),
    }
    for (off, b) in back.iter().enumerate() {
        let want = if off < 5000 {
            shrink_pattern_at(off)
        } else {
            0
        };
        if *b != want {
            return TestResult::Fail("V1 regrown range resurrected stale pre-shrink bytes");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_truncate_shrink_regrow_v1);

// ── Cross-open inode coherence (#962) ─────────────────────────────
//
// Every lookup mints a fresh `MinixNode`. Before the fix each node
// held a private decode of the inode that was never revalidated, so
// a size change through one open was invisible to every other open:
// reads through the second node clamped to the stale size, `stat`
// reported it, and a stale node could read (or write back) past a
// shrink another open had performed. The nodes now share one inode
// cell per (volume, ino) on the volume, so there is a single copy
// to keep current. Each test below mints BOTH nodes before the
// mutation — minting the second node afterwards would decode the
// post-mutation inode from disk and mask the defect — and every
// assertion keys on the second node's view.

fn smoke_minix_cross_open_truncate_grow_visible() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image(&[b'x'; 100]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let a = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup A failed"),
    };
    let b = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup B failed"),
    };
    // Grow through A only: 100 bytes → 3 zones (zone = block = 1024).
    if poll_once(a.truncate(3072)).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("truncate grow through A failed");
    }
    // B's stat must report the grown size.
    let stat = match poll_once(b.stat_async()) {
        Some(Ok(s)) => s,
        _ => return TestResult::Fail("stat through B failed"),
    };
    if stat.size != 3072 {
        return TestResult::Fail("B's stat reports the pre-grow size");
    }
    // B must read the grown tail as zeros — a full zone at offset
    // 2048, not the short read a stale size=100 snapshot produces.
    let mut tail = [0xAAu8; 1024];
    let n = match poll_once(b.read(2048, &mut tail)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read of grown tail through B failed"),
    };
    if n != 1024 || tail.iter().any(|&c| c != 0) {
        return TestResult::Fail("B's read of the grown tail was short or non-zero");
    }
    // And the seeded prefix must still read through B, zero-filled
    // up to the zone end.
    let mut head = [0xAAu8; 128];
    let n = match poll_once(b.read(0, &mut head)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read of head through B failed"),
    };
    if n != 128 || head[..100].iter().any(|&c| c != b'x') || head[100..].iter().any(|&c| c != 0) {
        return TestResult::Fail("B's read of the seeded prefix is wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_cross_open_truncate_grow_visible
);

fn smoke_minix_cross_open_truncate_shrink_clamps() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image(&[b'y'; 600]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let a = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup A failed"),
    };
    let b = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup B failed"),
    };
    // Shrink through A only: 600 → 100.
    if poll_once(a.truncate(100)).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("truncate shrink through A failed");
    }
    let stat = match poll_once(b.stat_async()) {
        Some(Ok(s)) => s,
        _ => return TestResult::Fail("stat through B failed"),
    };
    if stat.size != 100 {
        return TestResult::Fail("B's stat reports the pre-shrink size");
    }
    // B's read must clamp at the new EOF: exactly 100 bytes, and a
    // read starting at the new EOF returns 0 — a stale snapshot
    // would serve the 500 bytes past it that are still on disk.
    let mut buf = [0u8; 600];
    let n = match poll_once(b.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read through B failed"),
    };
    if n != 100 || buf[..100].iter().any(|&c| c != b'y') {
        return TestResult::Fail("B's read was not clamped at the shrunken EOF");
    }
    let mut past = [0u8; 16];
    let n = match poll_once(b.read(100, &mut past)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("past-EOF read through B failed"),
    };
    if n != 0 {
        return TestResult::Fail("B read past the shrunken EOF");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_cross_open_truncate_shrink_clamps
);

fn smoke_minix_cross_open_write_visible() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image(b"hello minix\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let a = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup A failed"),
    };
    let b = match poll_once(root.lookup_async("hi.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup B failed"),
    };
    // Extending write through A only: 12 → 21 bytes.
    let ext = b" and more";
    if poll_once(a.write(12, ext)).and_then(|r| r.ok()) != Some(ext.len()) {
        return TestResult::Fail("extending write through A failed");
    }
    let stat = match poll_once(b.stat_async()) {
        Some(Ok(s)) => s,
        _ => return TestResult::Fail("stat through B failed"),
    };
    if stat.size != 21 {
        return TestResult::Fail("B's stat reports the pre-write size");
    }
    let mut buf = [0u8; 32];
    let n = match poll_once(b.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read through B failed"),
    };
    if n != 21 || &buf[..n] != b"hello minix\n and more" {
        return TestResult::Fail("B did not read the bytes A wrote");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_cross_open_write_visible);

// ── Block-level read-modify-write races (#1998) ────────────────────
// ── Shared-scratch-buffer race (#1979) ─────────────────────────────

/// Test-only block device that models real DMA timing: the transfer
/// into/out of the request buffer happens when the device first
/// executes the request (first poll of the submit future), and
/// completion is signalled only on a later poll.
///
/// `RamBlockDevice` instead transfers synchronously inside
/// `submit()` and completes on the first poll, so two sector ops
/// (and two block-level read → patch → write sequences) can never
/// interleave at the `.await` point and a shared scratch-buffer /
/// read → patch → write race is invisible against it. This device
/// makes the interleave observable: poll op A (transfer A lands in
/// the scratch buffer, A pends), poll op B (transfer B lands in the
/// same scratch buffer, B pends), poll A again (A copies out).
///
/// Deviation from the `BlockDevice::submit` contract, documented
/// here rather than hidden: a pending submit never wakes its waker
/// — the harness re-polls it directly (`drive` / `poll_two`).
/// Test-only; never used outside this module.
struct DeferredDmaDevice {
    storage: narf_lib::sync::IrqSafeSpinLock<Vec<u8>>,
    logical_block_size: u32,
    capacity_blocks: u64,
}

impl DeferredDmaDevice {
    fn from_image(lbs: u32, image: Vec<u8>) -> alloc::sync::Arc<Self> {
        assert!(
            image.len() % lbs as usize == 0,
            "DeferredDmaDevice image length must be a multiple of lbs"
        );
        let capacity_blocks = (image.len() / lbs as usize) as u64;
        alloc::sync::Arc::new(Self {
            storage: narf_lib::sync::IrqSafeSpinLock::new(image),
            logical_block_size: lbs,
            capacity_blocks,
        })
    }

    fn snapshot(&self) -> Vec<u8> {
        self.storage.lock().clone()
    }

    /// Perform the DMA transfer for `req`: reads copy storage into
    /// the request buffer, writes copy the request buffer into
    /// storage. Mirrors `RamBlockDevice::do_io`'s bounds and
    /// cap-resolution behaviour.
    fn transfer(&self, req: &narf_block::BlockRequest) -> Result<(), narf_block::BlockError> {
        use narf_block::{BlockError, BlockOp};
        let buffer = narf_io::resolve_cap(&req.buffer).ok_or(BlockError::PermissionDenied)?;
        let lbs = self.logical_block_size as u64;
        let end = req
            .lba
            .checked_add(u64::from(req.blocks))
            .ok_or(BlockError::InvalidRange)?;
        if end > self.capacity_blocks {
            return Err(BlockError::InvalidRange);
        }
        let start = (req.lba * lbs) as usize;
        let span = (u64::from(req.blocks) * lbs) as usize;
        if buffer.len() < span {
            return Err(BlockError::InvalidRange);
        }
        let mut storage = self.storage.lock();
        match req.op {
            BlockOp::Read => {
                let src = &storage[start..start + span];
                // SAFETY: `buffer.as_mut_ptr()` returns a raw ptr into
                // the identity-mapped DMA buffer; the cap → registry
                // resolve guarantees the buffer is alive for the
                // duration of the `Arc` we hold. The buffer is at
                // least `span` bytes (checked above) and `src` is
                // exactly `span` bytes of in-range storage.
                // SAFETY: Valid MMIO bounds or trusted driver environment
                let dst = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr(), span) };
                dst.copy_from_slice(src);
                Ok(())
            }
            BlockOp::Write { .. } => {
                // SAFETY: same identity-map argument as the read arm.
                // SAFETY: Valid MMIO bounds or trusted driver environment
                let src = unsafe { core::slice::from_raw_parts(buffer.as_ptr(), span) };
                storage[start..start + span].copy_from_slice(src);
                Ok(())
            }
            BlockOp::WriteZeroes => {
                for b in &mut storage[start..start + span] {
                    *b = 0;
                }
                Ok(())
            }
            BlockOp::Trim => Ok(()),
        }
    }
}

impl narf_block::BlockDevice for DeferredDmaDevice {
    fn logical_block_size(&self) -> u32 {
        self.logical_block_size
    }
    fn physical_block_size(&self) -> u32 {
        self.logical_block_size
    }
    fn capacity_blocks(&self) -> u64 {
        self.capacity_blocks
    }
    fn supports(&self, feature: narf_block::BlockFeature) -> bool {
        matches!(
            feature,
            narf_block::BlockFeature::Flush | narf_block::BlockFeature::WriteZeroes
        )
    }
    fn submit(
        &self,
        req: narf_block::BlockRequest,
    ) -> impl core::future::Future<Output = narf_block::BlockCompletion> + Send {
        DeferredSubmit {
            device: self,
            req,
            transferred: false,
        }
    }
    async fn flush(&self) {}
    async fn discard(&self, _range: narf_block::LbaRange) {}
    async fn cancel(&self, _tag: u64) -> narf_block::CancelResult {
        narf_block::CancelResult::NotFound
    }
}

/// The submit future for [`DeferredDmaDevice`]: transfers on the
/// first poll, then pends once so a concurrent op can interleave,
/// and completes on the second poll.
struct DeferredSubmit<'a> {
    device: &'a DeferredDmaDevice,
    req: narf_block::BlockRequest,
    transferred: bool,
}

impl core::future::Future for DeferredSubmit<'_> {
    type Output = narf_block::BlockCompletion;

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        use core::task::Poll;
        let this = self.as_mut().get_mut();
        if !this.transferred {
            this.transferred = true;
            return match this.device.transfer(&this.req) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(narf_block::BlockCompletion {
                    tag: 0,
                    user_tag: this.req.user_tag,
                    result: Err(e),
                }),
            };
        }
        Poll::Ready(narf_block::BlockCompletion {
            tag: 0,
            user_tag: this.req.user_tag,
            result: Ok(()),
        })
    }
}

/// Two otherwise-unused 512-byte device sectors in the 32-block
/// fixture image (blocks 30/31 — mount reads only the superblock
/// and the inode table), filled with distinct patterns by
/// `mount_deferred_volume` so a sector op returning the other
/// sector's bytes is observable.
const RACE_LBA_A: u64 = 60;
const RACE_LBA_B: u64 = 62;

/// Mount a V3 image on a [`DeferredDmaDevice`] with the two race
/// sectors filled with distinct patterns (`0xA5` at `RACE_LBA_A`,
/// `0x5A` at `RACE_LBA_B`). Returns the device (for post-write
/// snapshots) and the mounted volume.
fn mount_deferred_volume() -> Option<(
    alloc::sync::Arc<DeferredDmaDevice>,
    narf_lib::tcb_arena::TcbArc<super::volume::MinixVolume<DeferredDmaDevice>>,
)> {
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let mut img = build_minix3_image(b"hello minix\n");
    img[(RACE_LBA_A as usize) * 512..(RACE_LBA_A as usize + 1) * 512].fill(0xA5);
    img[(RACE_LBA_B as usize) * 512..(RACE_LBA_B as usize + 1) * 512].fill(0x5A);
    let device = DeferredDmaDevice::from_image(512, img);
    let volume = drive(MinixVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()?;
    Some((device, volume))
}

/// Harness limitation, stated plainly — these fixtures pin the
/// post-fix end-state invariant through the real `write_inode` /
/// bitmap / `write_file` paths, and they pin liveness of the chosen
/// design (a design that nested `block_rmw` — e.g. holding it across
/// `map_block_alloc` — would park forever, so `poll_two` would return
/// `None` here and the test would fail instead of hanging the suite).
/// They do NOT deterministically fail pre-fix for the #1998 race
/// itself, for two measured reasons:
///
/// 1. On main the shared DMA scratch buffer is still unserialised
///    (#1987, open): under `poll_two` + `DeferredDmaDevice` the
///    second reader's buffer is contaminated by the first writer's
///    staged bytes before the lost update can manifest as such. The
///    host simulation (`~/workspace/queue/1998-sim.rs`, log
///    `1998-sim.log`) measures it: shared-scratch pre-fix FAILs all
///    four cases, but with #1987 corruption signatures, not #1998
///    lost updates — `write_inode` leaves mtime1 = 0x0000 (neither
///    the old 0xCAFE nor the new 0x1111), `alloc` returns ordinals
///    3,1 (live inode 1 re-allocated; imap byte 0x02), alloc-vs-free
///    wipes the imap's first byte to 0x00, `write_file` loses the
///    first half. Do not read a pre-fix failure of these fixtures as
///    #1998 evidence.
/// 2. Even with #1987 fixed, the span between a read completing and
///    the write submitting holds no pended await (the patch is
///    synchronous and the write's first submit poll happens inside
///    the same poll), and the barging `narf_lib::mutex::Mutex` lets
///    the releasing task re-acquire the sector lock in the same poll,
///    so no other task can run inside the span under single-threaded
///    cooperative polling — the race is an SMP race, two CPUs
///    genuinely overlapping the sequences.
///
/// The deterministic FAIL-pre-fix / PASS-post-fix evidence for the
/// race itself is the host simulation's per-request device model
/// (each submit has its own DMA buffer, isolating #1998): pre-fix
/// all four cases fail with the clean lost-update signature
/// (`write_inode` mtime1 stays 0xCAFE; `alloc` ordinals 3,3;
/// alloc-vs-free returns 4 with bit 4 clear; `write_file` first
/// half lost) and post-fix all four pass, on both device models.
/// What these fixtures do prove in CI: the fix's end state through
/// the real code paths, and that the serialised sequences complete
/// under the harness's alternating polls.
fn smoke_minix_concurrent_write_inode_both_survive() -> TestResult {
    let (_device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    // Inodes 1 and 2 share inode-table block 4 (V3, 64-byte inodes,
    // 16 per 1 KiB block).
    let mut ino_a = match drive(volume.read_inode(1)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read_inode(1) failed"),
    };
    let mut ino_b = match drive(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read_inode(2) failed"),
    };
    ino_a.mtime = 0x1111;
    ino_b.mtime = 0x2222;
    let fut_a = volume.write_inode(1, &ino_a);
    let fut_b = volume.write_inode(2, &ino_b);
    let (ra, rb) = poll_two(fut_a, fut_b);
    match (ra, rb) {
        (Some(Ok(())), Some(Ok(()))) => {}
        _ => return TestResult::Fail("concurrent write_inode did not complete"),
    }
    let back_a = match drive(volume.read_inode(1)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read-back of inode 1 failed"),
    };
    let back_b = match drive(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read-back of inode 2 failed"),
    };
    if back_a.mtime != 0x1111 {
        return TestResult::Fail("inode 1 update lost to the concurrent write");
    }
    if back_b.mtime != 0x2222 {
        return TestResult::Fail("inode 2 update lost to the concurrent write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_concurrent_write_inode_both_survive
);

/// Two concurrent `alloc_inode`s must hand out distinct ordinals,
/// and both ordinals' bits must be set in the inode bitmap on disk.
/// Fixture image imap byte 0 = 0b111 (inodes 1, 2 used), so the
/// first two free ordinals are 3 and 4 in some order.
fn smoke_minix_concurrent_alloc_inode_distinct() -> TestResult {
    let (_device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    let fut_a = volume.alloc_inode();
    let fut_b = volume.alloc_inode();
    let (ra, rb) = poll_two(fut_a, fut_b);
    let (oa, ob) = match (ra, rb) {
        (Some(Ok(a)), Some(Ok(b))) => (a, b),
        _ => return TestResult::Fail("concurrent alloc_inode did not complete"),
    };
    if oa == ob {
        return TestResult::Fail("concurrent alloc_inode handed the same ordinal out twice");
    }
    let imap = volume.sb.imap_first_block();
    let bs = volume.sb.block_size as usize;
    let mut buf = vec![0u8; bs];
    match drive(volume.read_block(imap, &mut buf)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("read-back of the inode bitmap failed"),
    }
    for o in [oa, ob] {
        if buf[(o / 8) as usize] & (1 << (o % 8)) == 0 {
            return TestResult::Fail("allocated ordinal's bitmap bit is clear on disk");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_concurrent_alloc_inode_distinct
);

/// An `alloc_inode` racing a `free_inode` on the same bitmap block
/// must leave the bitmap consistent: the allocated ordinal's bit is
/// set, and the freed ordinal's bit is clear — unless the alloc
/// re-took the freed ordinal, which is only possible if the free
/// completed first. See the harness-limitation note above: the
/// pre-fix failure mode here is the shared-scratch race, not a
/// clean lost update; the simulation carries the #1998 evidence.
fn smoke_minix_concurrent_alloc_vs_free_bitmap_consistent() -> TestResult {
    let (_device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    // Allocate inode 3 first, so there is a live bit to free.
    let victim = match drive(volume.alloc_inode()) {
        Some(Ok(o)) => o,
        _ => return TestResult::Fail("setup alloc_inode failed"),
    };
    if victim != 3 {
        return TestResult::Fail("fixture setup: first free inode ordinal is not 3");
    }
    let fut_a = volume.alloc_inode();
    let fut_b = volume.free_inode(victim);
    let (ra, rb) = poll_two(fut_a, fut_b);
    let oa = match (ra, rb) {
        (Some(Ok(a)), Some(Ok(()))) => a,
        _ => return TestResult::Fail("concurrent alloc/free_inode did not complete"),
    };
    let imap = volume.sb.imap_first_block();
    let bs = volume.sb.block_size as usize;
    let mut buf = vec![0u8; bs];
    match drive(volume.read_block(imap, &mut buf)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("read-back of the inode bitmap failed"),
    }
    let bit = |o: u32| buf[(o / 8) as usize] & (1 << (o % 8)) != 0;
    if !bit(oa) {
        return TestResult::Fail("allocated ordinal's bitmap bit is clear on disk");
    }
    if oa != victim && bit(victim) {
        return TestResult::Fail("freed inode's bitmap bit is still set on disk");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_concurrent_alloc_vs_free_bitmap_consistent
);

/// Two concurrent `write_file`s to disjoint halves of one zone must
/// both survive: the zone holds the first writer's bytes in its
/// first half and the second writer's bytes in its second half.
/// Inode 2 owns zone 7 in the fixture image; each future writes
/// through its own decode copy so the two `&mut Inode`s do not alias.
fn smoke_minix_concurrent_write_file_same_zone_both_halves_survive() -> TestResult {
    let (_device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    let mut ino_a = match drive(volume.read_inode(2)) {
        Some(Ok(i)) => i,
        _ => return TestResult::Fail("read_inode(2) failed"),
    };
    let mut ino_b = ino_a;
    if ino_a.zones[0] != 7 {
        return TestResult::Fail("fixture setup: inode 2 does not own zone 7");
    }
    let data_a = vec![0xA1u8; 512];
    let data_b = vec![0xB2u8; 512];
    let fut_a = volume.write_file(&mut ino_a, 0, &data_a);
    let fut_b = volume.write_file(&mut ino_b, 512, &data_b);
    let (ra, rb) = poll_two(fut_a, fut_b);
    match (ra, rb) {
        (Some(Ok(512)), Some(Ok(512))) => {}
        _ => return TestResult::Fail("concurrent write_file did not complete"),
    }
    let mut zbuf = vec![0u8; 1024];
    match drive(volume.read_zone(7, &mut zbuf)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("read-back of zone 7 failed"),
    }
    if zbuf[..512].iter().any(|b| *b != 0xA1) {
        return TestResult::Fail("first half of the zone lost to the concurrent write");
    }
    if zbuf[512..].iter().any(|b| *b != 0xB2) {
        return TestResult::Fail("second half of the zone lost to the concurrent write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_concurrent_write_file_same_zone_both_halves_survive
);
/// Two `read_sector` calls for different LBAs, interleaved at the
/// submit await point, must each return their own sector's bytes.
/// Before #1979 the second submit overwrote the shared DMA scratch
/// buffer before the first op copied out, so the first op returned
/// the second sector's bytes.
fn smoke_minix_concurrent_read_sector_returns_own_bytes() -> TestResult {
    let (_device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    let mut dst_a = vec![0u8; 512];
    let mut dst_b = vec![0u8; 512];
    let fut_a = volume.read_sector(RACE_LBA_A, &mut dst_a);
    let fut_b = volume.read_sector(RACE_LBA_B, &mut dst_b);
    let (ra, rb) = poll_two(fut_a, fut_b);
    match (ra, rb) {
        (Some(Ok(())), Some(Ok(()))) => {}
        _ => return TestResult::Fail("concurrent read_sector did not complete"),
    }
    if dst_a.iter().any(|b| *b != 0xA5) {
        return TestResult::Fail("read_sector A returned another sector's bytes");
    }
    if dst_b.iter().any(|b| *b != 0x5A) {
        return TestResult::Fail("read_sector B returned another sector's bytes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_concurrent_read_sector_returns_own_bytes
);

/// A `read_sector` racing a `write_sector` must return the sector's
/// on-disk bytes, not the bytes the write just staged into the
/// shared scratch buffer. The read is polled first: before #1979
/// its submit landed the sector's bytes in the scratch buffer, then
/// the write's stage-in overwrote them before the read copied out.
fn smoke_minix_read_sector_racing_write_sector() -> TestResult {
    let (device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    let mut dst = vec![0u8; 512];
    let staged = vec![0x3C; 512];
    let fut_r = volume.read_sector(RACE_LBA_B, &mut dst);
    let fut_w = volume.write_sector(RACE_LBA_A, &staged);
    let (rr, rw) = poll_two(fut_r, fut_w);
    match (rr, rw) {
        (Some(Ok(())), Some(Ok(()))) => {}
        _ => return TestResult::Fail("racing read/write_sector did not complete"),
    }
    if dst.iter().any(|b| *b != 0x5A) {
        return TestResult::Fail("read_sector racing write_sector returned staged write bytes");
    }
    let stored = device.snapshot();
    if stored[(RACE_LBA_A as usize) * 512..(RACE_LBA_A as usize + 1) * 512]
        .iter()
        .any(|b| *b != 0x3C)
    {
        return TestResult::Fail("write_sector racing a read did not land");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_read_sector_racing_write_sector
);

// ── Sub-LBS read-modify-write race (#1989) ─────────────────────────

/// Mount the V3 fixture image on a [`DeferredDmaDevice`] with a
/// 4 KiB logical block size, so MINIX blocks (1 KiB) are smaller
/// than one device sector and `write_block` takes its
/// read-modify-write branch. The image is 32 KiB, a multiple of
/// 4096, so it mounts unchanged.
fn mount_deferred_volume_lbs4096() -> Option<(
    alloc::sync::Arc<DeferredDmaDevice>,
    narf_lib::tcb_arena::TcbArc<super::volume::MinixVolume<DeferredDmaDevice>>,
)> {
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image(b"hello minix\n");
    let device = DeferredDmaDevice::from_image(4096, img);
    let volume = drive(MinixVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()?;
    Some((device, volume))
}

/// Two concurrent `write_block`s on different MINIX blocks in one
/// device sector must both survive: each patch lands in its own
/// slice of the shared sector, and the blocks neither write keep
/// their bytes.
///
/// Harness limitation, stated plainly: on top of #1987 this test
/// cannot fail pre-fix under single-threaded cooperative polling —
/// the `io` mutex makes the read → patch → write span poll-atomic
/// there (the span holds no pended await between the read
/// completing and the write submitting, and the barging `Mutex`
/// lets the releasing task re-acquire `io` in the same poll, so
/// no other task can run inside the span; post-#1987 the race is
/// an SMP race, two CPUs genuinely overlapping the sequences).
/// The deterministic FAIL-pre-fix / PASS-post-fix evidence for
/// the race itself is the host simulation (see the PR body), which
/// models the two-CPU overlap with barriers. What this fixture
/// does pin down in CI: the fix's end-state invariant through the
/// real `write_block` path, and liveness of the chosen design —
/// the tempting alternative (hold `io` across the sequence)
/// nests the same mutex and parks forever, so `poll_two` would
/// return `None` here and the test would fail instead of hang
/// the suite.
fn smoke_minix_concurrent_sub_lbs_write_block_both_patches_survive() -> TestResult {
    let (device, volume) = match mount_deferred_volume_lbs4096() {
        Some(v) => v,
        None => return TestResult::Fail("mount on 4096-LBS deferred device failed"),
    };
    if volume.sb.block_size != 1024 {
        return TestResult::Fail("fixture image is not 1 KiB blocks");
    }
    // First sector-aligned data block and its neighbour share one
    // 4 KiB device sector (blocks 8 and 9 in the fixture image:
    // data starts at block 6, blocks 6/7 are the root dir and
    // hi.txt, blocks 8/9 are free).
    let base = (volume.sb.first_data_zone + 3) & !3;
    let blk_a = base;
    let blk_b = base + 1;
    if blk_b >= volume.sb.nzones {
        return TestResult::Fail("fixture image too small for two blocks in one sector");
    }
    let sec_a = blk_a as u64 * 1024 / 4096;
    let sec_b = blk_b as u64 * 1024 / 4096;
    if sec_a != sec_b {
        return TestResult::Fail("fixture blocks do not share one device sector");
    }
    let data_a = vec![0xA1u8; 1024];
    let data_b = vec![0xB2u8; 1024];
    let fut_a = volume.write_block(blk_a, &data_a);
    let fut_b = volume.write_block(blk_b, &data_b);
    let (ra, rb) = poll_two(fut_a, fut_b);
    match (ra, rb) {
        (Some(Ok(())), Some(Ok(()))) => {}
        _ => return TestResult::Fail("concurrent sub-LBS write_block did not complete"),
    }
    let mut back_a = vec![0u8; 1024];
    let mut back_b = vec![0u8; 1024];
    match drive(volume.read_block(blk_a, &mut back_a)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("read-back of block A did not complete"),
    }
    match drive(volume.read_block(blk_b, &mut back_b)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("read-back of block B did not complete"),
    }
    if back_a.iter().any(|b| *b != 0xA1) {
        return TestResult::Fail("block A patch lost to the concurrent write");
    }
    if back_b.iter().any(|b| *b != 0xB2) {
        return TestResult::Fail("block B patch lost to the concurrent write");
    }
    let stored = device.snapshot();
    let sec = (sec_a as usize) * 4096;
    if stored[sec..sec + 1024].iter().any(|b| *b != 0xA1) {
        return TestResult::Fail("device sector does not hold block A patch");
    }
    if stored[sec + 1024..sec + 2048].iter().any(|b| *b != 0xB2) {
        return TestResult::Fail("device sector does not hold block B patch");
    }
    if stored[sec + 2048..sec + 4096].iter().any(|b| *b != 0) {
        return TestResult::Fail("untouched blocks in the shared sector changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_concurrent_sub_lbs_write_block_both_patches_survive
);

/// A single sub-LBS `write_block` still lands exactly its own
/// slice of the enclosing sector and leaves the neighbouring
/// blocks in that sector untouched.
fn smoke_minix_single_sub_lbs_write_block() -> TestResult {
    let (device, volume) = match mount_deferred_volume_lbs4096() {
        Some(v) => v,
        None => return TestResult::Fail("mount on 4096-LBS deferred device failed"),
    };
    if volume.sb.block_size != 1024 {
        return TestResult::Fail("fixture image is not 1 KiB blocks");
    }
    let base = (volume.sb.first_data_zone + 3) & !3;
    let blk = base + 1;
    if blk >= volume.sb.nzones {
        return TestResult::Fail("fixture image too small for the sub-LBS block");
    }
    let data = vec![0xC3u8; 1024];
    match drive(volume.write_block(blk, &data)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("single sub-LBS write_block did not complete"),
    }
    let mut back = vec![0u8; 1024];
    match drive(volume.read_block(blk, &mut back)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("read-back of the written block did not complete"),
    }
    if back.iter().any(|b| *b != 0xC3) {
        return TestResult::Fail("single sub-LBS write_block read back wrong bytes");
    }
    let stored = device.snapshot();
    let sec = (blk as usize) * 1024 / 4096 * 4096;
    if stored[sec..sec + 1024].iter().any(|b| *b != 0) {
        return TestResult::Fail("preceding block in the shared sector changed");
    }
    if stored[sec + 2048..sec + 4096].iter().any(|b| *b != 0) {
        return TestResult::Fail("following blocks in the shared sector changed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_single_sub_lbs_write_block);

/// `minix_readdir` positions are slot offsets: unlink zeroes a slot in
/// place, so emptying a directory a batch at a time — `rm -r` through
/// `getdents64` — returns every name once, and an entry's `next` still
/// resumes right after it once names before it are gone. Positions counted
/// from the start of the listing skipped one name per name unlinked.
fn smoke_minix_readdir_positions_survive_unlinks() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsInstance, DIR_POS_FIRST};
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let device = RamBlockDevice::from_image(512, build_minix3_image_writable());
    let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let mut created: Vec<alloc::string::String> = Vec::new();
    for i in 0..24 {
        let name = alloc::format!("file-{i:02}");
        if !matches!(poll_once(root.create(&name)), Some(Ok(_))) {
            return TestResult::Fail("create failed");
        }
        created.push(name);
    }
    // seekdir after unlinks.
    let all = match poll_once(root.readdir_async(DIR_POS_FIRST, 64)) {
        Some(Ok(all)) => all,
        _ => return TestResult::Fail("readdir_async failed"),
    };
    let listed: Vec<&str> = all
        .iter()
        .map(|e| e.name.as_str())
        .filter(|name| *name != "." && *name != "..")
        .collect();
    if listed.len() != created.len() + 1 {
        return TestResult::Fail("the root did not list hi.txt and the created names");
    }
    let mark = all.len() / 2;
    for entry in all[..mark].iter().step_by(2) {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        if !matches!(poll_once(root.unlink(&entry.name)), Some(Ok(()))) {
            return TestResult::Fail("unlink failed");
        }
    }
    let resumed = match poll_once(root.readdir_async(all[mark].next, 64)) {
        Some(Ok(resumed)) => resumed,
        _ => return TestResult::Fail("readdir_async at a telldir position failed"),
    };
    let names: Vec<&str> = resumed.iter().map(|e| e.name.as_str()).collect();
    let expected: Vec<&str> = all[mark + 1..].iter().map(|e| e.name.as_str()).collect();
    if names != expected {
        return TestResult::Fail(
            "seeking to an entry's position after unlinks lost or repeated names",
        );
    }
    // rm -r: unlink each batch before reading the next.
    let mut pos = DIR_POS_FIRST;
    for _ in 0..1024 {
        let batch = match poll_once(root.readdir_async(pos, 3)) {
            Some(Ok(batch)) => batch,
            _ => return TestResult::Fail("readdir_async failed"),
        };
        if batch.is_empty() {
            break;
        }
        for entry in batch {
            pos = entry.next;
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !matches!(poll_once(root.unlink(&entry.name)), Some(Ok(()))) {
                return TestResult::Fail("unlink failed");
            }
        }
    }
    let remaining = match poll_once(root.readdir_async(DIR_POS_FIRST, 64)) {
        Some(Ok(left)) => left
            .iter()
            .filter(|e| e.name != "." && e.name != "..")
            .count(),
        _ => return TestResult::Fail("readdir_async failed"),
    };
    if remaining != 0 {
        return TestResult::Fail("emptying the directory a batch at a time skipped names");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix/readdir",
    smoke_minix_readdir_positions_survive_unlinks
);

// ── Namespace + metadata completion ──────────────────────────────────
//
// Rename replacement / cross-directory / exchange, hard links,
// mknod, and the chmod/chown/utimens hooks — the operations that
// used to fall through to the trait defaults (rename refused an
// existing target outright).

fn mount_minix3() -> Option<alloc::sync::Arc<dyn narf_filesystem::DirOps>> {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::MinixVolume;

    let img = build_minix3_image(b"hello minix\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = poll_once(MinixVolume::mount(device, DomainId::DRIVER_0))?.ok()?;
    Some(volume.root())
}

fn smoke_minix_rename_replace_link_exchange() -> TestResult {
    use narf_filesystem::{FileType, FsError};

    let Some(root) = mount_minix3() else {
        return TestResult::Fail("mount failed");
    };
    // Two files; rename replaces the victim (Linux semantics).
    let Some(Ok(_)) = poll_once(root.create("a.txt")) else {
        return TestResult::Fail("create a.txt failed");
    };
    let Some(Ok(_)) = poll_once(root.create("b.txt")) else {
        return TestResult::Fail("create b.txt failed");
    };
    let Some(Ok(a)) = poll_once(root.lookup_async("a.txt")) else {
        return TestResult::Fail("lookup a.txt failed");
    };
    let a_ino = a.ino();
    if !matches!(poll_once(root.rename("a.txt", "b.txt")), Some(Ok(()))) {
        return TestResult::Fail("rename over existing file refused");
    }
    if poll_once(root.lookup_async("a.txt")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("old name survived rename");
    }
    let Some(Ok(b)) = poll_once(root.lookup_async("b.txt")) else {
        return TestResult::Fail("lookup b.txt after rename failed");
    };
    if b.ino() != a_ino {
        return TestResult::Fail("rename did not keep the inode");
    }
    // RENAME_NOREPLACE refuses an existing target.
    let Some(Ok(_)) = poll_once(root.create("c.txt")) else {
        return TestResult::Fail("create c.txt failed");
    };
    if !matches!(
        poll_once(root.rename_to("c.txt", &*root, "b.txt", 1)),
        Some(Err(FsError::AlreadyExists))
    ) {
        return TestResult::Fail("RENAME_NOREPLACE did not refuse");
    }
    // Hard link: second name, nlink 2, unlink one name keeps data.
    if !matches!(poll_once(root.link("b.txt", "b-link.txt")), Some(Ok(()))) {
        return TestResult::Fail("hard link failed");
    }
    let Some(Ok(linked)) = poll_once(root.lookup_async("b-link.txt")) else {
        return TestResult::Fail("lookup hard link failed");
    };
    if linked.ino() != a_ino || linked.inode_attrs().nlink != 2 {
        return TestResult::Fail("hard link inode/nlink wrong");
    }
    if !matches!(poll_once(root.unlink("b.txt")), Some(Ok(()))) {
        return TestResult::Fail("unlink one hard-link name failed");
    }
    let Some(Ok(linked)) = poll_once(root.lookup_async("b-link.txt")) else {
        return TestResult::Fail("hard link died with the other name");
    };
    if linked.inode_attrs().nlink != 1 {
        return TestResult::Fail("nlink not decremented by unlink");
    }
    // Cross-directory move of a directory repoints `..` and the
    // parents' link counts; exchange swaps two entries.
    let Some(Ok(_)) = poll_once(root.mkdir("d1")) else {
        return TestResult::Fail("mkdir d1 failed");
    };
    let Some(Ok(_)) = poll_once(root.mkdir("d2")) else {
        return TestResult::Fail("mkdir d2 failed");
    };
    let Some(Ok(d1)) = poll_once(root.lookup_dir_async("d1")) else {
        return TestResult::Fail("lookup_dir d1 failed");
    };
    let Some(Ok(_)) = poll_once(d1.mkdir("inner")) else {
        return TestResult::Fail("mkdir d1/inner failed");
    };
    let Some(Ok(d2)) = poll_once(root.lookup_dir_async("d2")) else {
        return TestResult::Fail("lookup_dir d2 failed");
    };
    let root_nlink_before = root.inode_attrs().nlink;
    if !matches!(
        poll_once(d1.rename_to("inner", &*d2, "inner", 0)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("cross-directory dir rename failed");
    }
    let Some(Ok(inner)) = poll_once(d2.lookup_dir_async("inner")) else {
        return TestResult::Fail("moved dir not in d2");
    };
    let Some(Ok(entries)) = poll_once(inner.enumerate_async(0, 8)) else {
        return TestResult::Fail("enumerate moved dir failed");
    };
    if !entries
        .iter()
        .any(|(n, ft)| n == ".." && *ft == FileType::Dir)
    {
        return TestResult::Fail("moved dir lost ..");
    }
    // Root gained no subdirectory; d1 lost one, d2 gained one.
    if root.inode_attrs().nlink != root_nlink_before {
        return TestResult::Fail("root nlink moved on cross-dir rename");
    }
    // Moving a directory into its own subtree is refused.
    if poll_once(root.rename_to("d2", &*inner, "loop", 0)).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("rename into own subtree allowed");
    }
    // Exchange c.txt with the hard-linked file.
    if !matches!(
        poll_once(root.rename_to("c.txt", &*root, "b-link.txt", 2)),
        Some(Ok(()))
    ) {
        return TestResult::Fail("RENAME_EXCHANGE failed");
    }
    let Some(Ok(c_now)) = poll_once(root.lookup_async("c.txt")) else {
        return TestResult::Fail("lookup c.txt after exchange failed");
    };
    if c_now.ino() != a_ino {
        return TestResult::Fail("exchange did not swap inodes");
    }
    // Hard-linking a directory is EPERM.
    if !matches!(
        poll_once(root.link("d1", "d1-link")),
        Some(Err(FsError::OperationNotPermitted))
    ) {
        return TestResult::Fail("directory hard link not refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_rename_replace_link_exchange);

fn smoke_minix_mknod_and_metadata() -> TestResult {
    use narf_filesystem::{FileType, FsError};

    let Some(root) = mount_minix3() else {
        return TestResult::Fail("mount failed");
    };
    // mknod a char device (1,3) and a FIFO; both stat with their
    // real type and the device reports st_rdev.
    let Some(Ok(null)) = poll_once(root.mknod("null", FileType::Special, (1 << 8) | 3)) else {
        return TestResult::Fail("mknod char device failed");
    };
    let Some(Ok(stat)) = poll_once(null.stat_async()) else {
        return TestResult::Fail("stat mknod failed");
    };
    if stat.mode.file_type != FileType::Special || null.rdev() != (1 << 8) | 3 {
        return TestResult::Fail("char device type/rdev wrong");
    }
    let Some(Ok(fifo)) = poll_once(root.mknod("pipe", FileType::Fifo, 0)) else {
        return TestResult::Fail("mknod fifo failed");
    };
    let Some(Ok(stat)) = poll_once(fifo.stat_async()) else {
        return TestResult::Fail("stat fifo failed");
    };
    if stat.mode.file_type != FileType::Fifo {
        return TestResult::Fail("fifo type wrong");
    }
    // Unlinking the device must not free zone (1<<8|3) as data:
    // the volume stays usable afterwards.
    if !matches!(poll_once(root.unlink("null")), Some(Ok(()))) {
        return TestResult::Fail("unlink device failed");
    }
    // chmod/chown/utimens persist on a regular file.
    let Some(Ok(file)) = poll_once(root.create("meta.txt")) else {
        return TestResult::Fail("create meta.txt failed");
    };
    if !matches!(poll_once(file.set_perms(0o4755)), Some(Ok(()))) {
        return TestResult::Fail("set_perms failed");
    }
    if !matches!(poll_once(file.set_owners(1000, 100)), Some(Ok(()))) {
        return TestResult::Fail("set_owners failed");
    }
    if file.owners() != (1000, 100) {
        return TestResult::Fail("owners not persisted");
    }
    let Some(Ok(stat)) = poll_once(file.stat_async()) else {
        return TestResult::Fail("stat meta.txt failed");
    };
    // chown killed the setuid bit; 0755 remains.
    if stat.mode.perms != 0o755 {
        return TestResult::Fail("chown did not kill setuid / perms wrong");
    }
    let when_ns = 1_700_000_000u64 * 1_000_000_000;
    if !matches!(
        poll_once(file.set_times_async(Some(when_ns.into()), Some(when_ns.into()))),
        Some(Ok(()))
    ) {
        return TestResult::Fail("set_times failed");
    }
    if file.inode_attrs().mtime_ns != when_ns.into()
        || file.inode_attrs().atime_ns != when_ns.into()
    {
        return TestResult::Fail("times not persisted");
    }
    // An id the 16-bit format cannot hold is refused, not truncated.
    if poll_once(file.set_owners(70_000, 0)) != Some(Err(FsError::Overflow)) {
        return TestResult::Fail("oversize uid accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_mknod_and_metadata);

// ── Damaged volumes ─────────────────────────────────────────────────

/// A superblock Linux `minix_fill_super` refuses is refused here with
/// `InvalidData` (`EINVAL`), before anything is computed from it.
fn smoke_minix_mount_refuses_impossible_geometry() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    // Offset and value of a 16-bit superblock field.
    let cases: [(&'static str, usize, u16); 13] = [
        ("a block size of 32 was accepted", 24, 32),
        ("a block size of 512 was accepted", 24, 512),
        ("a block size of 1000 was accepted", 24, 1000),
        ("a block size of 8192 was accepted", 24, 8192),
        ("zones of two blocks were accepted", 10, 1),
        ("zones of 2^255 blocks were accepted", 10, 255),
        ("0 inodes were accepted", 0, 0),
        ("more inodes than the bitmap covers were accepted", 0, 9000),
        ("no inode bitmap was accepted", 4, 0),
        ("no zone bitmap was accepted", 6, 0),
        ("data zones over the inode table were accepted", 8, 4),
        ("data zones past the last zone were accepted", 8, 32),
        ("more zones than the bitmap covers were accepted", 20, 9000),
    ];
    let mount = |img| {
        let device = RamBlockDevice::from_image(512, img);
        poll_once(MinixVolume::mount(device, DomainId::DRIVER_0))
    };
    for (what, offset, value) in cases {
        let mut img = build_minix3_image(b"");
        img[1024 + offset..1024 + offset + 2].copy_from_slice(&value.to_le_bytes());
        if !matches!(mount(img), Some(Err(FsError::InvalidData))) {
            return TestResult::Fail(what);
        }
    }
    // V1 zone pointers map 7 + 512 + 512 * 512 zones of 1 KiB, the fixture's
    // limit.
    let mut img = build_minix1_image_writable();
    if !matches!(mount(img.clone()), Some(Ok(_))) {
        return TestResult::Fail("the undamaged V1 image did not mount");
    }
    img[1024 + 12] += 1;
    if !matches!(mount(img), Some(Err(FsError::InvalidData))) {
        return TestResult::Fail("a V1 file size limit past the zone pointers was accepted");
    }
    if !matches!(mount(build_minix3_image(b"")), Some(Ok(_))) {
        return TestResult::Fail("the undamaged image did not mount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_mount_refuses_impossible_geometry
);

/// `s_max_size` limits every file: a write at or past it and a truncate past it
/// are `EFBIG`, and a write that crosses it is cut short there.
fn smoke_minix_file_size_limit() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    const LIMIT: u64 = 3000;
    for mut img in [build_minix1_image_writable(), build_minix3_image(b"")] {
        img[1024 + 12..1024 + 16].copy_from_slice(&(LIMIT as u32).to_le_bytes());
        let device = RamBlockDevice::from_image(512, img);
        let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let file = match poll_once(volume.root().lookup_async("hi.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        if poll_once(file.write(LIMIT, b"x")) != Some(Err(FsError::FileTooLarge))
            || poll_once(file.write(u64::MAX, b"x")) != Some(Err(FsError::FileTooLarge))
        {
            return TestResult::Fail("a write past the limit was accepted");
        }
        if poll_once(file.write(LIMIT - 2, b"abcd")) != Some(Ok(2)) || file.stat().size != LIMIT {
            return TestResult::Fail("a write over the limit was not cut short there");
        }
        for len in [LIMIT + 1, (1 << 32) + 5] {
            if poll_once(file.truncate(len)) != Some(Err(FsError::FileTooLarge)) {
                return TestResult::Fail("a truncate past the limit was accepted");
            }
        }
        if file.stat().size != LIMIT {
            return TestResult::Fail("a refused truncate changed the size");
        }
        if poll_once(file.truncate(1)) != Some(Ok(()))
            || poll_once(file.truncate(LIMIT)) != Some(Ok(()))
        {
            return TestResult::Fail("a truncate up to the limit was refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_file_size_limit);

/// A directory larger than the volume's data zones is damaged: it reads as
/// `Corrupted` (`EUCLEAN`).
fn smoke_minix_directory_larger_than_the_volume_is_refused() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    // The data zones of the fixture: 6..32, 1 KiB each.
    const DATA_BYTES: u32 = 26 * 1024;
    for size in [DATA_BYTES + 1, 64 << 20, u32::MAX] {
        let mut img = build_minix3_image(b"");
        let i_size = 4 * 1024 + 8;
        img[i_size..i_size + 4].copy_from_slice(&size.to_le_bytes());
        let device = RamBlockDevice::from_image(512, img);
        let volume = match poll_once(MinixVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        if !matches!(
            poll_once(volume.root().lookup_async("hi.txt")),
            Some(Err(FsError::Corrupted))
        ) {
            return TestResult::Fail("a directory larger than the volume was read");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_directory_larger_than_the_volume_is_refused
);
