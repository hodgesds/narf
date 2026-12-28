// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test entries for the ISO 9660 driver.
//!
//! Pure-logic tests cover the volume-descriptor type byte, directory-
//! record decode, and filename-suffix stripping. The end-to-end test
//! builds a minimal ECMA-119 image entirely in heap memory, wraps it
//! in `RamBlockDevice`, mounts via `Iso9660Volume::mount`, enumerates
//! the root, opens a file, and reads the bytes back.
//!
//! References (test fixture layout — same set as the rest of the
//! crate; no GPL/LGPL ISO 9660 code consulted):
//! - ECMA-119 §6.2.1 (System Area = first 16 sectors).
//! - ECMA-119 §6.2.2 / §8 (Volume Descriptor sequence at sector 16+).
//! - ECMA-119 §8.4 (PVD field offsets).
//! - ECMA-119 §9.1 (Directory Record layout).
//! - ECMA-119 §9.1.11.1 ("." = 0x00, ".." = 0x01).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::descriptor::vd_type;
use super::dir::{flags as dir_flags, read_directory_record};
use super::node::decode_file_identifier;
use super::SECTOR_SIZE;

// ── Pure-logic smokes ──────────────────────────────────────────────

fn smoke_iso9660_vd_type_constants() -> TestResult {
    // ECMA-119 §8.1.1 — descriptor-type byte values. Spot-check the
    // three we depend on at mount time.
    if vd_type::BOOT_RECORD != 0 {
        return TestResult::Fail("BOOT_RECORD must be 0");
    }
    if vd_type::PRIMARY != 1 {
        return TestResult::Fail("PRIMARY must be 1");
    }
    if vd_type::TERMINATOR != 255 {
        return TestResult::Fail("TERMINATOR must be 255");
    }
    TestResult::Pass
}

fn smoke_iso9660_directory_record_decode() -> TestResult {
    // Hand-build a 33-byte fixed-prefix directory record (§9.1.1
    // through §9.1.10) and decode it through the public helper.
    // The bytes here are the canonical layout — every offset is
    // dictated by ECMA-119 with no implementation latitude.
    let mut sector = vec![0u8; SECTOR_SIZE];
    let off = 0;
    sector[off] = 33; // §9.1.1 length
    sector[off + 1] = 0; // §9.1.2 ext-attr len
                         // §9.1.3 — extent_location (both-endian); LE 0x0000_0014, BE
    sector[off + 2..off + 6].copy_from_slice(&20u32.to_le_bytes());
    sector[off + 6..off + 10].copy_from_slice(&20u32.to_be_bytes());
    // §9.1.4 — data_length (both-endian); LE 0x0000_002A, BE
    sector[off + 10..off + 14].copy_from_slice(&42u32.to_le_bytes());
    sector[off + 14..off + 18].copy_from_slice(&42u32.to_be_bytes());
    // §9.1.5 — recording_date_time (7 bytes — left zero).
    // §9.1.6 — file_flags: DIRECTORY bit set.
    sector[off + 25] = dir_flags::DIRECTORY;
    // §9.1.7/8 — file_unit_size, interleave_gap_size left zero.
    // §9.1.9 — volume_sequence_number both-endian.
    sector[off + 28..off + 30].copy_from_slice(&1u16.to_le_bytes());
    sector[off + 30..off + 32].copy_from_slice(&1u16.to_be_bytes());
    // §9.1.10 — file_identifier_length.
    sector[off + 32] = 1;

    let record = read_directory_record(&sector, off);
    if record.length != 33 {
        return TestResult::Fail("length byte mismatch");
    }
    if !record.is_directory() {
        return TestResult::Fail("DIRECTORY flag not surfaced");
    }
    if record.extent_lba_le() != 20 {
        return TestResult::Fail("extent_lba LE half mismatch");
    }
    if record.data_length_le() != 42 {
        return TestResult::Fail("data_length LE half mismatch");
    }
    if record.file_identifier_length != 1 {
        return TestResult::Fail("file_identifier_length mismatch");
    }
    TestResult::Pass
}

fn smoke_iso9660_decode_file_identifier_strips_version_and_dot() -> TestResult {
    // ECMA-119 §7.6 / §9.1.11: identifiers are "NAME.EXT;VER"
    // (uppercase) or single 0x00/0x01 bytes for "." / "..".
    if decode_file_identifier(&[0x00]) != "." {
        return TestResult::Fail("0x00 must decode as \".\"");
    }
    if decode_file_identifier(&[0x01]) != ".." {
        return TestResult::Fail("0x01 must decode as \"..\"");
    }
    if decode_file_identifier(b"TEST.TXT;1") != "TEST.TXT" {
        return TestResult::Fail("\";1\" suffix must be stripped");
    }
    if decode_file_identifier(b"README.;1") != "README" {
        return TestResult::Fail("trailing dot must be stripped on extension-less files");
    }
    if decode_file_identifier(b"DIRNAME") != "DIRNAME" {
        return TestResult::Fail("plain directory id must round-trip");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_vd_type_constants);
kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_directory_record_decode);
kernel_test_in!(
    "drivers/fs/iso9660",
    smoke_iso9660_decode_file_identifier_strips_version_and_dot
);

// ── End-to-end mount + enumerate + read against RamBlockDevice ────

/// Synchronous-only future poll. `RamBlockDevice::submit` returns
/// `Ready` after the in-memory copy, so every ISO 9660 operation we
/// drive in tests completes on the first poll. Same shape as the
/// FAT crate's helper.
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
    // SAFETY: `raw_waker` builds a `RawWaker` whose vtable's clone/wake
    // ops are no-ops over a null data pointer, so all four vtable
    // functions honour the `RawWakerVTable` contract for any (here null)
    // data pointer.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local owned by this function and never moved
    // again before it is dropped at end of scope, satisfying the
    // `Pin::new_unchecked` no-move invariant.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Write a both-endian u32 (LE then BE) at `off`.
fn write_u32_be_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// Write a both-endian u16 (LE then BE) at `off`.
fn write_u16_be_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    buf[off + 2..off + 4].copy_from_slice(&v.to_be_bytes());
}

/// Build a single directory record at `dst[off..]`. Returns the
/// total bytes consumed (record length, padded to even).
fn write_dir_record(
    dst: &mut [u8],
    off: usize,
    extent_lba: u32,
    data_length: u32,
    file_flags: u8,
    identifier: &[u8],
) -> usize {
    let header = 33;
    let mut total = header + identifier.len();
    if total % 2 != 0 {
        total += 1; // §9.1 — padding to even-byte boundary.
    }
    debug_assert!(total <= u8::MAX as usize);
    dst[off] = total as u8; // §9.1.1
    dst[off + 1] = 0; // §9.1.2
    write_u32_be_le(dst, off + 2, extent_lba); // §9.1.3
    write_u32_be_le(dst, off + 10, data_length); // §9.1.4
                                                 // §9.1.5 — recording_date_time (7 bytes left zero).
    dst[off + 25] = file_flags; // §9.1.6
                                // §9.1.7/8 — left zero.
    write_u16_be_le(dst, off + 28, 1); // §9.1.9 — vol seq
    dst[off + 32] = identifier.len() as u8; // §9.1.10
    dst[off + 33..off + 33 + identifier.len()].copy_from_slice(identifier);
    total
}

/// Construct a minimal valid ISO 9660 image:
///
///   sectors 0..16   System Area (zeros, ECMA-119 §6.2.1)
///   sector 16       Primary Volume Descriptor (§8.4)
///   sector 17       Volume Descriptor Set Terminator (§8.3)
///   sector 18       Root directory extent (one sector,
///                   contains records for ".", "..", "TEST.TXT;1")
///   sector 19       (padding so file data aligns to sector 20)
///   sector 20       File contents — "narf-iso\n"
///
/// Returns `(image_bytes, file_payload)`.
fn build_iso9660_image() -> (Vec<u8>, &'static [u8]) {
    const TOTAL_SECTORS: usize = 24;
    let mut img = vec![0u8; SECTOR_SIZE * TOTAL_SECTORS];
    let payload: &'static [u8] = b"narf-iso\n";

    // Root directory occupies sector 18, length = one sector.
    let root_extent_lba: u32 = 18;
    let root_data_length: u32 = SECTOR_SIZE as u32;

    // Lay out the root directory records at sector 18.
    let root_off = 18 * SECTOR_SIZE;
    let mut cursor = 0usize;
    // "." record — id 0x00, points at the directory itself.
    cursor += write_dir_record(
        &mut img[root_off..],
        cursor,
        root_extent_lba,
        root_data_length,
        dir_flags::DIRECTORY,
        &[0x00],
    );
    // ".." record — id 0x01, points at the parent (== self for root).
    cursor += write_dir_record(
        &mut img[root_off..],
        cursor,
        root_extent_lba,
        root_data_length,
        dir_flags::DIRECTORY,
        &[0x01],
    );
    // "TEST.TXT;1" → sector 20, length = payload.len().
    let _ = write_dir_record(
        &mut img[root_off..],
        cursor,
        20,
        payload.len() as u32,
        0,
        b"TEST.TXT;1",
    );

    // Sector 16 — Primary Volume Descriptor (§8.4).
    let pvd_off = 16 * SECTOR_SIZE;
    img[pvd_off] = vd_type::PRIMARY; // §8.1.1
    img[pvd_off + 1..pvd_off + 6].copy_from_slice(b"CD001"); // §8.1.2
    img[pvd_off + 6] = 1; // §8.1.3 version
                          // §8.4.4 unused (zero).
                          // §8.4.5/6 — system + volume identifier left as zeros.
                          // §8.4.8 — volume_space_size (both-endian).
    write_u32_be_le(&mut img, pvd_off + 80, TOTAL_SECTORS as u32);
    // §8.4.10 — volume_set_size = 1.
    write_u16_be_le(&mut img, pvd_off + 120, 1);
    // §8.4.11 — volume_sequence_number = 1.
    write_u16_be_le(&mut img, pvd_off + 124, 1);
    // §8.4.12 — logical_block_size = 2048.
    write_u16_be_le(&mut img, pvd_off + 128, SECTOR_SIZE as u16);
    // §8.4.13 — path_table_size (left zero, optional path table).
    // §8.4.18 — root directory record (34 bytes embedded).
    let root_record_off = pvd_off + 156;
    let root_rec_len = write_dir_record(
        &mut img,
        root_record_off,
        root_extent_lba,
        root_data_length,
        dir_flags::DIRECTORY,
        &[0x00],
    );
    debug_assert_eq!(root_rec_len, 34);
    // §8.4.31 — file_structure_version = 1, at offset 881.
    img[pvd_off + 881] = 1;

    // Sector 17 — Volume Descriptor Set Terminator (§8.3).
    let term_off = 17 * SECTOR_SIZE;
    img[term_off] = vd_type::TERMINATOR;
    img[term_off + 1..term_off + 6].copy_from_slice(b"CD001");
    img[term_off + 6] = 1;

    // File contents at sector 20.
    let data_off = 20 * SECTOR_SIZE;
    img[data_off..data_off + payload.len()].copy_from_slice(payload);

    (img, payload)
}

/// `isofs_statfs`: the logical block is the block, the volume's zones are
/// `f_blocks`, nothing is free and no inode count is known (`s_ninodes` is
/// 0), and names are `NAME_MAX` long.
fn smoke_iso9660_statfs_reports_the_volume() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Iso9660Volume;

    let (img, _) = build_iso9660_image();
    let device = RamBlockDevice::from_image(SECTOR_SIZE as u32, img);
    let volume = match poll_once(Iso9660Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("Iso9660Volume::mount failed"),
    };
    let stat = match poll_once(volume.statfs()) {
        Some(Ok(stat)) => stat,
        _ => return TestResult::Fail("statfs failed"),
    };
    if stat.block_size != 2048 || stat.fragment_size != 2048 || stat.blocks != 24 {
        return TestResult::Fail("statfs did not report the volume's 24 2048-byte blocks");
    }
    if stat.blocks_free != 0 || stat.blocks_available != 0 || stat.files != 0 {
        return TestResult::Fail("statfs of a read-only ISO 9660 volume reported free space");
    }
    if stat.name_len != 255 {
        return TestResult::Fail("statfs f_namelen is not NAME_MAX");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/iso9660/statfs",
    smoke_iso9660_statfs_reports_the_volume
);

fn smoke_iso9660_mount_ramblock_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Iso9660Volume;

    let (img, payload) = build_iso9660_image();
    let device = RamBlockDevice::from_image(SECTOR_SIZE as u32, img);

    let volume = match poll_once(Iso9660Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        Some(Err(_)) => return TestResult::Fail("Iso9660Volume::mount returned an error"),
        None => return TestResult::Fail("Iso9660Volume::mount did not complete on first poll"),
    };
    if volume.name() != "iso9660" {
        return TestResult::Fail("FsInstance::name did not report iso9660");
    }

    let root = volume.root();
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate_async failed"),
    };
    if entries.len() != 1 || entries[0].0 != "TEST.TXT" || entries[0].1 != FileType::File {
        return TestResult::Fail("root entry mismatch (expected exactly TEST.TXT)");
    }

    let file = match poll_once(root.lookup_async("TEST.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup_async TEST.TXT failed"),
    };
    if file.stat().size != payload.len() as u64 {
        return TestResult::Fail("stat.size mismatch");
    }

    // Lookups must be case-insensitive (ECMA-119 §7.4.1).
    if poll_once(root.lookup_async("test.txt"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("case-insensitive lookup failed");
    }

    let mut buf = [0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read failed"),
    };
    if n != payload.len() || &buf[..n] != payload {
        return TestResult::Fail("file contents mismatch");
    }

    // EOF behaviour — read past end yields 0.
    let m = match poll_once(file.read(payload.len() as u64, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("EOF read failed"),
    };
    if m != 0 {
        return TestResult::Fail("read past end must return 0");
    }

    // A non-existent name must surface NotFound, not Unsupported.
    use narf_filesystem::FsError;
    match poll_once(root.lookup_async("NOSUCH.TXT")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("missing entry must yield NotFound"),
    }

    let _ = String::new(); // keep `alloc::string::String` import live for non-unicode builds
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/iso9660",
    smoke_iso9660_mount_ramblock_round_trip
);

/// ECMA-119 §6.1: ISO 9660 is non-rewritable. Every mutating
/// operation must surface `FsError::ReadOnly` (NOT `Unsupported`)
/// so callers can tell the difference between "this medium does
/// not accept writes" and "this driver has not implemented writes
/// yet."
fn smoke_iso9660_write_paths_are_read_only() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::Iso9660Volume;

    let (img, _payload) = build_iso9660_image();
    let device = RamBlockDevice::from_image(SECTOR_SIZE as u32, img);
    let volume = match poll_once(Iso9660Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    // FileOps::write
    let file = match poll_once(root.lookup_async("TEST.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup TEST.TXT failed"),
    };
    match poll_once(file.write(0, b"x")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("write must yield ReadOnly"),
    }

    // FileOps::truncate
    match poll_once(file.truncate(0)) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("truncate must yield ReadOnly"),
    }

    // DirOps mutators
    match poll_once(root.unlink("TEST.TXT")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("unlink must yield ReadOnly"),
    }
    match poll_once(root.create("new.txt")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("create must yield ReadOnly"),
    }
    match poll_once(root.mkdir("newdir")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("mkdir must yield ReadOnly"),
    }
    match poll_once(root.rmdir("newdir")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("rmdir must yield ReadOnly"),
    }
    match poll_once(root.symlink("link", "TEST.TXT")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("symlink must yield ReadOnly"),
    }
    match poll_once(root.rename("TEST.TXT", "NEW.TXT")) {
        Some(Err(FsError::ReadOnly)) => {}
        _ => return TestResult::Fail("rename must yield ReadOnly"),
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/iso9660",
    smoke_iso9660_write_paths_are_read_only
);

/// Page-cache generation (#681): an ISO 9660 file's bytes cannot
/// change within a mount, so every open must report the same
/// constant generation and the same stable backing identity — the
/// two values the generic page cache needs to retain a file's pages
/// across opens (the #679 shape). A second file must not share the
/// (identity, generation) pair.
fn smoke_iso9660_mmap_cache_generation_constant_across_opens() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::Iso9660Volume;

    let (img, _) = build_iso9660_image();
    let device = RamBlockDevice::from_image(SECTOR_SIZE as u32, img);
    let volume = match poll_once(Iso9660Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let file = match poll_once(root.lookup_async("TEST.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup TEST.TXT failed"),
    };
    let g0 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("regular file reports no cache generation"),
    };
    let id0 = file.mmap_backing_identity();

    // A second lookup is a second node object for the same file; the
    // values must agree or cross-open retention cannot work.
    let reopened = match poll_once(root.lookup_async("TEST.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup failed"),
    };
    if reopened.mmap_cache_generation() != Some(g0) {
        return TestResult::Fail("two opens of one file disagree on generation");
    }
    if reopened.mmap_backing_identity() != id0 {
        return TestResult::Fail("two opens of one file disagree on backing identity");
    }
    // Reading the values again must not move them (constant, not a
    // per-call counter).
    if file.mmap_cache_generation() != Some(g0) || reopened.mmap_cache_generation() != Some(g0) {
        return TestResult::Fail("generation is not constant across calls");
    }

    // A different file (the dated image's SUB directory) must not
    // share the (identity, generation) pair, or a retained page
    // could be served for the wrong file.
    let dated_img = build_iso9660_dated_image();
    let device2 = RamBlockDevice::from_image(SECTOR_SIZE as u32, dated_img);
    let volume2 = match poll_once(Iso9660Volume::mount(device2, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("dated mount failed"),
    };
    let root2 = volume2.root();
    let file2 = match poll_once(root2.lookup_async("TEST.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("dated lookup TEST.TXT failed"),
    };
    let other = match poll_once(root2.lookup_async("SUB")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("dated lookup SUB failed"),
    };
    if other.mmap_backing_identity() == file2.mmap_backing_identity()
        && other.mmap_cache_generation() == file2.mmap_cache_generation()
    {
        return TestResult::Fail("two different files alias one cache key");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/iso9660",
    smoke_iso9660_mmap_cache_generation_constant_across_opens
);

// ── Exact timestamps (§9.1.5 recording date, Linux `iso_date`) ─────

/// Byte offset of the §9.1.5 recording date within a directory record.
const DATE_OFF: usize = 18;

/// A §9.1.5 date: years since 1900, month, day, hour, minute, second, and a
/// signed GMT offset in 15-minute units.
fn iso_date(year: u16, mon: u8, day: u8, h: u8, m: u8, s: u8, tz: i8) -> [u8; 7] {
    [(year - 1900) as u8, mon, day, h, m, s, tz as u8]
}

/// `build_iso9660_image` plus a `SUB` directory (extent 21) and distinct
/// recording dates, chosen so each record Linux does NOT read for an inode
/// carries a different time than the one it does:
///
/// - `TEST.TXT;1`: 2023-11-14 17:13:20 at GMT-5 (tz -20) = 1700000000.
/// - root ".": 2022-04-15 14:22:03 at GMT+9 (tz +36) = 1650000123. The PVD's
///   copy of the root record and the root ".." say 2001-01-01.
/// - `SUB` in the root: 2001-01-01; `SUB`'s own ".": 2021-06-01 12:00:00
///   GMT = 1622548800.
fn build_iso9660_dated_image() -> Vec<u8> {
    let (mut img, _) = build_iso9660_image();
    let root = 18 * SECTOR_SIZE;
    let stale = iso_date(2001, 1, 1, 0, 0, 0, 0);
    // Root sector: "." @0 (34 B), ".." @34 (34 B), TEST.TXT;1 @68 (44 B).
    img[root + DATE_OFF..root + DATE_OFF + 7]
        .copy_from_slice(&iso_date(2022, 4, 15, 14, 22, 3, 36));
    img[root + 34 + DATE_OFF..root + 34 + DATE_OFF + 7].copy_from_slice(&stale);
    img[root + 68 + DATE_OFF..root + 68 + DATE_OFF + 7]
        .copy_from_slice(&iso_date(2023, 11, 14, 17, 13, 20, -20));
    let sub_off = 112;
    let n = write_dir_record(
        &mut img[root..],
        sub_off,
        21,
        SECTOR_SIZE as u32,
        dir_flags::DIRECTORY,
        b"SUB",
    );
    debug_assert_eq!(n, 36);
    img[root + sub_off + DATE_OFF..root + sub_off + DATE_OFF + 7].copy_from_slice(&stale);
    // The PVD's embedded root record (§8.4.18) — not what Linux reads.
    let pvd_root = 16 * SECTOR_SIZE + 156;
    img[pvd_root + DATE_OFF..pvd_root + DATE_OFF + 7].copy_from_slice(&stale);
    // SUB's extent: "." and "..".
    let sub = 21 * SECTOR_SIZE;
    let dot = write_dir_record(
        &mut img[sub..],
        0,
        21,
        SECTOR_SIZE as u32,
        dir_flags::DIRECTORY,
        &[0x00],
    );
    write_dir_record(
        &mut img[sub..],
        dot,
        18,
        SECTOR_SIZE as u32,
        dir_flags::DIRECTORY,
        &[0x01],
    );
    img[sub + DATE_OFF..sub + DATE_OFF + 7].copy_from_slice(&iso_date(2021, 6, 1, 12, 0, 0, 0));
    img
}

fn mount_dated(
    img: Vec<u8>,
) -> Option<
    narf_lib::tcb_arena::TcbArc<crate::volume::Iso9660Volume<narf_block::ram::RamBlockDevice>>,
> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;
    let device = RamBlockDevice::from_image(SECTOR_SIZE as u32, img);
    poll_once(crate::volume::Iso9660Volume::mount(
        device,
        DomainId::DRIVER_0,
    ))?
    .ok()
}

/// A file reports its record's recording date exactly, converted to GMT with
/// the record's own offset (`iso_date`: `tv_sec -= tz * 15 * 60`), as atime,
/// ctime and mtime alike (`isofs_read_inode`), and `Stat::mtime_cycles`
/// derives from it.
fn smoke_iso9660_file_exact_mtime() -> TestResult {
    use narf_filesystem::FsInstance;

    let Some(volume) = mount_dated(build_iso9660_dated_image()) else {
        return TestResult::Fail("dated image did not mount");
    };
    let file = match poll_once(volume.root().lookup_async("TEST.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup TEST.TXT failed"),
    };
    let want = narf_filesystem::wall_ns(1_700_000_000, 0);
    let attrs = file.inode_attrs();
    if attrs.mtime_ns != want {
        return TestResult::Fail("file mtime is not the GMT-corrected recording date");
    }
    if attrs.atime_ns != want || attrs.ctime_ns != want {
        return TestResult::Fail("file atime/ctime differ from the recording date");
    }
    if file.stat().mtime_cycles != narf_filesystem::wall_ns_to_cycles(want) {
        return TestResult::Fail("Stat::mtime_cycles does not derive from the exact mtime");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_file_exact_mtime);

/// A directory's time is its own "." record's, as Linux reads every directory
/// inode at `(extent + ext_attr_len, 0)` — not the parent's entry for it,
/// nor (for the root) the PVD's copy, both of which carry a different date
/// in this image. `dir_mtime_ns` and `inode_attrs().mtime_ns` agree.
fn smoke_iso9660_dir_exact_mtime() -> TestResult {
    use narf_filesystem::FsInstance;

    let Some(volume) = mount_dated(build_iso9660_dated_image()) else {
        return TestResult::Fail("dated image did not mount");
    };
    let root = volume.root();
    let root_want = narf_filesystem::wall_ns(1_650_000_123, 0);
    if root.dir_mtime_ns() != root_want || root.inode_attrs().mtime_ns != root_want {
        return TestResult::Fail("root mtime is not its \".\" record's date");
    }
    let sub = match poll_once(root.lookup_dir_async("SUB")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir SUB failed"),
    };
    let want = narf_filesystem::wall_ns(1_622_548_800, 0);
    if sub.dir_mtime_ns() != want || sub.inode_attrs().mtime_ns != want {
        return TestResult::Fail("SUB mtime is not its \".\" record's date");
    }
    // The same directory reached through the file lookup path.
    match poll_once(root.lookup_async("SUB")) {
        Some(Ok(f)) if f.inode_attrs().mtime_ns == want => TestResult::Pass,
        _ => TestResult::Fail("SUB via lookup_async did not report its \".\" date"),
    }
}

kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_dir_exact_mtime);

/// `iso_date` edges, each against the value Linux computes: the GMT offset
/// applies only within ±52 quarter-hours (13 h) and is otherwise ignored;
/// a leap day and the last representable year (1900 + 255) decode through
/// `mktime64`; an all-zero date goes through `mktime64`'s month wrap to
/// 1899-11-30, before the epoch. Negative: a
/// directory whose "." record is shorter than a record header fails with
/// EIO, as `isofs_read_inode` does, instead of reporting a time.
fn smoke_iso9660_timezone_edges() -> TestResult {
    use crate::dir::{iso_date_seconds, recording_time_ns};
    use narf_filesystem::{FsError, FsInstance};

    let noon = |tz: i8| iso_date_seconds(&iso_date(2021, 6, 1, 12, 0, 0, tz));
    if noon(0) != 1_622_548_800 {
        return TestResult::Fail("GMT noon decoded wrong");
    }
    if noon(52) != 1_622_548_800 - 52 * 900 || noon(-52) != 1_622_548_800 + 52 * 900 {
        return TestResult::Fail("a ±52 offset was not subtracted");
    }
    if noon(53) != 1_622_548_800 || noon(-53) != 1_622_548_800 || noon(-128) != 1_622_548_800 {
        return TestResult::Fail("an offset beyond ±52 was not ignored");
    }
    if iso_date_seconds(&iso_date(2020, 2, 29, 23, 59, 59, 0)) != 1_583_020_799 {
        return TestResult::Fail("leap day decoded wrong");
    }
    if iso_date_seconds(&iso_date(2155, 12, 31, 23, 59, 59, 0)) != 5_869_583_999 {
        return TestResult::Fail("year 2155 decoded wrong");
    }
    let zero = -25_599 * 86_400;
    if iso_date_seconds(&[0; 7]) != zero
        || recording_time_ns(&[0; 7]) != narf_filesystem::wall_ns(zero, 0)
    {
        return TestResult::Fail("all-zero date did not follow mktime64's month wrap");
    }

    let mut img = build_iso9660_dated_image();
    img[21 * SECTOR_SIZE] = 32; // SUB's "." record: one byte short of a header.
    let Some(volume) = mount_dated(img) else {
        return TestResult::Fail("image with a short SUB \".\" did not mount");
    };
    match poll_once(volume.root().lookup_dir_async("SUB")) {
        Some(Err(FsError::Io(_))) => TestResult::Pass,
        _ => TestResult::Fail("a short \".\" record did not fail the lookup with EIO"),
    }
}

kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_timezone_edges);

/// Every isofs mount Linux accepts is read-only (`isofs_fill_super` refuses
/// read-write), so the VFS refuses writes at the mount with EROFS.
fn smoke_iso9660_always_read_only() -> TestResult {
    use narf_filesystem::FsInstance;

    let Some(volume) = mount_dated(build_iso9660_dated_image()) else {
        return TestResult::Fail("dated image did not mount");
    };
    if !volume.always_read_only() {
        return TestResult::Fail("iso9660 does not declare every mount read-only");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_always_read_only);

/// The entries `readdir_async` gives from `pos` on, by name, and the position
/// after them.
fn names_from(
    dir: &TcbArc<dyn narf_filesystem::DirOps>,
    pos: u64,
) -> Result<(Vec<alloc::string::String>, u64), narf_filesystem::FsError> {
    let entries =
        poll_once(dir.readdir_async(pos, 64)).ok_or(narf_filesystem::FsError::Interrupted)??;
    let next = entries.last().map_or(pos, |entry| entry.next);
    Ok((entries.into_iter().map(|entry| entry.name).collect(), next))
}

/// A directory is read sector by sector: what comes before damage is listed
/// and found. As with Linux `isofs_readdir`, a sector that cannot be read ends
/// the listing, and a malformed record is `EIO` at the position after the
/// entries before it.
fn smoke_iso9660_damaged_directory_lists_what_comes_before() -> TestResult {
    use narf_block::BlockError;
    use narf_filesystem::{FsError, FsInstance, DIR_POS_FIRST};

    const EIO: FsError = FsError::Io(BlockError::IOError);
    // The fixture's root directory starts at sector 18 of 24.
    let root_with = |length: u32, damage: Option<u8>| {
        let (mut img, _) = build_iso9660_image();
        // §8.4.18 root directory record, §9.1.4 data length.
        write_u32_be_le(&mut img, 16 * SECTOR_SIZE + 156 + 10, length);
        // No records in the sectors after the first, but for the damage.
        img[19 * SECTOR_SIZE..].fill(0);
        img[19 * SECTOR_SIZE] = damage.unwrap_or(0);
        mount_dated(img).map(|volume| volume.root())
    };

    for (length, damage) in [
        (7 * SECTOR_SIZE as u32, None),
        (u32::MAX, None),
        (2 * SECTOR_SIZE as u32, Some(20)),
    ] {
        let Some(root) = root_with(length, damage) else {
            return TestResult::Fail("mount failed");
        };
        let next = match names_from(&root, DIR_POS_FIRST) {
            Ok((names, next)) if names == ["TEST.TXT"] => next,
            _ => return TestResult::Fail("the entry before the damage was not listed"),
        };
        let after = names_from(&root, next).map(|(names, _)| names.len());
        let end: Result<usize, FsError> = damage.map_or(Ok(0), |_| Err(EIO));
        if after != end {
            return TestResult::Fail("wrong end of a damaged directory");
        }
        let whole = poll_once(root.enumerate_async(0, 16)).map(|r| r.map(|e| e.len()));
        if whole != Some(end.map(|_| 1)) {
            return TestResult::Fail("wrong result of a read of the whole directory");
        }
        if !matches!(poll_once(root.lookup_async("test.txt")), Some(Ok(_))) {
            return TestResult::Fail("the entry before the damage was not found");
        }
        if !matches!(
            poll_once(root.lookup_async("other.txt")),
            Some(Err(FsError::NotFound))
        ) {
            return TestResult::Fail("a name that is not there was not ENOENT");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/iso9660",
    smoke_iso9660_damaged_directory_lists_what_comes_before
);

/// A record that crosses into the next sector is read on both sides.
fn smoke_iso9660_record_across_sectors() -> TestResult {
    use narf_filesystem::{FsInstance, DIR_POS_FIRST};

    let (mut img, _) = build_iso9660_image();
    write_u32_be_le(
        &mut img,
        16 * SECTOR_SIZE + 156 + 10,
        2 * SECTOR_SIZE as u32,
    );
    // 34 + 34 + 44 bytes of the fixture's records, then 48 bytes each: the
    // last starts 16 bytes before the end of the sector.
    let root = &mut img[18 * SECTOR_SIZE..20 * SECTOR_SIZE];
    let mut at = 112;
    for i in 0..41 {
        let name = alloc::format!("LONG{i:04}.BIN;1");
        at += write_dir_record(root, at, 20, 9, 0, name.as_bytes());
    }
    if at != SECTOR_SIZE + 32 {
        return TestResult::Fail("the fixture's last record does not cross");
    }
    let Some(volume) = mount_dated(img) else {
        return TestResult::Fail("mount failed");
    };
    match names_from(&volume.root(), DIR_POS_FIRST) {
        Ok((names, _)) if names.len() == 42 && names[41] == "LONG0040.BIN" => TestResult::Pass,
        _ => TestResult::Fail("a record across two sectors was not listed"),
    }
}
kernel_test_in!("drivers/fs/iso9660", smoke_iso9660_record_across_sectors);

/// Every root the volume makes is a new object, and yet the unmount finds the
/// names below the one that was mounted (`shrink_dcache_for_umount`).
fn smoke_iso9660_unmount_lets_go_of_the_volume() -> TestResult {
    let Some(volume) = mount_dated(build_iso9660_dated_image()) else {
        return TestResult::Fail("mount failed");
    };
    match narf_filesystem::__test_unmount_lets_go(volume, "SUB") {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/iso9660",
    smoke_iso9660_unmount_lets_go_of_the_volume
);
