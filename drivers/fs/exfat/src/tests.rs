// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test entries for exFAT logic.
//!
//! Pure-logic tests cover:
//! - Boot-sector signature recognition (§3.1.2 `EXFAT   `).
//! - Cluster-shift math (§3.1.13 + §3.1.14).
//! - The §7.7 file-name fragment packing across multiple slots.
//! - Up-case table lookup for ASCII and a synthetic non-ASCII pair.
//! - Allocation-bitmap bit-position math (§7.1).
//!
//! End-to-end test mounts a hand-built exFAT image entirely in
//! heap memory through `RamBlockDevice`, enumerates the root,
//! looks up the file, and reads its bytes back.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::boot::{ExfatBootSector, BOOT_SIGNATURE, EXFAT_SIGNATURE};
use super::dir::{entry_type, file_attr, name_hash, stream_flags, DIR_ENTRY_SIZE};
use super::fat::{classify, FatEntry};
use super::upcase::UpcaseTable;

// ── Boot-sector signature ──────────────────────────────────────────

fn smoke_exfat_boot_signature_recognised() -> TestResult {
    // §3.1.2 — FileSystemName is exactly 8 bytes "EXFAT   ".
    if EXFAT_SIGNATURE != b"EXFAT   " {
        return TestResult::Fail("EXFAT_SIGNATURE constant drifted from spec");
    }
    let mut boot = blank_boot();
    boot.filesystem_name = *EXFAT_SIGNATURE;
    if !boot.has_exfat_signature() {
        return TestResult::Fail("matching FileSystemName must validate");
    }
    boot.filesystem_name = *b"NTFS    ";
    if boot.has_exfat_signature() {
        return TestResult::Fail("non-EXFAT name must reject");
    }
    if BOOT_SIGNATURE != 0xAA55 {
        return TestResult::Fail("BOOT_SIGNATURE constant drifted from spec");
    }
    TestResult::Pass
}

fn blank_boot() -> ExfatBootSector {
    ExfatBootSector {
        jump_boot: [0; 3],
        filesystem_name: [0; 8],
        must_be_zero: [0; 53],
        partition_offset: 0,
        volume_length: 0,
        fat_offset: 0,
        fat_length: 0,
        cluster_heap_offset: 0,
        cluster_count: 0,
        first_cluster_of_root_directory: 0,
        volume_serial_number: 0,
        filesystem_revision: 0,
        volume_flags: 0,
        bytes_per_sector_shift: 9,
        sectors_per_cluster_shift: 0,
        number_of_fats: 1,
        drive_select: 0,
        percent_in_use: 0,
        reserved: [0; 7],
    }
}

// ── Cluster-shift math ─────────────────────────────────────────────

fn smoke_exfat_cluster_shift_math() -> TestResult {
    // §3.1.13 — BytesPerSector = 1 << shift; range [5..=12].
    // §3.1.14 — SectorsPerCluster = 1 << shift; capped so the
    //           product ≤ 25 (max 32 MiB cluster).
    let mut boot = blank_boot();
    boot.bytes_per_sector_shift = 9; // 512 bytes/sector
    boot.sectors_per_cluster_shift = 3; // 8 sectors/cluster
    if boot.bytes_per_sector() != 512 {
        return TestResult::Fail("bytes_per_sector should be 512");
    }
    if boot.sectors_per_cluster() != 8 {
        return TestResult::Fail("sectors_per_cluster should be 8");
    }
    if boot.bytes_per_cluster() != 4096 {
        return TestResult::Fail("bytes_per_cluster should be 4096");
    }
    if !boot.shifts_in_range() {
        return TestResult::Fail("9+3 must be in-range");
    }

    // Out-of-range — reject.
    boot.bytes_per_sector_shift = 4; // 16 bytes/sector — below min
    if boot.shifts_in_range() {
        return TestResult::Fail("bps_shift=4 must be out-of-range");
    }
    boot.bytes_per_sector_shift = 12;
    boot.sectors_per_cluster_shift = 14; // 12+14=26 — above 25
    if boot.shifts_in_range() {
        return TestResult::Fail("sum > 25 must be out-of-range");
    }
    // 9 + 247 is 256, not 0.
    boot.bytes_per_sector_shift = 9;
    boot.sectors_per_cluster_shift = 247;
    if boot.shifts_in_range() {
        return TestResult::Fail("a sum past 255 must be out-of-range");
    }
    TestResult::Pass
}

// ── §7.7 file-name slot packing ────────────────────────────────────

fn smoke_exfat_filename_slot_packing() -> TestResult {
    // The §7.7 file-name entries hold up to 15 UTF-16 code units
    // each. A 30-character name must fit into exactly 2 slots; a
    // 31-character name needs 3 slots; the trailing positions in
    // the last slot are spec'd as ignored beyond `name_length`.
    let n30 = 30usize;
    let n31 = 31usize;
    if n30.div_ceil(15) != 2 {
        return TestResult::Fail("30-char name should need 2 slots");
    }
    if n31.div_ceil(15) != 3 {
        return TestResult::Fail("31-char name should need 3 slots");
    }
    let n1 = 1usize;
    if n1.div_ceil(15) != 1 {
        return TestResult::Fail("1-char name should need 1 slot");
    }
    TestResult::Pass
}

// ── §7.6.8 NameHash — sanity check ─────────────────────────────────

fn smoke_exfat_name_hash_changes_on_perturb() -> TestResult {
    // §7.6.8: NameHash is computed over the up-cased UTF-16
    // bytes. Two distinct names must (overwhelmingly likely) hash
    // differently; the same name two different ways must hash the
    // same when both are pre-upcased identically.
    let upcase = UpcaseTable::ascii_fallback();
    let n1: Vec<u16> = "FILE.TXT".encode_utf16().collect();
    let n2: Vec<u16> = "FILE.TX".encode_utf16().collect();
    let h1 = name_hash(&upcase.upcase(&n1));
    let h2 = name_hash(&upcase.upcase(&n2));
    if h1 == h2 {
        return TestResult::Fail("hashes must differ on perturb");
    }
    let n_lower: Vec<u16> = "file.txt".encode_utf16().collect();
    let h_lower = name_hash(&upcase.upcase(&n_lower));
    if h_lower != h1 {
        return TestResult::Fail("ASCII-folded forms must hash equal");
    }
    TestResult::Pass
}

// ── Up-case table lookup ───────────────────────────────────────────

fn smoke_exfat_upcase_ascii_lookup() -> TestResult {
    let t = UpcaseTable::ascii_fallback();
    if t.upcase_char(b'a' as u16) != b'A' as u16 {
        return TestResult::Fail("'a' must up-case to 'A'");
    }
    if t.upcase_char(b'z' as u16) != b'Z' as u16 {
        return TestResult::Fail("'z' must up-case to 'Z'");
    }
    if t.upcase_char(b'A' as u16) != b'A' as u16 {
        return TestResult::Fail("'A' must up-case to itself");
    }
    if t.upcase_char(0x00E9) != 0x00E9 {
        // ASCII fallback doesn't know about é; it must pass
        // through unchanged, which is the documented behaviour
        // of `ascii_fallback`.
        return TestResult::Fail("non-ASCII must pass through ASCII fallback");
    }

    // Decompressed table: build a tiny stream that maps the first
    // four code units to "ABCD" and identity-fills the rest via
    // the §7.2.5.2 0xFFFF run escape.
    let mut stream: Vec<u8> = Vec::new();
    for c in [b'A', b'B', b'C', b'D'] {
        stream.extend_from_slice(&(c as u16).to_le_bytes());
    }
    // 0xFFFF escape + run length covering the next 0x10000 - 4 entries.
    stream.extend_from_slice(&0xFFFFu16.to_le_bytes());
    stream.extend_from_slice(&((0x10000 - 4) as u16).to_le_bytes());
    let t = UpcaseTable::decompress(&stream);
    if t.upcase_char(0) != b'A' as u16 || t.upcase_char(3) != b'D' as u16 {
        return TestResult::Fail("decompressed prefix wrong");
    }
    if t.upcase_char(0x100) != 0x100 {
        return TestResult::Fail("identity fill broken");
    }
    TestResult::Pass
}

// ── Allocation-bitmap bit-position math (§7.1) ─────────────────────

fn smoke_exfat_bitmap_bit_position_math() -> TestResult {
    // §7.1: the bitmap holds one bit per cluster, bit 0 = cluster 2.
    // For cluster index `c`, the bit lives at bit `(c-2) % 8` of
    // byte `(c-2) / 8` of the stream.
    let cases = [
        (2u32, 0usize, 0u8),
        (3, 0, 1),
        (9, 0, 7),
        (10, 1, 0),
        (17, 1, 7),
    ];
    for (cluster, byte, bit) in cases {
        let i = cluster - 2;
        let by = (i / 8) as usize;
        let bi = (i % 8) as u8;
        if by != byte || bi != bit {
            return TestResult::Fail("bitmap bit-position math drifted");
        }
    }
    TestResult::Pass
}

// ── FAT entry classifier (§3.3) ────────────────────────────────────

fn smoke_exfat_fat_classify() -> TestResult {
    if classify(0x0000_0000) != FatEntry::Free {
        return TestResult::Fail("0 must classify as Free");
    }
    if classify(0xFFFF_FFFF) != FatEntry::EndOfChain {
        return TestResult::Fail("0xFFFFFFFF must classify as EndOfChain");
    }
    if classify(0xFFFF_FFF7) != FatEntry::Bad {
        return TestResult::Fail("0xFFFFFFF7 must classify as Bad");
    }
    match classify(5) {
        FatEntry::Next(5) => {}
        _ => return TestResult::Fail("5 must classify as Next(5)"),
    }
    match classify(0xFFFF_FFF8) {
        FatEntry::Reserved(0xFFFF_FFF8) => {}
        _ => return TestResult::Fail("0xFFFFFFF8 must classify as Reserved"),
    }
    TestResult::Pass
}

kernel_test_in!("drivers/fs/exfat", smoke_exfat_boot_signature_recognised);
kernel_test_in!("drivers/fs/exfat", smoke_exfat_cluster_shift_math);
kernel_test_in!("drivers/fs/exfat", smoke_exfat_filename_slot_packing);
kernel_test_in!("drivers/fs/exfat", smoke_exfat_name_hash_changes_on_perturb);
kernel_test_in!("drivers/fs/exfat", smoke_exfat_upcase_ascii_lookup);
kernel_test_in!("drivers/fs/exfat", smoke_exfat_bitmap_bit_position_math);
kernel_test_in!("drivers/fs/exfat", smoke_exfat_fat_classify);

// ── End-to-end mount + I/O against RamBlockDevice ──────────────────

/// One-shot future poller — RamBlockDevice resolves on the first
/// poll, so all our exFAT operations complete synchronously.
pub(super) fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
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
    // SAFETY: the RawWaker carries a null data pointer that none of the
    // vtable functions ever dereference: `no_clone` rebuilds an
    // equivalent RawWaker and `no_op` does nothing for wake/wake_by_ref/
    // drop. This satisfies RawWakerVTable's contract (clone yields a
    // waker that wakes the same task; wake/drop are sound), so the
    // resulting Waker is valid.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local owned by this stack frame and is never
    // moved again — it is only accessed through `pinned` and dropped in
    // place when the frame returns — so the Pin's no-move invariant holds.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Geometry constants for our hand-built test image. Picked so
/// every region fits in a small handful of sectors.
const LBS: usize = 512;
const SECTORS_PER_CLUSTER: u32 = 1;
const FAT_OFFSET_SECTORS: u32 = 24; // 24 reserved sectors (matches typical exFAT).
const FAT_LENGTH_SECTORS: u32 = 8; // Plenty for a small image.
const CLUSTER_HEAP_OFFSET: u32 = 32; // FAT_OFFSET + FAT_LENGTH.
const TOTAL_SECTORS: u64 = 256;
const CLUSTER_COUNT: u32 = 64;
const ROOT_DIRECTORY_CLUSTER: u32 = 2;
const BITMAP_CLUSTER: u32 = 3;
const UPCASE_CLUSTER: u32 = 4;
const FILE_CLUSTER: u32 = 5;

fn write_le_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_le_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_le_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn lba_off(img: &mut [u8], lba: u64) -> &mut [u8] {
    let start = lba as usize * LBS;
    &mut img[start..start + LBS]
}

/// Build a minimal exFAT image with one file at the root.
/// Layout:
/// - sector 0: main boot sector (signatures + geometry).
/// - sectors 1..24: reserved (zeros).
/// - sectors 24..32: FAT.
/// - sectors 32..: cluster heap (cluster 2 = root dir, cluster 3
///   = bitmap, cluster 4 = up-case table, cluster 5 = file data).
pub(super) fn build_exfat_image(file_name: &str, file_data: &[u8]) -> Vec<u8> {
    let mut img: Vec<u8> = vec![0u8; (TOTAL_SECTORS as usize) * LBS];

    // ── Boot sector (§3.1) ───────────────────────────────────────
    {
        let s = lba_off(&mut img, 0);
        s[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]); // §3.1.1 JumpBoot
        s[3..11].copy_from_slice(EXFAT_SIGNATURE); // §3.1.2 FileSystemName
                                                   // §3.1.3 MustBeZero stays at zero.
        write_le_u64(s, 64, 0); // §3.1.4 PartitionOffset
        write_le_u64(s, 72, TOTAL_SECTORS); // §3.1.5 VolumeLength
        write_le_u32(s, 80, FAT_OFFSET_SECTORS); // §3.1.6 FatOffset
        write_le_u32(s, 84, FAT_LENGTH_SECTORS); // §3.1.7 FatLength
        write_le_u32(s, 88, CLUSTER_HEAP_OFFSET); // §3.1.8 ClusterHeapOffset
        write_le_u32(s, 92, CLUSTER_COUNT); // §3.1.9 ClusterCount
        write_le_u32(s, 96, ROOT_DIRECTORY_CLUSTER); // §3.1.10 FirstClusterOfRootDirectory
        write_le_u32(s, 100, 0xDEADBEEF); // §3.1.11 VolumeSerialNumber
        write_le_u16(s, 104, 0x0100); // §3.1.12 FileSystemRevision (1.00)
        write_le_u16(s, 106, 0); // §3.1.13 VolumeFlags
        s[108] = 9; // §3.1.13 BytesPerSectorShift (512)
        s[109] = 0; // §3.1.14 SectorsPerClusterShift (1)
        s[110] = 1; // §3.1.15 NumberOfFats
        s[111] = 0x80; // §3.1.16 DriveSelect
        s[112] = 0; // §3.1.17 PercentInUse
                    // §3.1.19 BootSignature
        s[510] = 0x55;
        s[511] = 0xAA;
    }

    // ── FAT (§3.3) ───────────────────────────────────────────────
    // Index 0 = 0xFFFFFFF8|MediaType, index 1 = 0xFFFFFFFF.
    // Bitmap, up-case table, file all single-cluster: each entry
    // = EOC. Root dir is also single-cluster = EOC.
    {
        let s = lba_off(&mut img, FAT_OFFSET_SECTORS as u64);
        write_le_u32(s, 0, 0xFFFF_FFF8); // FAT[0]
        write_le_u32(s, 4, 0xFFFF_FFFF); // FAT[1]
        write_le_u32(s, (ROOT_DIRECTORY_CLUSTER as usize) * 4, 0xFFFF_FFFF);
        write_le_u32(s, (BITMAP_CLUSTER as usize) * 4, 0xFFFF_FFFF);
        write_le_u32(s, (UPCASE_CLUSTER as usize) * 4, 0xFFFF_FFFF);
        write_le_u32(s, (FILE_CLUSTER as usize) * 4, 0xFFFF_FFFF);
    }

    // ── Up-case table (§7.2): full 128-entry ASCII prefix
    // mapping a..z → A..Z (other ASCII identity), then a §7.2.5.2
    // 0xFFFF escape for the rest of the u16 range. Without the
    // a→A mapping the volume's table would be pure identity, in
    // which case lookup of "hello.txt" would never collide with
    // the on-disk "HELLO.TXT" hash.
    let upcase_stream_len: u32 = (0x80 * 2) + 4;
    let upcase_table_checksum: u32;
    {
        let upcase_lba = (CLUSTER_HEAP_OFFSET + (UPCASE_CLUSTER - 2) * SECTORS_PER_CLUSTER) as u64;
        let s = lba_off(&mut img, upcase_lba);
        // Explicit first 128 entries.
        for i in 0u16..0x80 {
            let mapped = if (b'a' as u16..=b'z' as u16).contains(&i) {
                i - (b'a' - b'A') as u16
            } else {
                i
            };
            s[(i as usize) * 2..(i as usize) * 2 + 2].copy_from_slice(&mapped.to_le_bytes());
        }
        // §7.2.5.2 — 0xFFFF + run length identity-fills the rest.
        let off = 0x80 * 2;
        s[off..off + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        s[off + 2..off + 4].copy_from_slice(&((0x10000 - 0x80) as u16).to_le_bytes());
        upcase_table_checksum = crate::upcase::upcase_checksum(&s[..upcase_stream_len as usize]);
    }

    // ── Allocation bitmap (§7.1): mark clusters 2..=5 in-use ─────
    // Bit (c-2) of byte (c-2)/8 = 1 for c in [2,3,4,5].
    let bitmap_byte_count: u64 = (CLUSTER_COUNT as u64).div_ceil(8);
    {
        let bm_lba = (CLUSTER_HEAP_OFFSET + (BITMAP_CLUSTER - 2) * SECTORS_PER_CLUSTER) as u64;
        let s = lba_off(&mut img, bm_lba);
        s[0] = 0b0000_1111; // bits 0..3 set → clusters 2,3,4,5 in use
    }

    // ── Root directory (cluster 2) ───────────────────────────────
    // Three primary entries (Bitmap 0x81, Up-case 0x82, File 0x85)
    // plus the Stream + Name slots for the file. Spec §6 requires
    // the bitmap entry to appear before any file entries that
    // reference allocated clusters; we mirror that here.
    {
        let root_lba =
            (CLUSTER_HEAP_OFFSET + (ROOT_DIRECTORY_CLUSTER - 2) * SECTORS_PER_CLUSTER) as u64;
        let s = lba_off(&mut img, root_lba);

        // §7.1 Allocation Bitmap entry (32 bytes).
        let bm = &mut s[0..32];
        bm[0] = entry_type::ALLOCATION_BITMAP;
        bm[1] = 0; // BitmapFlags (single FAT)
        write_le_u32(bm, 20, BITMAP_CLUSTER);
        write_le_u64(bm, 24, bitmap_byte_count);

        // §7.2 Up-case Table entry (32 bytes).
        let uc = &mut s[32..64];
        uc[0] = entry_type::UPCASE_TABLE;
        // §7.2.3 TableChecksum at offset 4..=7, verified at mount.
        write_le_u32(uc, 4, upcase_table_checksum);
        write_le_u32(uc, 20, UPCASE_CLUSTER);
        write_le_u64(uc, 24, upcase_stream_len as u64);

        // §7.4 File Directory Entry (32 bytes) for our one file.
        // Pre-compute SecondaryCount from the name length.
        let name_utf16: Vec<u16> = file_name.encode_utf16().collect();
        let name_len = name_utf16.len() as u8;
        let name_slots = name_len.div_ceil(15);
        let secondary_count = 1u8 + name_slots; // 1 stream + N name

        let fe = &mut s[64..96];
        fe[0] = entry_type::FILE;
        fe[1] = secondary_count;
        // SetChecksum (§7.4.3) is finalised below once the whole
        // group is written; the scanner verifies it.
        write_le_u16(fe, 2, 0);
        // FileAttributes — Archive bit (regular file).
        write_le_u16(fe, 4, file_attr::ARCHIVE);
        // Timestamps left zero.

        // §7.6 Stream Extension entry (32 bytes).
        // Name hash is computed over the up-cased UTF-16 name.
        // Our ASCII names are already upper-case, so the identity
        // up-case table gives the same hash either way.
        let upcase = UpcaseTable::ascii_fallback();
        let upcased = upcase.upcase(&name_utf16);
        let hash = name_hash(&upcased);

        let se = &mut s[96..128];
        se[0] = entry_type::STREAM_EXTENSION;
        // GeneralSecondaryFlags: NoFatChain so we don't need to
        // walk the FAT for the single-cluster file.
        se[1] = stream_flags::ALLOCATION_POSSIBLE | stream_flags::NO_FAT_CHAIN;
        se[3] = name_len;
        write_le_u16(se, 4, hash);
        write_le_u64(se, 8, file_data.len() as u64); // ValidDataLength
        write_le_u32(se, 20, FILE_CLUSTER);
        write_le_u64(se, 24, file_data.len() as u64); // DataLength

        // §7.7 File Name entries (32 bytes each, up to 15 UTF-16
        // code units per slot).
        let mut written = 0usize;
        for slot in 0..name_slots as usize {
            let off = 128 + slot * DIR_ENTRY_SIZE;
            let ne = &mut s[off..off + DIR_ENTRY_SIZE];
            ne[0] = entry_type::FILE_NAME;
            ne[1] = 0; // GeneralSecondaryFlags
            for i in 0..15 {
                if written < name_utf16.len() {
                    let bytes = name_utf16[written].to_le_bytes();
                    ne[2 + i * 2] = bytes[0];
                    ne[2 + i * 2 + 1] = bytes[1];
                    written += 1;
                }
            }
        }
        // Anything after the last name slot remains 0x00 → that's
        // the END_OF_DIRECTORY sentinel, which is what we want.
        let group_len = (2 + name_slots as usize) * DIR_ENTRY_SIZE;
        crate::dir::finalize_set_checksum(&mut s[64..64 + group_len]);
    }

    // ── File data ─────────────────────────────────────────────────
    {
        let file_lba = (CLUSTER_HEAP_OFFSET + (FILE_CLUSTER - 2) * SECTORS_PER_CLUSTER) as u64;
        let s = lba_off(&mut img, file_lba);
        s[..file_data.len()].copy_from_slice(file_data);
    }

    finalize_boot_region(&mut img);
    img
}

/// Boot-region checksum (§3.4) + backup boot region: the checksum over sectors
/// 0..11 excluding VolumeFlags (106..108) and PercentInUse (112) of sector 0,
/// repeated through sector 11; sectors 12..24 are the backup copy.
fn finalize_boot_region(img: &mut [u8]) {
    finalize_boot_region_of(img, LBS);
}

/// [`finalize_boot_region`] for sectors of `lbs` bytes.
fn finalize_boot_region_of(img: &mut [u8], lbs: usize) {
    let mut checksum: u32 = 0;
    for lba in 0..11usize {
        for i in 0..lbs {
            if lba == 0 && (i == 106 || i == 107 || i == 112) {
                continue;
            }
            let b = img[lba * lbs + i];
            checksum = ((checksum & 1) << 31)
                .wrapping_add(checksum >> 1)
                .wrapping_add(u32::from(b));
        }
    }
    for chunk in img[11 * lbs..12 * lbs].chunks_exact_mut(4) {
        chunk.copy_from_slice(&checksum.to_le_bytes());
    }
    let (main, backup) = img.split_at_mut(12 * lbs);
    backup[..12 * lbs].copy_from_slice(main);
}

fn smoke_exfat_mount_ramblock_round_trip() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    let payload: &[u8] = b"hello exfat\n";
    let img = build_exfat_image("HELLO.TXT", payload);
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("ExfatVolume::mount failed"),
    };
    if volume.name() != "exfat" {
        return TestResult::Fail("volume.name() mismatch");
    }

    let root = volume.root();
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        Some(Err(_)) => return TestResult::Fail("enumerate_async returned Err"),
        None => return TestResult::Fail("enumerate_async pending"),
    };
    if entries.len() != 1 {
        return TestResult::Fail("expected exactly one entry");
    }
    if entries[0].0 != "HELLO.TXT" {
        return TestResult::Fail("entry name mismatch");
    }
    if entries[0].1 != FileType::File {
        return TestResult::Fail("entry type mismatch");
    }

    // Look up the file (case-insensitive — give a lower-case
    // probe to exercise the up-case table).
    let file = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        Some(Err(_)) => return TestResult::Fail("lookup_async returned Err"),
        None => return TestResult::Fail("lookup_async pending"),
    };
    if file.stat().size as usize != payload.len() {
        return TestResult::Fail("stat.size wrong");
    }

    let mut buf = [0u8; 32];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read failed"),
    };
    if n != payload.len() || &buf[..n] != payload {
        return TestResult::Fail("file contents mismatch");
    }

    // Out-of-range read returns 0.
    let n2 = match poll_once(file.read(payload.len() as u64 + 100, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read past EOF failed"),
    };
    if n2 != 0 {
        return TestResult::Fail("read past EOF should return 0");
    }

    // NotFound on missing entry.
    match poll_once(root.lookup_async("nope.txt")) {
        Some(Err(narf_filesystem::FsError::NotFound)) => {}
        _ => return TestResult::Fail("lookup of missing file should NotFound"),
    }

    let _ = "side-effect-free".to_string(); // exercise alloc::string import
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_mount_ramblock_round_trip);

/// `exfat_create`, `exfat_mkdir`: whoever makes a file or a directory, it has the
/// owner and mode of the mount.
fn smoke_exfat_new_entries_have_the_owner_of_the_mount() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsInstance, NewDirAttrs};
    use narf_lib::id::DomainId;

    use crate::mount_opts::ExfatOpts;
    use crate::volume::ExfatVolume;

    let img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let opts = ExfatOpts::defaults(1000, 100, 0o022);
    let mounted = ExfatVolume::mount_with_opts(device, DomainId::DRIVER_0, opts);
    let volume = match poll_once(mounted) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("ExfatVolume::mount_with_opts failed"),
    };
    let root = volume.root();
    match poll_once(root.create_with_attrs("own.txt", 0o400, 0, 0)) {
        Some(Ok(file)) if file.owners() == (1000, 100) && file.stat().mode.perms == 0o755 => {}
        _ => return TestResult::Fail("a new file has not the owner and mode of the mount"),
    }
    let attrs = NewDirAttrs {
        perms: 0o700,
        uid: 0,
        gid: 0,
    };
    match poll_once(root.mkdir_with_attrs("own", attrs)) {
        Some(Ok(dir)) if dir.dir_owners() == (1000, 100) && dir.dir_mode() == 0o755 => {
            TestResult::Pass
        }
        _ => TestResult::Fail("a new directory has not the owner and mode of the mount"),
    }
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_new_entries_have_the_owner_of_the_mount
);

/// `exfat_statfs`: the cluster is the block, the heap's clusters are
/// `f_blocks` (`num_clusters - 2`), the clear bits of the Allocation Bitmap
/// are `f_bfree` and `f_bavail` (`exfat_count_used_clusters`), and names are
/// `EXFAT_MAX_FILE_LEN * NLS_MAX_CHARSET_SIZE` bytes.
fn smoke_exfat_statfs_counts_clusters() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    // 64 one-sector clusters, of which the image's bitmap marks 2..=5 used.
    let img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("ExfatVolume::mount failed"),
    };
    let stat = match poll_once(volume.statfs()) {
        Some(Ok(stat)) => stat,
        _ => return TestResult::Fail("statfs failed"),
    };
    if stat.block_size != 512 || stat.fragment_size != 512 || stat.blocks != 64 {
        return TestResult::Fail("statfs did not report 64 512-byte cluster blocks");
    }
    if stat.blocks_free != 60 || stat.blocks_available != 60 {
        return TestResult::Fail("statfs did not count the free clusters in the bitmap");
    }
    if stat.name_len != 255 * 6 {
        return TestResult::Fail("statfs f_namelen is not 255 * NLS_MAX_CHARSET_SIZE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat/statfs",
    smoke_exfat_statfs_counts_clusters
);

// ── Write-path scaffolding smokes ────────────────────────────────

/// §6.3.3 SetChecksum is deterministic and skips bytes 2..4
/// (the checksum field itself). Verify round-trip on a constructed
/// 32-byte group.
fn smoke_exfat_set_checksum_round_trip() -> TestResult {
    use super::dir::{finalize_set_checksum, set_checksum, verify_set_checksum};

    // Build a 64-byte group (one primary + one secondary entry).
    let mut group = [0u8; 64];
    group[0] = 0x85; // FILE entry type
    group[1] = 1; // secondary_count
                  // Bytes 4..32 are file attributes / timestamps / reserved.
    for (i, slot) in group.iter_mut().enumerate().take(32).skip(4) {
        *slot = i as u8;
    }
    // Stream extension secondary
    group[32] = 0xC0;
    group[33] = 0x03; // ALLOCATION_POSSIBLE | NO_FAT_CHAIN
    for (i, slot) in group.iter_mut().enumerate().skip(34) {
        *slot = i as u8;
    }
    // Compute + write back.
    finalize_set_checksum(&mut group);
    if !verify_set_checksum(&group) {
        return TestResult::Fail("verify after finalize must succeed");
    }
    // Perturb a byte that isn't part of the checksum field.
    group[10] ^= 0x55;
    if verify_set_checksum(&group) {
        return TestResult::Fail("verify after perturb must fail");
    }
    // Re-finalize, verify passes again.
    finalize_set_checksum(&mut group);
    if !verify_set_checksum(&group) {
        return TestResult::Fail("verify after re-finalize must succeed");
    }
    // Independent recompute matches the stored value.
    let stored = u16::from_le_bytes([group[2], group[3]]);
    if set_checksum(&group) != stored {
        return TestResult::Fail("recompute must match stored");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_set_checksum_round_trip);

/// §7.2.3 up-case-table checksum runs on the byte image of the
/// table stream, two bytes per code unit.
fn smoke_exfat_upcase_checksum_known_values() -> TestResult {
    use super::upcase::upcase_checksum;

    // Empty input → 0.
    if upcase_checksum(&[]) != 0 {
        return TestResult::Fail("empty input must yield 0");
    }
    // The §7.2.3 algorithm is rotate-right-1 + add. Verify the first
    // byte alone matches the formula: c0 = (((0 & 1) << 31) | (0 >> 1)) + 0xFE = 0xFE.
    if upcase_checksum(&[0xFE]) != 0xFE {
        return TestResult::Fail("single byte 0xFE must hash to 0xFE");
    }
    // Determinism check.
    let bytes = b"NARF-FS smoke test bytes";
    let a = upcase_checksum(bytes);
    let b = upcase_checksum(bytes);
    if a != b {
        return TestResult::Fail("non-deterministic");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_upcase_checksum_known_values);

// ── §6.3.2 SetChecksum on multi-entry groups ─────────────────────
//
// Per MS exFAT spec §6.3.2 the algorithm is:
//   checksum = ((checksum & 1) << 15) | (checksum >> 1)
//   checksum = (checksum + byte) & 0xFFFF
// applied to every byte in the set except bytes 2 and 3 of the first
// (primary) entry (the checksum field itself).
//
// The test vectors below are self-validating: `finalize_set_checksum`
// writes the computed value into bytes 2..4 of the primary entry; we
// then recompute with `set_checksum` and compare the stored and live
// values. A 3-entry set (primary + stream + one name slot) and a
// 5-entry set (primary + stream + three name slots) exercise different
// total byte counts.

/// Helper: advance the MS §6.3.2 checksum state by one byte.
fn exfat_checksum_step(acc: u16, b: u8) -> u16 {
    let rotated = ((acc & 1) << 15) | (acc >> 1);
    rotated.wrapping_add(b as u16)
}

/// Reference implementation of §6.3.2 set checksum over a byte slice,
/// skipping bytes 2 and 3 of the first entry. Used to cross-check the
/// production `set_checksum` in dir.rs.
fn ref_set_checksum(group: &[u8]) -> u16 {
    let mut acc: u16 = 0;
    for (i, &b) in group.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        acc = exfat_checksum_step(acc, b);
    }
    acc
}

fn smoke_exfat_set_checksum_3entry_set() -> TestResult {
    // 3-entry set: FileDirectory (0x85) + StreamExtension (0xC0) +
    // FileName (0xC1). 3 × 32 = 96 bytes total.
    // Spec §7.4 — primary entry first; secondary_count = 2.
    use super::dir::{
        finalize_set_checksum, recompute_set_checksum, set_checksum, verify_set_checksum,
    };

    let mut group = [0u8; 96];
    // Primary: FileDirectory.
    group[0] = 0x85; // type
    group[1] = 2; // SecondaryCount = 2
                  // bytes 2..4 are the checksum field — left as zero initially.
                  // FileAttributes = ARCHIVE (0x0020).
    group[4] = 0x20;
    group[5] = 0x00;
    // Stream Extension.
    group[32] = 0xC0; // type
    group[33] = 0x03; // GeneralSecondaryFlags
    group[35] = 5; // NameLength = 5
                   // FileName slot.
    group[64] = 0xC1; // type
                      // First 5 UTF-16 chars of name "HELLO" packed LE.
    let hello: &[u16] = &[
        b'H' as u16,
        b'E' as u16,
        b'L' as u16,
        b'L' as u16,
        b'O' as u16,
    ];
    for (i, &cu) in hello.iter().enumerate() {
        let bytes = cu.to_le_bytes();
        group[66 + i * 2] = bytes[0];
        group[66 + i * 2 + 1] = bytes[1];
    }

    // Compute expected checksum via the reference implementation.
    let expected = ref_set_checksum(&group);

    // Production path: finalize + verify.
    finalize_set_checksum(&mut group);
    let stored = u16::from_le_bytes([group[2], group[3]]);
    if stored != expected {
        return TestResult::Fail("finalize_set_checksum: stored != reference for 3-entry set");
    }
    if !verify_set_checksum(&group) {
        return TestResult::Fail("verify_set_checksum failed after finalize on 3-entry set");
    }
    if set_checksum(&group) != stored {
        return TestResult::Fail("set_checksum recompute != stored for 3-entry set");
    }

    // recompute_set_checksum is equivalent to finalize_set_checksum.
    group[10] ^= 0x7F; // perturb a payload byte
    recompute_set_checksum(&mut group);
    if !verify_set_checksum(&group) {
        return TestResult::Fail("verify_set_checksum failed after recompute_set_checksum");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_set_checksum_3entry_set);

fn smoke_exfat_set_checksum_5entry_set() -> TestResult {
    // 5-entry set: FileDirectory (0x85) + StreamExtension (0xC0) +
    // three FileName entries (0xC1). 5 × 32 = 160 bytes total.
    // SecondaryCount = 4 (1 stream + 3 name slots).
    use super::dir::{
        finalize_set_checksum, recompute_set_checksum, set_checksum, verify_set_checksum,
    };

    let mut group = [0u8; 160];
    group[0] = 0x85; // primary type
    group[1] = 4; // SecondaryCount = 4
    group[4] = 0x20; // FileAttributes = ARCHIVE
    group[32] = 0xC0; // stream extension
    group[33] = 0x01; // ALLOCATION_POSSIBLE
    group[35] = 40; // NameLength = 40 (3 × 15 = 45 > 40 — fills 2 full + partial slot)
                    // Three FileName entries.
    group[64] = 0xC1;
    group[96] = 0xC1;
    group[128] = 0xC1;
    // Fill each name slot with a distinct repeating pattern.
    for i in 0..15usize {
        let bytes = ((0x41u16 + i as u16) & 0xFF).to_le_bytes();
        group[66 + i * 2] = bytes[0]; // first slot: A..O
        group[98 + i * 2] = bytes[0].wrapping_add(0x10); // second: Q..
        group[130 + i * 2] = bytes[0].wrapping_add(0x20); // third: a..
    }

    let expected = ref_set_checksum(&group);
    finalize_set_checksum(&mut group);
    let stored = u16::from_le_bytes([group[2], group[3]]);
    if stored != expected {
        return TestResult::Fail("finalize_set_checksum: stored != reference for 5-entry set");
    }
    if !verify_set_checksum(&group) {
        return TestResult::Fail("verify_set_checksum failed after finalize on 5-entry set");
    }
    if set_checksum(&group) != stored {
        return TestResult::Fail("set_checksum recompute != stored for 5-entry set");
    }

    // Perturb + recompute via the canonical name.
    group[80] ^= 0xAA;
    recompute_set_checksum(&mut group);
    if !verify_set_checksum(&group) {
        return TestResult::Fail(
            "verify_set_checksum failed after recompute_set_checksum on 5-entry",
        );
    }

    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_set_checksum_5entry_set);

// ── Timestamps ──────────────────────────────────────────────────────
//
// Linux `exfat_find` decodes each file entry time with
// `exfat_get_entry_time` (mktime64 of the DOS-style fields, + the 10 ms
// increment, UTC-offset byte applied when its VALID bit is set) and
// `exfat_fill_inode` reports mtime = ctime = LastModified, atime =
// LastAccessed. The root (`exfat_read_root`) is the mount time. The
// driver used to report mtime 0 for every file and directory.

const NS: u64 = 1_000_000_000;

/// Pack an exFAT §7.4.8 timestamp: date in the high 16 bits, time low.
const fn exfat_ts(y: u32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> u32 {
    let date = ((y - 1980) << 9) | (mo << 5) | d;
    let time = (h << 11) | (mi << 5) | (s / 2);
    (date << 16) | time
}

/// The image's single §7.4 file entry (root directory cluster, slot 2).
pub(super) fn exfat_file_entry(img: &mut [u8]) -> &mut [u8] {
    let root_lba =
        (CLUSTER_HEAP_OFFSET + (ROOT_DIRECTORY_CLUSTER - 2) * SECTORS_PER_CLUSTER) as u64;
    &mut lba_off(img, root_lba)[64..96]
}

/// Write create / modified / accessed timestamp, 10 ms and UTC-offset
/// fields (§7.4.4-§7.4.10: offsets 8, 12, 16, 20, 21, 22, 23, 24) into
/// the image's file entry, then refinalise the entry set's §6.3.3
/// SetChecksum — the fixture is built with a valid checksum and the
/// scanner verifies it, so mutating the entry (times, attributes)
/// without recomputing it makes the entry invisible to lookup.
fn put_exfat_times(img: &mut [u8], crt: (u32, u8, u8), modif: (u32, u8, u8), acc: (u32, u8)) {
    let root_lba =
        (CLUSTER_HEAP_OFFSET + (ROOT_DIRECTORY_CLUSTER - 2) * SECTORS_PER_CLUSTER) as u64;
    let root = lba_off(img, root_lba);
    let fe = &mut root[64..96];
    write_le_u32(fe, 8, crt.0);
    write_le_u32(fe, 12, modif.0);
    write_le_u32(fe, 16, acc.0);
    fe[20] = crt.1;
    fe[21] = modif.1;
    fe[22] = crt.2;
    fe[23] = modif.2;
    fe[24] = acc.1;
    let group_len = (1 + root[65] as usize) * DIR_ENTRY_SIZE;
    crate::dir::finalize_set_checksum(&mut root[64..64 + group_len]);
}

/// A file reports LastModified exactly — 10 ms increment and UTC offset
/// applied — as mtime and ctime, and LastAccessed as atime; the create
/// fields never leak into either.
fn smoke_exfat_file_reports_exact_times() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    let mut img = build_exfat_image("HELLO.TXT", b"hi\n");
    put_exfat_times(
        &mut img,
        (exfat_ts(2000, 2, 29, 12, 34, 56), 199, 0x80 | 0x3F),
        // 2023-11-14 22:13:20 at UTC+2 (0x08 × 15 min) + 570 ms.
        (exfat_ts(2023, 11, 14, 22, 13, 20), 57, 0x80 | 0x08),
        // Offset byte without the VALID bit: decoded as UTC.
        (exfat_ts(2023, 11, 15, 0, 0, 0), 0x08),
    );
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let want_m = (1_700_000_000 - 7200) * NS + 570_000_000;
    let attrs = file.inode_attrs();
    if attrs.mtime_ns != want_m.into() {
        return TestResult::Fail("file mtime_ns is not LastModified in UTC with 10 ms");
    }
    if attrs.ctime_ns != want_m.into() {
        return TestResult::Fail("exFAT ctime must equal mtime (exfat_fill_inode)");
    }
    if attrs.atime_ns != (1_700_006_400 * NS).into() {
        return TestResult::Fail("file atime_ns is not LastAccessed");
    }
    if file.stat().mtime_cycles != narf_time::ns_to_cycles(want_m) {
        return TestResult::Fail("Stat::mtime_cycles does not encode the mtime");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_file_reports_exact_times);

/// A subdirectory reports its LastModified time through `dir_mtime_ns` and
/// `inode_attrs`; the root, which has no file entry, reports the mount
/// time (10 ms granularity, atime rounded down to 2 s) as Linux does.
fn smoke_exfat_dir_reports_mtime() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    let mut img = build_exfat_image("SUB", b"");
    write_le_u16(exfat_file_entry(&mut img), 4, file_attr::DIRECTORY);
    put_exfat_times(
        &mut img,
        (0, 0, 0),
        (exfat_ts(2000, 2, 29, 12, 34, 56), 0, 0x80),
        (exfat_ts(2000, 2, 29, 0, 0, 0), 0x80),
    );
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let before = narf_time::now_wall().as_nanos().max(0);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let after = narf_time::now_wall().as_nanos().max(0);
    let root = volume.root();
    let sub = match poll_once(root.lookup_dir_async("sub")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir sub failed"),
    };
    if sub.dir_mtime_ns() != (951_827_696 * NS).into() {
        return TestResult::Fail("subdirectory dir_mtime_ns is not LastModified");
    }
    let attrs = sub.inode_attrs();
    if attrs.mtime_ns != (951_827_696 * NS).into() || attrs.atime_ns != (951_782_400 * NS).into() {
        return TestResult::Fail("subdirectory InodeAttrs times are not exact");
    }
    let rm = root.dir_mtime_ns();
    if rm < before - before % 10_000_000 || rm > after {
        return TestResult::Fail("root mtime is not the mount time");
    }
    if rm % 10_000_000 != 0 || root.inode_attrs().mtime_ns != rm {
        return TestResult::Fail("root mtime not truncated to the 10 ms granularity");
    }
    let ns = narf_filesystem::WallNs::from(NS);
    let rs = rm / ns;
    if root.inode_attrs().atime_ns != (rs - rs % 2) * ns {
        return TestResult::Fail("root atime not rounded down to 2 seconds");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_dir_reports_mtime);

/// `exfat_get_entry_time` edges: the UTC-offset byte is a signed 7-bit
/// count of 15-minute steps honoured only with bit 7 set; the mount's
/// `time_offset` applies only without it; the 10 ms field spans 0-1.99 s;
/// and out-of-range month/day go through `mktime64` (month 0 = previous
/// December, day 0 = previous month's last day) rather than clamping.
fn smoke_exfat_time_decode_edges() -> TestResult {
    use crate::dir::exfat_time_to_unix_ns as get;

    let ts = exfat_ts(2023, 11, 14, 22, 13, 20);
    let base = 1_700_000_000u64;
    let cases: [(u8, i64, u64); 6] = [
        (0x00, 0, base),                   // no offset recorded
        (0x08, 0, base),                   // low bits without VALID: ignored
        (0x80 | 0x3F, 0, base - 63 * 900), // UTC+15:45 → subtract
        (0x80 | 0x40, 0, base + 64 * 900), // UTC-16:00 → add
        (0x80 | 0x7F, 0, base + 900),      // UTC-00:15
        (0x00, 60, base - 3600),           // time_offset=60, no VALID
    ];
    for (tz, opt, want) in cases {
        if get(tz, ts, 0, opt) != want * NS {
            return TestResult::Fail("UTC-offset byte decoded wrong");
        }
    }
    if get(0x80, ts, 0, 60) != base * NS {
        return TestResult::Fail("time_offset applied despite a VALID offset byte");
    }
    if get(0x80, ts, 199, 0) != (base + 1) * NS + 990_000_000 {
        return TestResult::Fail("10 ms increment of 199 decoded wrong");
    }
    if get(0x80, ts, 0, 0) % NS != 0 {
        return TestResult::Fail("a zero 10 ms increment produced a fraction");
    }
    // 2001-00-01 → 2000-12-01; 2000-03-00 → 2000-02-29.
    let month0 = ((2001 - 1980) << 9) | 1; // month field 0
    if get(0x80, month0 << 16, 0, 0) != 975_628_800 * NS {
        return TestResult::Fail("month 0 did not decode as the previous December");
    }
    let day0 = ((2000 - 1980) << 9) | (3 << 5);
    if get(0x80, day0 << 16, 0, 0) != 951_782_400 * NS {
        return TestResult::Fail("day 0 did not decode as the previous month's last day");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_time_decode_edges);

/// Page-cache generation under write support (#681): a write and
/// a truncate each bump the file's generation for every open at
/// once, reads do not move it, and the written bytes are what a
/// fresh lookup reads back.
fn smoke_exfat_cache_generation_bumps_on_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    let payload: &[u8] = b"hello exfat\n";
    let img = build_exfat_image("HELLO.TXT", payload);
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("ExfatVolume::mount failed"),
    };
    if !volume.writable {
        return TestResult::Fail("fixture volume must mount writable");
    }
    let root = volume.root();
    let file = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup hello.txt failed"),
    };
    let reopened = match poll_once(root.lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup failed"),
    };
    let g0 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("regular file reports no cache generation"),
    };
    if reopened.mmap_cache_generation() != Some(g0) {
        return TestResult::Fail("two opens of one file disagree on generation");
    }
    let id0 = file.mmap_backing_identity();
    if reopened.mmap_backing_identity() != id0 {
        return TestResult::Fail("two opens of one file disagree on backing identity");
    }

    // Write through one open: generation moves for both, identity
    // stays, and the other open reads the new bytes.
    match poll_once(file.write(0, b"HELLO")) {
        Some(Ok(5)) => {}
        _ => return TestResult::Fail("write to exFAT file failed"),
    }
    let g1 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("generation vanished after write"),
    };
    if g1 == g0 {
        return TestResult::Fail("write did not bump the generation");
    }
    if reopened.mmap_cache_generation() != Some(g1) {
        return TestResult::Fail("second open disagrees after write");
    }
    if file.mmap_backing_identity() != id0 {
        return TestResult::Fail("write moved the backing identity");
    }
    let mut buf = [0u8; 32];
    match poll_once(reopened.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"HELLO exfat\n" => {}
        _ => return TestResult::Fail("second open did not read the written bytes"),
    }
    if file.mmap_cache_generation() != Some(g1) {
        return TestResult::Fail("a read moved the generation");
    }

    // Truncate bumps again.
    match poll_once(file.truncate(5)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("truncate failed"),
    }
    match file.mmap_cache_generation() {
        Some(g) if g != g1 => {}
        _ => return TestResult::Fail("truncate did not bump the generation"),
    }
    if reopened.stat().size != payload.len() as u64 {
        // Stat is the node's last-known snapshot; a fresh lookup
        // sees the truncated size.
        return TestResult::Fail("stale stat snapshot changed unexpectedly");
    }
    match poll_once(root.lookup_async("HELLO.TXT")) {
        Some(Ok(f)) if f.stat().size == 5 => {}
        _ => return TestResult::Fail("fresh lookup does not see truncated size"),
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_cache_generation_bumps_on_write
);

// ── Write path end-to-end ───────────────────────────────────────────

/// The whole write area against the RAM image: create/write across
/// clusters, gap writes, truncate shrink/grow, mkdir + nested
/// create, rename (same dir, cross dir, replace, NOREPLACE,
/// EXCHANGE), unlink/rmdir rules, set-times/set-perms, fallocate
/// KEEP_SIZE, root-directory growth, and persistence across a
/// remount of the snapshot (which also proves `sync` left the
/// volume clean enough to mount writable again).
fn smoke_exfat_write_path_round_trip() -> TestResult {
    use alloc::sync::Arc;

    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    let img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    // Create + write spanning several 512-byte clusters, with a
    // name long enough to need two name slots.
    let file = match poll_once(root.create("a-longer-file-name.bin")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    match poll_once(root.create("A-LONGER-FILE-NAME.BIN")) {
        Some(Err(FsError::AlreadyExists)) => {}
        _ => return TestResult::Fail("create of existing (case-insensitive) must fail"),
    }
    match poll_once(root.create("bad:name")) {
        Some(Err(FsError::InvalidData)) => {}
        _ => return TestResult::Fail("create with reserved character must fail"),
    }
    let data: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
    match poll_once(file.write(0, &data)) {
        Some(Ok(1500)) => {}
        _ => return TestResult::Fail("multi-cluster write failed"),
    }
    // Gap write past EOF zero-fills the hole.
    match poll_once(file.write(2000, b"tail")) {
        Some(Ok(4)) => {}
        _ => return TestResult::Fail("gap write failed"),
    }
    let mut buf = alloc::vec![0u8; 2004];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(2004))
            if buf[..1500] == data[..]
                && buf[1500..2000].iter().all(|&b| b == 0)
                && &buf[2000..] == b"tail" => {}
        _ => return TestResult::Fail("readback after gap write mismatch"),
    }
    // Truncate shrink, then grow back (zero-filled).
    match poll_once(file.truncate(100)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("truncate shrink failed"),
    }
    match poll_once(file.truncate(600)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("truncate grow failed"),
    }
    let mut buf = alloc::vec![0u8; 600];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(600)) if buf[..100] == data[..100] && buf[100..].iter().all(|&b| b == 0) => {}
        _ => return TestResult::Fail("truncate grow did not zero-fill"),
    }
    // fallocate KEEP_SIZE: allocated length grows, valid bytes do
    // not; the tail reads as zero.
    match poll_once(file.fallocate(0x01, 0, 4096)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("fallocate KEEP_SIZE failed"),
    }
    if file.stat().size != 4096 {
        return TestResult::Fail("fallocate did not grow DataLength");
    }
    let mut buf = alloc::vec![0u8; 4096];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(4096)) if buf[600..].iter().all(|&b| b == 0) => {}
        _ => return TestResult::Fail("fallocated tail does not read as zero"),
    }
    match poll_once(file.truncate(600)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("truncate after fallocate failed"),
    }

    // set-times and set-perms (READ_ONLY bit) round-trip.
    let when = 1_700_000_000_000_000_000u64;
    match poll_once(file.set_times_async(Some(when.into()), Some(when.into()))) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("set_times failed"),
    }
    if file.inode_attrs().mtime_ns != when.into() {
        return TestResult::Fail("set_times mtime not reported");
    }
    match poll_once(file.set_perms(0o444)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("set_perms failed"),
    }
    if file.stat().mode.perms & 0o222 != 0 {
        return TestResult::Fail("READ_ONLY bit did not clear write perms");
    }
    match poll_once(file.set_perms(0o644)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("set_perms restore failed"),
    }

    // mkdir + nested create; rmdir refuses while non-empty.
    let sub = match poll_once(root.mkdir("sub")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir failed"),
    };
    // A directory's times, held to 1980 and later.
    let first = narf_filesystem::wall_ns(315_532_800, 0);
    match poll_once(sub.set_dir_times_async(Some(-1), Some(when.into()))) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("set_dir_times failed"),
    }
    if (sub.inode_attrs().atime_ns, sub.dir_mtime_ns()) != (first, when.into()) {
        return TestResult::Fail("a directory's times were not set");
    }
    // A file that was removed while it is open still takes new times.
    let gone = match poll_once(sub.create("gone.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create before unlink failed"),
    };
    match poll_once(sub.unlink("gone.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("unlink of an open file failed"),
    }
    match poll_once(gone.set_times_async(None, Some(when.into()))) {
        Some(Ok(())) if gone.inode_attrs().mtime_ns == when.into() => {}
        _ => return TestResult::Fail("a removed file refused new times"),
    }
    let inner = match poll_once(sub.create("inner.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("nested create failed"),
    };
    match poll_once(inner.write(0, b"inner")) {
        Some(Ok(5)) => {}
        _ => return TestResult::Fail("nested write failed"),
    }
    match poll_once(root.rmdir("sub")) {
        Some(Err(FsError::Busy)) => {}
        _ => return TestResult::Fail("rmdir of non-empty directory must fail"),
    }
    match poll_once(root.unlink("sub")) {
        Some(Err(FsError::IsADirectory)) => {}
        _ => return TestResult::Fail("unlink of directory must fail"),
    }

    // Rename within the root, then across directories.
    match poll_once(root.rename("a-longer-file-name.bin", "renamed.bin")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("rename within directory failed"),
    }
    match poll_once(root.lookup_async("a-longer-file-name.bin")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("old name survived rename"),
    }
    match poll_once(root.rename_to("renamed.bin", sub.as_ref(), "moved.bin", 0)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("cross-directory rename failed"),
    }
    // NOREPLACE refuses an existing destination; plain rename
    // replaces it.
    match poll_once(sub.rename_to("moved.bin", sub.as_ref(), "inner.txt", 1)) {
        Some(Err(FsError::AlreadyExists)) => {}
        _ => return TestResult::Fail("RENAME_NOREPLACE must refuse existing destination"),
    }
    match poll_once(sub.rename("moved.bin", "inner.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("rename replacing destination failed"),
    }
    let mut buf = [0u8; 16];
    match poll_once(sub.lookup_async("inner.txt")) {
        Some(Ok(f)) => match poll_once(f.read(0, &mut buf)) {
            Some(Ok(n)) if buf[..n.min(100)] == data[..n.min(100)] => {}
            _ => return TestResult::Fail("replaced file does not hold the source bytes"),
        },
        _ => return TestResult::Fail("lookup after replacing rename failed"),
    }
    // EXCHANGE swaps two names.
    let other = match poll_once(sub.create("other.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create for exchange failed"),
    };
    match poll_once(other.write(0, b"other")) {
        Some(Ok(5)) => {}
        _ => return TestResult::Fail("write for exchange failed"),
    }
    match poll_once(sub.rename_to("inner.txt", sub.as_ref(), "other.txt", 2)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("RENAME_EXCHANGE failed"),
    }
    let mut buf = [0u8; 8];
    match poll_once(sub.lookup_async("inner.txt")) {
        Some(Ok(f)) => match poll_once(f.read(0, &mut buf)) {
            Some(Ok(5)) if &buf[..5] == b"other" => {}
            _ => return TestResult::Fail("exchange did not swap contents (inner)"),
        },
        _ => return TestResult::Fail("lookup after exchange failed"),
    }

    // Root-directory growth: the root cluster holds 16 slots and
    // is nearly full; creating many files must append clusters.
    for i in 0..20 {
        let name = alloc::format!("grow-{i}.txt");
        match poll_once(root.create(&name)) {
            Some(Ok(_)) => {}
            _ => return TestResult::Fail("create during directory growth failed"),
        }
    }
    match poll_once(root.enumerate_async(0, 64)) {
        Some(Ok(entries)) if entries.len() >= 22 => {}
        _ => return TestResult::Fail("grown root directory does not enumerate"),
    }
    for i in 0..20 {
        let name = alloc::format!("grow-{i}.txt");
        match poll_once(root.unlink(&name)) {
            Some(Ok(())) => {}
            _ => return TestResult::Fail("unlink after directory growth failed"),
        }
    }

    // Unlink frees the name; rmdir then succeeds once empty.
    match poll_once(sub.unlink("inner.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("unlink inner failed"),
    }
    match poll_once(sub.unlink("other.txt")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("unlink other failed"),
    }
    match poll_once(root.rmdir("sub")) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("rmdir of empty directory failed"),
    }

    // Sync leaves the volume clean: a remount of the snapshot is
    // writable and sees the surviving file.
    match poll_once(file.fsync(false)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("fsync failed"),
    }
    let snapshot = device.snapshot();
    if snapshot[106] & 0x02 != 0 || snapshot[12 * LBS + 106] & 0x02 != 0 {
        return TestResult::Fail("sync did not clear VolumeDirty in both boot sectors");
    }
    let device2 = RamBlockDevice::from_image(LBS as u32, snapshot);
    let volume2 = match poll_once(ExfatVolume::mount(device2, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("remount failed"),
    };
    if !volume2.writable {
        return TestResult::Fail("remounted volume is not writable");
    }
    let root2 = volume2.root();
    match poll_once(root2.lookup_async("hello.txt")) {
        Some(Ok(f)) if f.stat().size == 12 => {}
        _ => return TestResult::Fail("remount lost the original file"),
    }
    match poll_once(root2.lookup_async("sub")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("remount resurrected the removed directory"),
    }
    let _ = Arc::clone(&device);
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_write_path_round_trip);

/// `lock_rename`'s trap, as the tree is now: a directory does not move below
/// itself, also where one between the two came there by an earlier rename, and
/// nothing takes the place of a directory that it is in.
fn smoke_exfat_rename_keeps_a_tree() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    const RENAME_EXCHANGE: u32 = 2;
    let img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let (Some(Ok(up)), Some(Ok(mv))) = (poll_once(root.mkdir("up")), poll_once(root.mkdir("mv")))
    else {
        return TestResult::Fail("mkdir up, mv failed");
    };
    let Some(Ok(deep)) = poll_once(mv.mkdir("deep")) else {
        return TestResult::Fail("mkdir mv/deep failed");
    };
    if !matches!(poll_once(deep.create("file")), Some(Ok(_))) {
        return TestResult::Fail("create mv/deep/file failed");
    }
    if poll_once(root.rename_to("mv", deep.as_ref(), "mv", 0)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("a directory moved below itself");
    }

    // up/mv/deep: `deep` was looked up when `mv` was in the root.
    if poll_once(root.rename_to("mv", up.as_ref(), "mv", 0)) != Some(Ok(())) {
        return TestResult::Fail("moving mv to up/mv failed");
    }
    if poll_once(root.rename_to("up", deep.as_ref(), "up", 0)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("a directory moved below one that was moved into it");
    }
    let onto = |flags| poll_once(deep.rename_to("file", root.as_ref(), "up", flags));
    if onto(0) != Some(Err(FsError::Busy))
        || onto(RENAME_EXCHANGE) != Some(Err(FsError::InvalidData))
    {
        return TestResult::Fail("a directory was replaced by what is in it");
    }

    // With `mv` back in the root, `up` is no longer above `deep`.
    if poll_once(up.rename_to("mv", root.as_ref(), "mv", 0)) != Some(Ok(())) {
        return TestResult::Fail("moving up/mv back failed");
    }
    if poll_once(root.rename_to("up", deep.as_ref(), "up", 0)) != Some(Ok(())) {
        return TestResult::Fail("a directory did not move below one that had left it");
    }
    let Some(Ok(up)) = poll_once(deep.lookup_dir_async("up")) else {
        return TestResult::Fail("lookup mv/deep/up failed");
    };
    if poll_once(root.rename_to("mv", up.as_ref(), "mv", 0)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("a directory moved below itself after other moves");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_rename_keeps_a_tree);

/// A dirty volume, and one whose medium reported failures, mounts read-write
/// as on Linux. Both flags are left for fsck: `sync` does not clear them.
fn smoke_exfat_dirty_volume_mounts_read_write() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    // VolumeDirty, MediaFailure, both.
    for flags in [0x02u8, 0x04, 0x06] {
        let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
        img[106] |= flags;
        let device = RamBlockDevice::from_image(LBS as u32, img);
        let volume = match poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        if !matches!(
            poll_once(volume.root().lookup_async("hello.txt")),
            Some(Ok(_))
        ) {
            return TestResult::Fail("lookup failed");
        }
        if !volume.writable || !matches!(poll_once(volume.root().create("new.txt")), Some(Ok(_))) {
            return TestResult::Fail("the volume was not writable");
        }
        if device.snapshot()[106] != flags | 0x02 {
            return TestResult::Fail("a change did not mark the volume dirty");
        }
        if poll_once(volume.sync()) != Some(Ok(())) || device.snapshot()[106] != flags {
            return TestResult::Fail("sync did not leave the flags that the volume had");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_dirty_volume_mounts_read_write
);

/// Of two FATs the first is read and both are written, as on Linux. A volume
/// whose second FAT is the active one is refused.
fn smoke_exfat_second_fat_is_written_too() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    // The two halves of the fixture's FAT region: 512 entries each.
    const LENGTH: usize = FAT_LENGTH_SECTORS as usize / 2;
    let first = FAT_OFFSET_SECTORS as usize * LBS..(FAT_OFFSET_SECTORS as usize + LENGTH) * LBS;
    let second = first.end..first.end + LENGTH * LBS;
    let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    img[110] = 2; // NumberOfFats
    write_le_u32(&mut img, 84, LENGTH as u32); // FatLength
    finalize_boot_region(&mut img);
    img.copy_within(first.clone(), second.start);

    let device = RamBlockDevice::from_image(LBS as u32, img.clone());
    let volume = match poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("a volume with two FATs did not mount"),
    };
    let new = match poll_once(volume.root().create("new.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create failed"),
    };
    if poll_once(new.write(0, &[1u8; 2 * LBS])) != Some(Ok(2 * LBS)) {
        return TestResult::Fail("write failed");
    }
    let after = device.snapshot();
    if after[first.clone()] == img[first.clone()] {
        return TestResult::Fail("the FAT was not written");
    }
    if after[first] != after[second] {
        return TestResult::Fail("the second FAT is not the same as the first");
    }

    img[106] |= 0x01; // ActiveFat
    let device = RamBlockDevice::from_image(LBS as u32, img);
    if !matches!(
        poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)),
        Some(Err(FsError::Unsupported))
    ) {
        return TestResult::Fail("a volume whose second FAT is active was mounted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_second_fat_is_written_too);

/// A contiguous file that is longer than the device: the part that is there is
/// read and written, the rest is `EIO`, and the file can be removed.
fn smoke_exfat_file_longer_than_the_device() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    // The device holds clusters 2..=225, the file has 5..=904.
    const LENGTH: u64 = 900 * LBS as u64;
    const PAST: u64 = (226 - FILE_CLUSTER as u64) * LBS as u64;
    let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    write_le_u32(lba_off(&mut img, 0), 92, 1000);
    finalize_boot_region(&mut img);
    let root = lba_off(&mut img, CLUSTER_HEAP_OFFSET as u64);
    write_le_u64(root, 24, 125); // bitmap length
    write_le_u64(root, 96 + 8, LENGTH); // ValidDataLength
    write_le_u64(root, 96 + 24, LENGTH); // DataLength
    crate::dir::finalize_set_checksum(&mut root[64..64 + 3 * DIR_ENTRY_SIZE]);
    let device = RamBlockDevice::from_image(LBS as u32, img);
    let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("hello.txt")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut buf = [0u8; 12];
    if poll_once(file.write(0, b"HELLO EXFAT\n")) != Some(Ok(12))
        || poll_once(file.read(0, &mut buf)) != Some(Ok(12))
        || &buf != b"HELLO EXFAT\n"
    {
        return TestResult::Fail("the part on the device was not written and read");
    }
    let past = Some(Err(FsError::Io(BlockError::InvalidRange)));
    if poll_once(file.read(PAST, &mut buf)) != past || poll_once(file.write(PAST, &buf)) != past {
        return TestResult::Fail("the part past the end of the device was not EIO");
    }
    if !matches!(poll_once(volume.root().unlink("HELLO.TXT")), Some(Ok(()))) {
        return TestResult::Fail("the file was not removed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_file_longer_than_the_device);

// ── Damaged volumes ─────────────────────────────────────────────────

/// A boot sector whose regions do not fit together is refused with
/// `InvalidData` (`EINVAL`), and so is a volume whose boot region does not
/// verify or that has no allocation bitmap. A bitmap too short is `EIO`.
fn smoke_exfat_mount_refuses_impossible_geometry() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::FsError;
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    type Damage = (&'static str, fn(&mut [u8]));
    let cases: [Damage; 12] = [
        ("no boot signature was accepted", |s| s[510] = 0),
        ("another file system's name was accepted", |s| s[3] = b'N'),
        ("a FAT volume's geometry was accepted", |s| s[11] = 1),
        ("a cluster shift past 25 was accepted", |s| s[109] = 247),
        ("no FAT was accepted", |s| write_le_u32(s, 84, 0)),
        ("a number of FATs of 0 was accepted", |s| s[110] = 0),
        ("three FATs were accepted", |s| {
            s[110] = 3;
            write_le_u32(s, 84, 2);
        }),
        ("a FAT too short for the clusters was accepted", |s| {
            // 8 sectors number 1022 clusters.
            write_le_u32(s, 92, 1023);
        }),
        ("a heap over the FAT was accepted", |s| {
            write_le_u32(s, 88, CLUSTER_HEAP_OFFSET - 1);
        }),
        ("the largest cluster count was accepted", |s| {
            write_le_u32(s, 92, u32::MAX);
        }),
        ("root cluster 1 was accepted", |s| write_le_u32(s, 96, 1)),
        ("a root cluster outside the heap was accepted", |s| {
            write_le_u32(s, 96, CLUSTER_COUNT + 2);
        }),
    ];
    let mount = |img| {
        let device = RamBlockDevice::from_image(LBS as u32, img);
        poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0))
    };
    for (what, damage) in cases {
        let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
        damage(lba_off(&mut img, 0));
        finalize_boot_region(&mut img);
        if !matches!(mount(img), Some(Err(FsError::InvalidData))) {
            return TestResult::Fail(what);
        }
    }

    let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    img[11 * LBS] ^= 1;
    if !matches!(mount(img), Some(Err(FsError::InvalidData))) {
        return TestResult::Fail("a wrong boot checksum was accepted");
    }
    let bitmap_entry = CLUSTER_HEAP_OFFSET as usize * LBS;
    let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    img[bitmap_entry] = 0x01; // not in use
    if !matches!(mount(img), Some(Err(FsError::InvalidData))) {
        return TestResult::Fail("a volume without a bitmap was accepted");
    }
    let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    write_le_u64(&mut img, bitmap_entry + 24, 7);
    if !matches!(mount(img), Some(Err(FsError::Io(BlockError::IOError)))) {
        return TestResult::Fail("a bitmap too short for the clusters was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_mount_refuses_impossible_geometry
);

/// A volume longer than its device mounts read-write: the files on the device
/// are read and written, a cluster past its end is `EIO`, and that error does
/// not make the volume read-only. Only clusters on the device are allocated.
fn smoke_exfat_volume_longer_than_the_device_mounts_read_write() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    // The device holds 224 clusters, 2..=225.
    let on_device = TOTAL_SECTORS as u32 - CLUSTER_HEAP_OFFSET;
    for (clusters, file_cluster) in [
        (on_device, FILE_CLUSTER),
        (on_device + 1, FILE_CLUSTER),
        (1000, FILE_CLUSTER),
        (1000, on_device + 1),
        (1000, on_device + 2),
        (1000, 1001),
    ] {
        let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
        write_le_u32(lba_off(&mut img, 0), 92, clusters);
        finalize_boot_region(&mut img);
        let root = lba_off(&mut img, CLUSTER_HEAP_OFFSET as u64);
        write_le_u64(root, 24, u64::from(clusters).div_ceil(8)); // bitmap length
        write_le_u32(root, 96 + 20, file_cluster);
        crate::dir::finalize_set_checksum(&mut root[64..64 + 3 * DIR_ENTRY_SIZE]);
        // Every cluster on the device is in use.
        lba_off(&mut img, (CLUSTER_HEAP_OFFSET + BITMAP_CLUSTER - 2) as u64)[..28].fill(0xFF);
        let device = RamBlockDevice::from_image(LBS as u32, img);
        let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        if !volume.writable {
            return TestResult::Fail("a volume longer than its device mounted read-only");
        }
        let file = match poll_once(volume.root().lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        let mut buf = [0u8; 12];
        let expected = if file_cluster < on_device + 2 {
            Ok(12)
        } else {
            Err(FsError::Io(BlockError::InvalidRange))
        };
        if poll_once(file.read(0, &mut buf)) != Some(expected) {
            return TestResult::Fail("wrong result of a read at the end of the device");
        }
        if file_cluster == FILE_CLUSTER && &buf != b"hello exfat\n" {
            return TestResult::Fail("wrong contents");
        }
        if poll_once(file.write(0, b"HELLO EXFAT\n")) != Some(expected) {
            return TestResult::Fail("wrong result of a write at the end of the device");
        }
        // The new file's first cluster would be past the end of the device.
        let new = match poll_once(volume.root().create("NEW.TXT")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("no file was created after the write"),
        };
        if poll_once(new.write(0, b"x")) != Some(Err(FsError::NoSpace)) {
            return TestResult::Fail("a cluster past the end of the device was allocated");
        }
        if !matches!(poll_once(volume.root().unlink("HELLO.TXT")), Some(Ok(()))) {
            return TestResult::Fail("the file was not removed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_volume_longer_than_the_device_mounts_read_write
);

/// The built-in up-case table is the specification's: it has the published
/// checksum and describes every code unit.
fn smoke_exfat_recommended_upcase_table() -> TestResult {
    use crate::upcase_table::{DEFAULT_UPCASE, DEFAULT_UPCASE_CHECKSUM};

    let stream: Vec<u8> = DEFAULT_UPCASE
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    if UpcaseTable::load(&stream, DEFAULT_UPCASE_CHECKSUM).is_none() {
        return TestResult::Fail("the recommended table does not verify");
    }
    if UpcaseTable::load(&stream, DEFAULT_UPCASE_CHECKSUM ^ 1).is_some()
        || UpcaseTable::load(&stream[..stream.len() - 8], DEFAULT_UPCASE_CHECKSUM).is_some()
    {
        return TestResult::Fail("a table that does not verify was accepted");
    }
    let table = UpcaseTable::recommended();
    // a, e with acute, alpha, ff ligature, fullwidth z, sharp s, the last.
    let cases: [(u16, u16); 7] = [
        (0x61, 0x41),
        (0xE9, 0xC9),
        (0x3B1, 0x391),
        (0xFB00, 0xFB00),
        (0xFF5A, 0xFF3A),
        (0xDF, 0xDF),
        (0xFFFF, 0xFFFF),
    ];
    if cases.iter().any(|&(c, up)| table.upcase_char(c) != up) {
        return TestResult::Fail("wrong upper case");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_recommended_upcase_table);

/// A volume whose up-case table is missing or does not verify mounts
/// read-write with the recommended table, as with Linux
/// `exfat_create_upcase_table`. What follows a whole table is not looked at.
/// A table that runs past the end of the device is `EIO`.
fn smoke_exfat_damaged_upcase_table_gives_the_recommended_one() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    type Damage = fn(&mut [u8]);
    // The up-case entry, the root directory's second. The volume's own table
    // maps ASCII only, the recommended one U+00E9 too.
    let mount = |damage: Damage| {
        let mut img = build_exfat_image("HELLO.TXT", b"hello exfat\n");
        let root = lba_off(&mut img, CLUSTER_HEAP_OFFSET as u64);
        damage(&mut root[32..64]);
        let device = RamBlockDevice::from_image(LBS as u32, img);
        poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0))
    };
    let cases: [(&'static str, u16, Damage); 5] = [
        ("the volume's own table was not used", 0xE9, |_| {}),
        ("a longer stream was not used", 0xE9, |e| {
            write_le_u64(e, 24, 4096);
        }),
        ("a wrong checksum was accepted", 0xC9, |e| e[4] ^= 1),
        ("a table cut short was accepted", 0xC9, |e| {
            write_le_u64(e, 24, 0x100);
        }),
        ("a missing table was not replaced", 0xC9, |e| e[0] = 0x05),
    ];
    for (what, e_acute, damage) in cases {
        let volume = match mount(damage) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        if volume.upcase.upcase_char(0xE9) != e_acute {
            return TestResult::Fail(what);
        }
        if !volume.writable {
            return TestResult::Fail("the volume mounted read-only");
        }
        if !matches!(
            poll_once(volume.root().lookup_async("hello.txt")),
            Some(Ok(_))
        ) {
            return TestResult::Fail("the volume's file was not found");
        }
    }
    let past_the_device: [Damage; 4] = [
        |e| write_le_u64(e, 24, 0),
        |e| write_le_u64(e, 24, TOTAL_SECTORS * LBS as u64),
        |e| write_le_u64(e, 24, u64::MAX),
        |e| write_le_u32(e, 20, u32::MAX),
    ];
    for damage in past_the_device {
        if !matches!(mount(damage), Some(Err(FsError::Io(BlockError::IOError)))) {
            return TestResult::Fail("a table past the end of the device was accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_damaged_upcase_table_gives_the_recommended_one
);

/// A volume whose sector is larger than the device's block mounts, as with
/// Linux `exfat_calibrate_blocksize`, and is read and written at the right
/// place. One with a smaller sector is `EIO`.
fn smoke_exfat_sector_larger_than_the_device_block() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    const SECTOR: usize = 4096;
    // Clusters 2..=9.
    const SECTORS: usize = CLUSTER_HEAP_OFFSET as usize + 8;
    // The 512-byte fixture's sectors, each moved to one of 4096 bytes.
    let small = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    let mut img = vec![0u8; SECTORS * SECTOR];
    for (from, to) in small.chunks_exact(LBS).zip(img.chunks_exact_mut(SECTOR)) {
        to[..LBS].copy_from_slice(from);
    }
    img[108] = 12;
    write_le_u32(&mut img, 92, 8);
    finalize_boot_region_of(&mut img, SECTOR);

    for lbs in [512u32, 2048, 4096] {
        let device = RamBlockDevice::from_image(lbs, img.clone());
        let volume = match poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("a volume with 4096-byte sectors did not mount"),
        };
        if !volume.writable {
            return TestResult::Fail("a volume with 4096-byte sectors mounted read-only");
        }
        let file = match poll_once(volume.root().lookup_async("hello.txt")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        let mut buf = [0u8; 12];
        if poll_once(file.read(0, &mut buf)) != Some(Ok(12)) || &buf != b"hello exfat\n" {
            return TestResult::Fail("the file was read from the wrong place");
        }
        // Clusters 5 and 6, sectors 35 and 36.
        let data = vec![0x5Au8; 2 * SECTOR];
        if poll_once(file.write(0, &data)) != Some(Ok(data.len())) {
            return TestResult::Fail("write failed");
        }
        let after = device.snapshot();
        if after[35 * SECTOR..37 * SECTOR] != data[..]
            || after[37 * SECTOR..].iter().any(|&b| b != 0)
        {
            return TestResult::Fail("the file was written to the wrong place");
        }
    }

    let device = RamBlockDevice::from_image(4096, small);
    if !matches!(
        poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)),
        Some(Err(FsError::Io(BlockError::IOError)))
    ) {
        return TestResult::Fail("a sector smaller than the device's block was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_sector_larger_than_the_device_block
);

/// A contiguous directory longer than the heap reads as `EIO`, whatever its
/// length is modulo 2^32 clusters.
fn smoke_exfat_directory_longer_than_the_heap_is_eio() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::ExfatVolume;

    let clusters = [u64::from(CLUSTER_COUNT), (1 << 32) + 1];
    for length in clusters.map(|clusters| clusters * LBS as u64) {
        let mut img = build_exfat_image("SUB", b"");
        write_le_u16(exfat_file_entry(&mut img), 4, file_attr::DIRECTORY);
        let root = lba_off(&mut img, CLUSTER_HEAP_OFFSET as u64);
        write_le_u64(root, 96 + 8, length); // ValidDataLength
        write_le_u64(root, 96 + 24, length); // DataLength
        crate::dir::finalize_set_checksum(&mut root[64..64 + 3 * DIR_ENTRY_SIZE]);
        let device = RamBlockDevice::from_image(LBS as u32, img);
        let volume = match poll_once(ExfatVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let sub = match poll_once(volume.root().lookup_dir_async("sub")) {
            Some(Ok(sub)) => sub,
            _ => return TestResult::Fail("lookup of the directory failed"),
        };
        if !matches!(
            poll_once(sub.enumerate_async(0, 16)),
            Some(Err(FsError::Io(BlockError::IOError)))
        ) {
            return TestResult::Fail("a directory longer than the heap was listed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_directory_longer_than_the_heap_is_eio
);

/// Every root the volume makes is a new object, and yet the unmount finds the
/// names below the one that was mounted (`shrink_dcache_for_umount`).
fn smoke_exfat_unmount_lets_go_of_the_volume() -> TestResult {
    let device = narf_block::ram::RamBlockDevice::from_image(
        LBS as u32,
        build_exfat_image("HELLO.TXT", b"hello"),
    );
    let domain = narf_lib::id::DomainId::DRIVER_0;
    let Some(Ok(volume)) = poll_once(crate::volume::ExfatVolume::mount(device, domain)) else {
        return TestResult::Fail("mount failed");
    };
    match narf_filesystem::__test_unmount_lets_go(volume, "HELLO.TXT") {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_unmount_lets_go_of_the_volume
);

/// What a path led to, nothing included, does not outlive a change of the name:
/// also when the name is known in another case, which only the volume's table
/// tells (`exfat_d_cmp`).
fn smoke_exfat_changed_names_are_looked_up_again() -> TestResult {
    use narf_filesystem::FsInstance;
    const AT: &str = "/__narf_exfat_names";

    let mut img = build_exfat_image("HELLO.TXT", b"hello");
    // Without the volume's own table, which has ASCII letters only, the
    // recommended one counts.
    lba_off(&mut img, CLUSTER_HEAP_OFFSET as u64)[32] = 0x05;
    let device = narf_block::ram::RamBlockDevice::from_image(LBS as u32, img);
    let domain = narf_lib::id::DomainId::DRIVER_0;
    let Some(Ok(volume)) = poll_once(crate::volume::ExfatVolume::mount(device, domain)) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let registry = narf_filesystem::registry();
    let auth = narf_filesystem::bootstrap_mount_authority();
    let Ok(handle) = registry.mount_arc(&auth, AT, volume) else {
        return TestResult::Fail("attach failed");
    };
    let there = |name: &str| {
        registry.resolve_absolute_with_root(AT, |_fs, root, _| {
            matches!(
                poll_once(narf_filesystem::resolve_async_dentry(root, name)),
                Some(Ok(_))
            )
        }) == Some(true)
    };
    let done = |result: Option<Result<(), narf_filesystem::FsError>>| result == Some(Ok(()));
    let result = (|| {
        if there("new") || !matches!(poll_once(root.create("new")), Some(Ok(_))) || !there("new") {
            return Err("a new file is not found by a name that was looked up before");
        }
        if there("\u{e9}.txt")
            || !matches!(poll_once(root.create("\u{c9}.txt")), Some(Ok(_)))
            || !there("\u{e9}.txt")
        {
            return Err("nor is one whose name was looked up in another case");
        }
        if there("dir") || !matches!(poll_once(root.mkdir("dir")), Some(Ok(_))) || !there("dir") {
            return Err("nor is a new directory");
        }
        if there("moved")
            || !done(poll_once(root.rename("NEW", "moved")))
            || there("new")
            || !there("moved")
        {
            return Err("a renamed file is found by its old name, or not by the new one");
        }
        if !done(poll_once(root.unlink("moved"))) || there("moved") {
            return Err("a removed file is still found");
        }
        if !done(poll_once(root.rmdir("dir"))) || there("dir") {
            return Err("a removed directory is still found");
        }
        Ok(())
    })();
    drop(root);
    let _ = registry.unmount(&handle, AT);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_changed_names_are_looked_up_again
);
